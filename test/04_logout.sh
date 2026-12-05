#!/usr/bin/env bash
# 节点 4：POST /api/v1/auth/logout（登出）
# 验证：成功只删除当前令牌这一行；旧令牌再访问返回 1001；重复登出返回 1001；
# 同一账号的其他令牌、其他租户的令牌不受影响；无 perm:manage 的普通账号也能登出；
# 未登录、坏令牌、过期令牌、停用账号的令牌都不能登出，且数据库不变；
# 登出不写审计日志、不改用户资料，日志里不打印令牌。
# 登出没有业务参数，也不按 ID 操作对象，所以标准检查 3、4、5 在本节点的形式见任务列表。
source "$(dirname "$0")/lib.sh"

build_server
report_init 04_logout

new_work_dir n04
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/auth/logout
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
ACME_PW="Acme_123456"

# login <租户编码> <用户名> <密码>：发登录请求并把令牌放进 LOGIN_TOKEN
login() {
  local body
  body=$(printf '{"tenant": "%s", "username": "%s", "password": "%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# token_row <令牌>：该令牌行的完整内容；不存在时输出空
token_row() {
  db "SELECT * FROM token WHERE token='$1'"
}

# other_digest：除 token 表以外全部业务表的内容摘要。
# 登出只应改 token 表，其他表（尤其是 user、audit_log）必须完全不变。
other_digest() {
  local t
  for t in $ALL_TABLES; do
    [ "$t" = "token" ] && continue
    echo "== $t"
    db "SELECT * FROM $t ORDER BY 1, 2"
  done | md5sum | cut -d' ' -f1
}

# http_auth_header <Authorization 请求头的值>：直接发自定义认证头，用来测格式错误的头
http_auth_header() {
  local value=$1
  HTTP_CODE=$(curl -s -m 15 --noproxy '*' -o "$WORK_DIR/resp.json" -w '%{http_code}' \
    -X POST "$BASE$URL" -H "Authorization: $value") || HTTP_CODE=000
  RESP=$(cat "$WORK_DIR/resp.json" 2>/dev/null)
}

# ---------- [1/7] 准备 ----------
echo
echo "[1/7] 准备：两个租户、同一账号的多个令牌、一个没有管理权限的账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\": \"acme\", \"name\": \"ACME 公司\", \"admin_password\": \"$ACME_PW\"}"
expect_code "创建租户 acme" 200 0

login default admin "$TEST_ADMIN_PW"
expect "default 第一次登录成功并拿到令牌" "$(jget 'd.get("code")')" "0"
TOKEN_A=$LOGIN_TOKEN
login default admin "$TEST_ADMIN_PW"
expect "default 第二次登录成功并拿到另一个令牌" "$(jget 'd.get("code")')" "0"
TOKEN_B=$LOGIN_TOKEN
expect "同一账号的两个令牌不相同" "$([ "$TOKEN_A" != "$TOKEN_B" ] && echo different || echo same)" "different"

login acme admin "$ACME_PW"
expect "acme 管理员登录成功" "$(jget 'd.get("code")')" "0"
TOKEN_ACME=$LOGIN_TOKEN

# nobody 复制 admin 的密码哈希，但没有任何角色和授权，因此没有 perm:manage
db_exec "INSERT INTO user (tenant_id, username, password_hash)
         SELECT 1, 'nobody', password_hash FROM user WHERE id=1"
login default nobody "$TEST_ADMIN_PW"
expect "没有任何授权的 nobody 也能登录" "$(jget 'd.get("code")')" "0"
TOKEN_NOBODY=$LOGIN_TOKEN
http POST "$TENANTS_URL" "$TOKEN_NOBODY" "{}"
expect_code "准备确认：nobody 确实没有 perm:manage（调用建租户返回 1003）" 403 1003

# 过期令牌和已停用账号的令牌，直接写库准备
db_exec "INSERT INTO token (token, user_id, expires_at)
         VALUES ('expired-token', 1, datetime('now', '-1 second'))"
db_exec "INSERT INTO user (tenant_id, username, password_hash, status)
         SELECT 1, 'off', password_hash, 0 FROM user WHERE id=1"
db_exec "INSERT INTO token (token, user_id, expires_at)
         VALUES ('disabled-token', (SELECT id FROM user WHERE username='off'), datetime('now', '+1 day'))"
expect "准备完成：token 表共 7 行（脚本写入 3 个 + 4 次登录）" "$(db_count token)" "7"

# ---------- [2/7] 未登录和坏令牌 ----------
echo
echo "[2/7] 不带令牌、格式错误、不存在、过期、停用账号的令牌：全部 1001，数据库无变化"
BEFORE=$(db_digest)
EXPIRED_ROW=$(token_row expired-token)
DISABLED_ROW=$(token_row disabled-token)

http POST "$URL"
expect_code "不带令牌" 401 1001
expect "提示未登录" "$(jget "'未登录' in d.get('msg', '')")" "True"
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http_auth_header "Basic abc123"
expect_code "Authorization 不是 Bearer 格式" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http_auth_header "Bearer $TOKEN_B extra"
expect_code "Bearer 令牌后面多了内容" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http POST "$URL" "no-such-token"
expect_code "令牌不存在" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http POST "$URL" "expired-token"
expect_code "令牌已过期" 401 1001
expect "过期令牌行没有被删除" "$(token_row expired-token)" "$EXPIRED_ROW"
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http POST "$URL" "disabled-token"
expect_code "账号已停用" 401 1001
expect "停用账号的令牌行没有被删除" "$(token_row disabled-token)" "$DISABLED_ROW"
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [3/7] 正常登出 ----------
echo
echo "[3/7] 正常登出：只删除 TOKEN_A 这一行"
COUNT_BEFORE=$(db_count token)
A_ROW=$(token_row "$TOKEN_A")
B_ROW=$(token_row "$TOKEN_B")
ACME_ROW=$(token_row "$TOKEN_ACME")
NOBODY_ROW=$(token_row "$TOKEN_NOBODY")
OTHER_BEFORE=$(other_digest)
expect "登出前 TOKEN_A 行存在" "$([ -n "$A_ROW" ] && echo yes || echo no)" "yes"

http POST "$URL" "$TOKEN_A"
expect_code "登出成功" 200 0
expect "响应 msg 为 ok" "$(jget 'd.get("msg")')" "ok"
expect "响应 data 为 null" "$(jget 'd.get("data") is None')" "True"
expect "响应只有 code、msg、data 三个字段" "$(jget 'sorted(d.keys())')" "['code', 'data', 'msg']"
expect "token 表恰好少 1 行" "$(db_count token)" "$((COUNT_BEFORE - 1))"
expect "当前令牌 TOKEN_A 的行已删除" "$(token_row "$TOKEN_A")" ""
expect "同账号的 TOKEN_B 整行不变" "$(token_row "$TOKEN_B")" "$B_ROW"
expect "acme 的 TOKEN_ACME 整行不变" "$(token_row "$TOKEN_ACME")" "$ACME_ROW"
expect "nobody 的 TOKEN_NOBODY 整行不变" "$(token_row "$TOKEN_NOBODY")" "$NOBODY_ROW"
expect "其他业务表（含 user、audit_log）完全不变" "$(other_digest)" "$OTHER_BEFORE"

# ---------- [4/7] 旧令牌和重复登出 ----------
echo
echo "[4/7] 旧令牌再访问、重复登出同一个令牌：1001，不再改动数据"
AFTER_LOGOUT=$(db_digest)
http POST "$TENANTS_URL" "$TOKEN_A" "not-json"
expect_code "用已登出的令牌访问其他需要登录的接口" 401 1001
expect "数据库没有变化" "$(db_digest)" "$AFTER_LOGOUT"

http POST "$URL" "$TOKEN_A"
expect_code "重复登出同一个令牌" 401 1001
expect "数据库没有变化" "$(db_digest)" "$AFTER_LOGOUT"

# ---------- [5/7] 其他令牌继续有效、跨租户互不影响 ----------
echo
echo "[5/7] 同账号其他令牌继续有效；acme 登出不影响 default 的令牌"
http POST "$TENANTS_URL" "$TOKEN_B" "not-json"
expect_code "TOKEN_B 仍通过登录和权限检查（随后才是请求体格式错误 1000）" 400 1000

http POST "$TENANTS_URL" "$TOKEN_ACME" "{}"
expect_code "TOKEN_ACME 仍有效（acme 不是默认租户，返回 1003 而不是 1001）" 403 1003

B_ROW=$(token_row "$TOKEN_B")
http POST "$URL" "$TOKEN_ACME"
expect_code "acme 管理员正常登出" 200 0
expect "acme 的令牌行已删除" "$(token_row "$TOKEN_ACME")" ""
expect "default 的 TOKEN_B 不受影响" "$(token_row "$TOKEN_B")" "$B_ROW"
http POST "$URL" "$TOKEN_ACME"
expect_code "acme 的旧令牌重复登出也返回 1001" 401 1001

# ---------- [6/7] 无管理权限的账号 ----------
echo
echo "[6/7] 登出只要求已登录，不要求 perm:manage"
http POST "$URL" "$TOKEN_NOBODY" "not-json"
expect_code "没有任何角色和授权的 nobody 可以登出；请求体不是 JSON 也不影响（本接口不读请求体）" 200 0
expect "nobody 的令牌行已删除" "$(token_row "$TOKEN_NOBODY")" ""
expect "TOKEN_B 仍在" "$(token_row "$TOKEN_B")" "$B_ROW"

# ---------- [7/7] 日志 ----------
echo
echo "[7/7] 服务日志不打印令牌和密码"
expect "服务日志有内容（否则下面的检查没有意义）" \
  "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "服务日志里没有本次登录令牌或测试用的固定令牌" \
  "$(grep -c -F -e "$TOKEN_A" -e "$TOKEN_B" -e "$TOKEN_ACME" -e "$TOKEN_NOBODY" \
    -e 'expired-token' -e 'disabled-token' "$SERVER_LOG")" "0"
expect "服务日志里没有测试密码" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" "$SERVER_LOG")" "0"
stop_server

# ---------- 汇总 ----------
echo
echo "汇总"
report_finish
