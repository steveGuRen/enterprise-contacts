#!/usr/bin/env bash
# 节点 5：PUT /api/v1/auth/password（修改自己的密码）
# 验证：原密码错误、两次新密码不一致、参数缺失或 JSON 非法都返回 1000 且 password_hash 不变；
# 成功后哈希变化，旧密码不能登录、新密码能登录；已有令牌继续有效（技术方案第 12 节第 6 条）；
# 只改当前令牌所属账号，请求体里伪造 tenant_id/user_id 无效；无 perm:manage 的账号也能改自己的密码；
# 不写审计日志，日志里不出现密码和令牌。
source "$(dirname "$0")/lib.sh"

build_server
report_init 05_password

new_work_dir n05
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/auth/password
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
ACME_PW="Acme_123456"
ADMIN_NEW_PW="AdminNew_654321"
NOBODY_NEW_PW="NobodyNew_654321"
ACME_NEW_PW="AcmeNew_654321"

# password_body <原密码> <新密码> <确认密码>
password_body() {
  printf '{"old_password": "%s", "new_password": "%s", "confirm_password": "%s"}' "$1" "$2" "$3"
}

# login <租户> <用户名> <密码>：结果放在 LOGIN_TOKEN
login() {
  local body
  body=$(printf '{"tenant": "%s", "username": "%s", "password": "%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# user_hash <用户id>
user_hash() {
  db "SELECT password_hash FROM user WHERE id=$1"
}

# digest_without_password：除 user.password_hash 外的全部表内容。
# 改密成功时只允许 password_hash 变化，其他字段、其他表都必须完全不变。
digest_without_password() {
  local t
  for t in $ALL_TABLES; do
    echo "== $t"
    if [ "$t" = "user" ]; then
      db "SELECT id,tenant_id,username,employee_id,status,failed_count,locked_until,last_login_at,created_at FROM user ORDER BY id"
    else
      db "SELECT * FROM $t ORDER BY 1, 2"
    fi
  done | md5sum | cut -d' ' -f1
}

# ---------- [1/7] 准备 ----------
echo
echo "[1/7] 准备：default 管理员、acme 管理员、没有授权的 nobody"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\": \"acme\", \"name\": \"ACME 公司\", \"admin_password\": \"$ACME_PW\"}"
expect_code "创建租户 acme" 200 0

login default admin "$TEST_ADMIN_PW"
expect "default admin 第一次登录成功" "$(jget 'd.get("code")')" "0"
ADMIN_TOKEN=$LOGIN_TOKEN
login default admin "$TEST_ADMIN_PW"
expect "default admin 第二次登录成功，用于验证多个令牌" "$(jget 'd.get("code")')" "0"
ADMIN_TOKEN_2=$LOGIN_TOKEN

ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ACME_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")
db_exec "INSERT INTO user (tenant_id, username, password_hash)
         SELECT 1, 'nobody', password_hash FROM user WHERE id=$ADMIN_ID"
NOBODY_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='nobody'")
login default nobody "$TEST_ADMIN_PW"
expect "没有任何授权的 nobody 登录成功" "$(jget 'd.get("code")')" "0"
NOBODY_TOKEN=$LOGIN_TOKEN
http POST "$TENANTS_URL" "$NOBODY_TOKEN" "{}"
expect_code "确认 nobody 没有 perm:manage" 403 1003

login acme admin "$ACME_PW"
expect "acme admin 登录成功" "$(jget 'd.get("code")')" "0"
ACME_TOKEN=$LOGIN_TOKEN
ORIGINAL_ADMIN_HASH=$(user_hash "$ADMIN_ID")
ORIGINAL_ACME_HASH=$(user_hash "$ACME_ID")
expect "三个账号 id 分别为 1、2、3" "$ADMIN_ID|$ACME_ID|$NOBODY_ID" "1|2|3"

# ---------- [2/7] 未登录与坏令牌 ----------
echo
echo "[2/7] 未登录、坏令牌：1001，且先鉴权后解析请求体"
BEFORE=$(db_digest)
http PUT "$URL" "" "$(password_body "$TEST_ADMIN_PW" "$ADMIN_NEW_PW" "$ADMIN_NEW_PW")"
expect_code "不带令牌" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http PUT "$URL" "no-such-token" "not-json"
expect_code "坏令牌且请求体不是 JSON：仍返回 1001" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http_raw PUT "$URL" "" "fffe"
expect_code "无令牌且请求体含非法 UTF-8 字节：仍返回统一的 1001，而不是框架 400" 401 1001
expect "非法 UTF-8 + 未登录：数据库没有变化" "$(db_digest)" "$BEFORE"

http_raw PUT "$URL" "$NOBODY_TOKEN" "fffe"
expect_code "已登录但无额外权限要求的账号 + 非法 UTF-8：鉴权通过后返回统一 1000" 400 1000
expect "非法 UTF-8 + 已登录：数据库没有变化" "$(db_digest)" "$BEFORE"

db_exec "INSERT INTO token (token, user_id, expires_at)
         VALUES ('expired-token', $ADMIN_ID, datetime('now', '-1 second'))"
BEFORE=$(db_digest)
http PUT "$URL" "expired-token" "$(password_body "$TEST_ADMIN_PW" x x)"
expect_code "过期令牌" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [3/7] 参数非法 ----------
echo
echo "[3/7] 参数缺失、空值、类型错误、JSON 非法：1000，哈希和全库都不变"
CASES=(
  "缺少 old_password|{\"new_password\":\"$ADMIN_NEW_PW\",\"confirm_password\":\"$ADMIN_NEW_PW\"}"
  "缺少 new_password|{\"old_password\":\"$TEST_ADMIN_PW\",\"confirm_password\":\"$ADMIN_NEW_PW\"}"
  "缺少 confirm_password|{\"old_password\":\"$TEST_ADMIN_PW\",\"new_password\":\"$ADMIN_NEW_PW\"}"
  "原密码为空|$(password_body "" "$ADMIN_NEW_PW" "$ADMIN_NEW_PW")"
  "新密码为空|$(password_body "$TEST_ADMIN_PW" "" "")"
  "确认密码为空|$(password_body "$TEST_ADMIN_PW" "$ADMIN_NEW_PW" "")"
  "字段类型错误|{\"old_password\":123,\"new_password\":\"x\",\"confirm_password\":\"x\"}"
  "不是 JSON|{old_password: default}"
  "请求体为空|"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}
  text=${item#*|}
  BEFORE=$(db_digest)
  http PUT "$URL" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库没有变化" "$(db_digest)" "$BEFORE"
done

# ---------- [4/7] 原密码错误、两次不一致 ----------
echo
echo "[4/7] 原密码错误、两次新密码不一致：1000，password_hash 不变"
BEFORE=$(db_digest)
http PUT "$URL" "$ADMIN_TOKEN" "$(password_body "Wrong_123456" "$ADMIN_NEW_PW" "$ADMIN_NEW_PW")"
expect_code "原密码错误" 400 1000
expect "提示说明是原密码错误" "$(jget "'原密码' in d.get('msg', '')")" "True"
expect "原密码错误：数据库没有变化（也不增加登录失败次数）" "$(db_digest)" "$BEFORE"
expect "admin 哈希仍是原值" "$(user_hash "$ADMIN_ID")" "$ORIGINAL_ADMIN_HASH"

http PUT "$URL" "$ADMIN_TOKEN" "$(password_body "$TEST_ADMIN_PW" "$ADMIN_NEW_PW" "Different_654321")"
expect_code "两次输入的新密码不一致" 400 1000
expect "提示说明两次新密码不一致" "$(jget "'不一致' in d.get('msg', '')")" "True"
expect "两次新密码不一致：数据库没有变化" "$(db_digest)" "$BEFORE"
expect "admin 哈希仍是原值" "$(user_hash "$ADMIN_ID")" "$ORIGINAL_ADMIN_HASH"

# ---------- [5/7] 正常修改 ----------
echo
echo "[5/7] 正常修改自己的密码（标准检查 2）"
TOKENS_BEFORE=$(db "SELECT count(*)||'|'||group_concat(token, ',') FROM token")
OTHER_BEFORE=$(digest_without_password)
http PUT "$URL" "$ADMIN_TOKEN" "$(password_body "$TEST_ADMIN_PW" "$ADMIN_NEW_PW" "$ADMIN_NEW_PW")"
expect_code "default admin 修改密码成功" 200 0
expect "响应 data 为 null" "$(jget 'd.get("data") is None')" "True"
NEW_ADMIN_HASH=$(user_hash "$ADMIN_ID")
expect "password_hash 已变化" "$([ "$NEW_ADMIN_HASH" != "$ORIGINAL_ADMIN_HASH" ] && echo changed || echo same)" "changed"
expect "新哈希是 argon2，且不含新密码明文" \
  "$([ "${NEW_ADMIN_HASH:0:10}" = '$argon2id$' ] && echo yes || echo no)-$(db "SELECT count(*) FROM user WHERE id=$ADMIN_ID AND password_hash LIKE '%$ADMIN_NEW_PW%'")" \
  "yes-0"
expect "除 password_hash 外，用户资料、令牌、审计和其他表全部不变" \
  "$(digest_without_password)" "$OTHER_BEFORE"
expect "令牌表的行数和内容不变" "$(db "SELECT count(*)||'|'||group_concat(token, ',') FROM token")" "$TOKENS_BEFORE"

http POST "$TENANTS_URL" "$ADMIN_TOKEN_2" "not-json"
expect_code "另一个已有令牌也仍然有效（通过鉴权和权限检查后才报请求体错误）" 400 1000

# ---------- [6/7] 新旧密码登录、租户隔离、无权限账号 ----------
echo
echo "[6/7] 旧密码不能登录、新密码能登录；只改自己；跨租户伪造字段无效"
login default admin "$TEST_ADMIN_PW"
expect_code "旧密码登录失败" 401 1001
expect "失败后连续失败次数为 1" "$(db "SELECT failed_count FROM user WHERE id=$ADMIN_ID")" "1"

login default admin "$ADMIN_NEW_PW"
expect_code "新密码登录成功" 200 0
NEW_LOGIN_TOKEN=$LOGIN_TOKEN
expect "新登录令牌属于 admin" \
  "$(db "SELECT user_id FROM token WHERE token='$NEW_LOGIN_TOKEN'")" "$ADMIN_ID"
expect "登录成功后失败次数清零" "$(db "SELECT failed_count FROM user WHERE id=$ADMIN_ID")" "0"
http POST "$TENANTS_URL" "$ADMIN_TOKEN" "not-json"
expect_code "改密前签发的 ADMIN_TOKEN 在新密码登录后仍有效" 400 1000

# acme 的请求体里带上 default 的 tenant_id 和 admin user_id；这两个字段不在请求结构里，必须被忽略。
# 为避免把“未知字段被忽略”误判成越权，使用 acme 自己的正确原密码，并检查实际只改 acme 自己。
ACME_OTHER_BEFORE=$(digest_without_password)
http PUT "$URL" "$ACME_TOKEN" \
  "{\"tenant_id\":1,\"user_id\":$ADMIN_ID,\"old_password\":\"$ACME_PW\",\"new_password\":\"$ACME_NEW_PW\",\"confirm_password\":\"$ACME_NEW_PW\"}"
expect_code "acme 请求体伪造 tenant_id/user_id：仍只修改令牌所属的 acme 账号" 200 0
expect "acme 的 password_hash 已变化" \
  "$([ "$(user_hash "$ACME_ID")" != "$ORIGINAL_ACME_HASH" ] && echo changed || echo same)" "changed"
expect "default admin 的密码哈希没有被 acme 改掉" "$(user_hash "$ADMIN_ID")" "$NEW_ADMIN_HASH"
expect "acme 改密时除自己的 password_hash 外没有其他变化" \
  "$(digest_without_password)" "$ACME_OTHER_BEFORE"
login acme admin "$ACME_NEW_PW"
expect_code "acme 新密码能登录" 200 0
login acme admin "$ACME_PW"
expect_code "acme 旧密码不能登录" 401 1001

# nobody 的密码哈希是从 admin 改密前复制的，所以原密码仍是最初的测试密码
http PUT "$URL" "$NOBODY_TOKEN" "$(password_body "$TEST_ADMIN_PW" "$NOBODY_NEW_PW" "$NOBODY_NEW_PW")"
expect_code "没有 perm:manage 的 nobody 可以修改自己的密码" 200 0
expect "nobody 哈希已变化" \
  "$([ "$(user_hash "$NOBODY_ID")" != "$ORIGINAL_ADMIN_HASH" ] && echo changed || echo same)" "changed"
expect "default admin 的哈希没有被 nobody 修改" "$(user_hash "$ADMIN_ID")" "$NEW_ADMIN_HASH"
login default nobody "$NOBODY_NEW_PW"
expect_code "nobody 的新密码能登录" 200 0

# ---------- [7/7] 日志 ----------
echo
echo "[7/7] 日志不打印密码和令牌"
expect "服务日志有内容（否则下面的检查没有意义）" \
  "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "日志里没有出现任何明文密码" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ADMIN_NEW_PW" -e "$ACME_PW" -e "$ACME_NEW_PW" \
    -e "$NOBODY_NEW_PW" -e 'Wrong_123456' -e 'Different_654321' "$SERVER_LOG")" "0"
expect "日志里没有出现令牌" \
  "$(grep -c -F -e "$ADMIN_TOKEN" -e "$ADMIN_TOKEN_2" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" \
    -e "$NEW_LOGIN_TOKEN" -e 'expired-token' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
