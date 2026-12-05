#!/usr/bin/env bash
# 节点 6：POST /api/v1/users（新增登录账号）
# 验证：本租户内创建成功，字段、密码哈希、审计正确；同租户重名 1009 且用户和审计都不增加；
# 另一租户可以有同名账号；未登录 1001、没有 perm:manage 1003、参数非法 1000，均不写库；
# 请求体里的 tenant_id 不能改变账号归属；新账号可以登录，但没有管理权限；日志不含密码和令牌。
source "$(dirname "$0")/lib.sh"

build_server
report_init 06_create_user

new_work_dir n06
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/users
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
ACME_PW="Acme_123456"
ALICE_PW="Alice_123456"
BOB_PW="Bob_123456"

# user_body <用户名> <密码>
user_body() {
  printf '{"username": "%s", "password": "%s"}' "$1" "$2"
}

# login <租户> <用户名> <密码>：结果放在 LOGIN_TOKEN
login() {
  local body
  body=$(printf '{"tenant": "%s", "username": "%s", "password": "%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# user_row <租户id> <用户名>：除密码哈希外的账号字段
user_row() {
  db "SELECT id||'|'||tenant_id||'|'||username||'|'||ifnull(employee_id,'NULL')||'|'||status||'|'||failed_count||'|'||ifnull(locked_until,'NULL')||'|'||ifnull(last_login_at,'NULL') FROM user WHERE tenant_id=$1 AND username='$2'"
}

# create_audit <用户id>：本节点写入的审计行
create_audit() {
  db "SELECT tenant_id||'|'||ifnull(user_id,'NULL')||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='user.create' AND target='user:$1'"
}

# ---------- [1/8] 准备 ----------
echo
echo "[1/8] 准备：default 和 acme 两个租户、无管理权限账号、停用账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\": \"acme\", \"name\": \"ACME 公司\", \"admin_password\": \"$ACME_PW\"}"
expect_code "创建租户 acme" 200 0

login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
expect "default admin 登录成功" "$(jget 'd.get("code")')" "0"
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")

db_exec "INSERT INTO user (tenant_id, username, password_hash)
         SELECT 1, 'nobody', password_hash FROM user WHERE id=$ADMIN_ID"
NOBODY_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='nobody'")
login default nobody "$TEST_ADMIN_PW"
NOBODY_TOKEN=$LOGIN_TOKEN
expect "nobody 登录成功" "$(jget 'd.get("code")')" "0"
http POST "$URL" "$NOBODY_TOKEN" "$(user_body maybe "$BOB_PW")"
expect_code "准备确认：nobody 没有 perm:manage" 403 1003
# 上面的请求在鉴权阶段被拒绝，没有创建 maybe
expect "被拒绝的准备请求没有创建账号" "$(db "SELECT count(*) FROM user WHERE username='maybe'")" "0"

db_exec "INSERT INTO user (tenant_id, username, password_hash, status)
         SELECT 1, 'off', password_hash, 0 FROM user WHERE id=$ADMIN_ID"
OFF_ID=$(db "SELECT id FROM user WHERE username='off'")
OFF_TOKEN=$(new_token "$OFF_ID")

login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
expect "acme admin 登录成功" "$(jget 'd.get("code")')" "0"
expect "准备完成：default 有 admin、nobody、off，acme 有 admin" \
  "$(db "SELECT count(*) FROM user")" "4"

# ---------- [2/8] 未登录、坏令牌、停用账号 ----------
echo
echo "[2/8] 未登录和无效令牌：1001，先鉴权后解析请求体，数据库不变"
BEFORE=$(db_digest)
http POST "$URL" "" "$(user_body alice "$ALICE_PW")"
expect_code "不带令牌" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http POST "$URL" "no-such-token" "not-json"
expect_code "令牌不存在且请求体不是 JSON：仍返回 1001" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http_raw POST "$URL" "" "fffe"
expect_code "无令牌且请求体含非法 UTF-8 字节：仍返回统一 1001，而不是框架 400" 401 1001
expect "非法 UTF-8 + 未登录：数据库没有变化" "$(db_digest)" "$BEFORE"

db_exec "INSERT INTO token (token, user_id, expires_at)
         VALUES ('expired-token', $ADMIN_ID, datetime('now', '-1 second'))"
BEFORE=$(db_digest)
http POST "$URL" "expired-token" "$(user_body alice "$ALICE_PW")"
expect_code "令牌已过期" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http POST "$URL" "$OFF_TOKEN" "$(user_body alice "$ALICE_PW")"
expect_code "账号已停用" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [3/8] 无 perm:manage ----------
echo
echo "[3/8] 没有 perm:manage 的账号：1003（标准检查 3）"
BEFORE=$(db_digest)
http POST "$URL" "$NOBODY_TOKEN" "$(user_body alice "$ALICE_PW")"
expect_code "nobody 创建账号" 403 1003
expect "提示里带出缺少的权限码和根部门" \
  "$(jget "'perm:manage' in d.get('msg', '') and '部门 1' in d.get('msg', '')")" "True"
http POST "$URL" "$NOBODY_TOKEN" "not-json"
expect_code "无权限且请求体不是 JSON：仍返回 1003" 403 1003
http_raw POST "$URL" "$NOBODY_TOKEN" "fffe"
expect_code "无权限且请求体含非法 UTF-8 字节：仍返回统一 1003，而不是框架 400" 403 1003
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [4/8] 参数非法 ----------
echo
echo "[4/8] 参数缺失、空值、类型错误、JSON 非法：1000，数据库不变（标准检查 5）"
while IFS= read -r case; do
  label=${case%%|*}
  text=${case#*|}
  BEFORE=$(db_digest)
  http POST "$URL" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库没有变化" "$(db_digest)" "$BEFORE"
done <<CASES
缺少 username|{"password":"$ALICE_PW"}
缺少 password|{"username":"alice"}
username 为空|{"username":"","password":"$ALICE_PW"}
username 只有空格|{"username":"   ","password":"$ALICE_PW"}
password 为空|{"username":"alice","password":""}
username 类型错误|{"username":123,"password":"$ALICE_PW"}
password 类型错误|{"username":"alice","password":123}
不是 JSON|{username: alice}
CASES
BEFORE=$(db_digest)
http POST "$URL" "$ADMIN_TOKEN" ""
expect_code "请求体为空" 400 1000
expect "请求体为空：数据库没有变化" "$(db_digest)" "$BEFORE"
http_raw POST "$URL" "$ADMIN_TOKEN" "fffe"
expect_code "管理员请求体含非法 UTF-8 字节：鉴权后返回统一 1000" 400 1000
expect "非法 UTF-8 + 已登录管理员：数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [5/8] 正常创建 ----------
echo
echo "[5/8] default 管理员创建 alice（标准检查 2）"
USERS_BEFORE=$(db_count user)
AUDIT_BEFORE=$(db_count audit_log)
http POST "$URL" "$ADMIN_TOKEN" "$(user_body alice "$ALICE_PW")"
expect_code "创建 alice 成功" 200 0
ALICE_ID=$(jget 'd.get("data").get("id")')
expect "data 返回 id 和 username，不返回密码或哈希" \
  "$(jget 'json.dumps(d.get("data"), sort_keys=True, ensure_ascii=False)')" \
  "{\"id\": $ALICE_ID, \"username\": \"alice\"}"
expect "user 表恰好多 1 行" "$(db_count user)" "$((USERS_BEFORE + 1))"
expect "alice 的 tenant_id 来自令牌（default=1），其余默认字段正确" \
  "$(user_row 1 alice)" "$ALICE_ID|1|alice|NULL|1|0|NULL|NULL"
HASH=$(db "SELECT password_hash FROM user WHERE id=$ALICE_ID")
expect "密码以 argon2 哈希保存，不明文出现" \
  "$([ "${HASH:0:10}" = '$argon2id$' ] && echo yes || echo no)-$(db "SELECT count(*) FROM user WHERE id=$ALICE_ID AND password_hash LIKE '%$ALICE_PW%'")" \
  "yes-0"
expect "审计日志恰好多 1 条" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"
expect "审计记在操作人所在租户和账号下，动作、对象、内容正确" \
  "$(create_audit "$ALICE_ID")" \
  "1|$ADMIN_ID|user.create|user:$ALICE_ID|{\"username\":\"alice\"}"
expect "审计内容不含密码" "$(db "SELECT count(*) FROM audit_log WHERE target='user:$ALICE_ID' AND detail LIKE '%$ALICE_PW%'")" "0"
expect "新账号没有任何角色授权" "$(db "SELECT count(*) FROM role_grant WHERE user_id=$ALICE_ID")" "0"

login default alice "$ALICE_PW"
expect_code "alice 能用设置的密码登录" 200 0
ALICE_TOKEN=$LOGIN_TOKEN
http POST "$URL" "$ALICE_TOKEN" "$(user_body charlie "$BOB_PW")"
expect_code "alice 没有 perm:manage，不能继续创建账号" 403 1003
expect "alice 的被拒绝请求没有写入用户" "$(db "SELECT count(*) FROM user WHERE username='charlie'")" "0"

# 用户名首尾空格按现有登录规则 trim：创建 " alice " 与已有 alice 冲突
BEFORE=$(db_digest)
http POST "$URL" "$ADMIN_TOKEN" "$(user_body ' alice ' "$BOB_PW")"
expect_code "同租户用户名重复（含首尾空格）：1009" 409 1009
expect "提示说明用户名已存在" "$(jget "'已存在' in d.get('msg', '')")" "True"
expect "重复用户名时数据库完全不变（用户和审计都没有写入）" "$(db_digest)" "$BEFORE"

# ---------- [6/8] 跨租户同名与租户隔离 ----------
echo
echo "[6/8] 另一租户可以有同名账号；请求体伪造 tenant_id 无效（标准检查 4）"
DEFAULT_ALICE_BEFORE=$(db "SELECT * FROM user WHERE tenant_id=1 AND username='alice'")
DEFAULT_AUDIT_COUNT=$(db "SELECT count(*) FROM audit_log WHERE tenant_id=1")
http POST "$URL" "$ACME_TOKEN" \
  "{\"tenant_id\":1,\"username\":\"alice\",\"password\":\"$ALICE_PW\"}"
expect_code "acme 创建同名 alice 成功，即使 default 已有同名用户" 200 0
ACME_ALICE_ID=$(jget 'd.get("data").get("id")')
expect "acme alice 的 tenant_id=2，不是请求体伪造的 1" \
  "$(user_row 2 alice)" "$ACME_ALICE_ID|2|alice|NULL|1|0|NULL|NULL"
expect "default 的 alice 整行不变" \
  "$(db "SELECT * FROM user WHERE tenant_id=1 AND username='alice'")" "$DEFAULT_ALICE_BEFORE"
expect "default 租户的审计记录没有增加" \
  "$(db "SELECT count(*) FROM audit_log WHERE tenant_id=1")" "$DEFAULT_AUDIT_COUNT"
expect "acme 的审计记在 acme 租户和 acme 管理员名下" \
  "$(create_audit "$ACME_ALICE_ID")" \
  "2|$ACME_ADMIN_ID|user.create|user:$ACME_ALICE_ID|{\"username\":\"alice\"}"

http POST "$URL" "$ADMIN_TOKEN" \
  "{\"tenant_id\":2,\"username\":\"bob\",\"password\":\"$BOB_PW\"}"
expect_code "default 管理员创建 bob；请求体里的 tenant_id=2 被忽略" 200 0
BOB_ID=$(jget 'd.get("data").get("id")')
expect "bob 仍属于 default（tenant_id=1）" "$(user_row 1 bob)" "$BOB_ID|1|bob|NULL|1|0|NULL|NULL"
expect "acme 没有多出 bob" "$(db "SELECT count(*) FROM user WHERE tenant_id=2 AND username='bob'")" "0"

# ---------- [7/8] 审计与数据核对 ----------
echo
echo "[7/8] 每个成功创建都有独立审计，失败请求没有额外审计"
expect "user.create 审计共 3 条（default alice、acme alice、default bob）" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='user.create'")" "3"
expect "所有 user.create 审计都不含密码字段或明文密码" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='user.create' AND (detail LIKE '%password%' OR detail LIKE '%$ALICE_PW%' OR detail LIKE '%$BOB_PW%')")" "0"
expect "密码哈希各不相同（argon2 盐随机）" \
  "$(db "SELECT count(DISTINCT password_hash) FROM user WHERE username IN ('alice','bob')")" "3"
expect "令牌表没有因创建账号而变化：新账号只有登录后才产生令牌" \
  "$(db "SELECT count(*) FROM token WHERE user_id IN ($ALICE_ID,$ACME_ALICE_ID,$BOB_ID)")" "1"

# ---------- [8/8] 日志 ----------
echo
echo "[8/8] 服务日志不打印密码和令牌"
expect "服务日志有内容（否则下面的检查没有意义）" \
  "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "日志里没有明文密码" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$ALICE_PW" -e "$BOB_PW" "$SERVER_LOG")" "0"
expect "日志里没有令牌" \
  "$(grep -c -F -e "$ADMIN_TOKEN" -e "$NOBODY_TOKEN" -e "$ACME_TOKEN" -e "$ALICE_TOKEN" \
    -e "$SETUP_TOKEN" -e "$OFF_TOKEN" -e 'expired-token' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
