#!/usr/bin/env bash
# 节点 7：PUT /api/v1/users/{id}（重置密码、启用、停用）
# 验证：重置后哈希变化且新密码可登录、旧密码不行；停用后 status=0、该用户令牌被删除并立即 1001；
# 启用后 status=1、failed_count/locked_until 清零，旧令牌不会复活；不能停用自己（1009）；
# 跨租户目标 1004；无 perm:manage 1003；参数错误 1000；失败时全库不变；成功写审计且不含密码。
# 这个分支从 main 拉出，尚无节点 6 的 POST /users，所以测试账号直接复制管理员的密码哈希准备。
source "$(dirname "$0")/lib.sh"

build_server
report_init 07_update_user

new_work_dir n07
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
ACME_PW="Acme_123456"
ALICE_NEW_PW="AliceNew_654321"
BOB_NEW_PW="BobNew_654321"

# url <用户id>
url() { echo "/api/v1/users/$1"; }

# login <租户> <用户名> <密码>：结果放在 LOGIN_TOKEN
login() {
  local body
  body=$(printf '{"tenant": "%s", "username": "%s", "password": "%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# user_state <id>：状态、失败次数、锁定时间
user_state() {
  db "SELECT status||'|'||failed_count||'|'||ifnull(locked_until,'NULL') FROM user WHERE id=$1"
}

# hash_of <id>
hash_of() { db "SELECT password_hash FROM user WHERE id=$1"; }

# token_count_of <id>
token_count_of() { db "SELECT count(*) FROM token WHERE user_id=$1"; }

# audit_for <id>：user.update 审计行，按 id 排序
audit_for() {
  db "SELECT tenant_id||'|'||ifnull(user_id,'NULL')||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='user.update' AND target='user:$1' ORDER BY id"
}

# other_user_digest <排除的用户id>：其他用户整行内容，确保操作不波及别人
other_user_digest() {
  db "SELECT * FROM user WHERE id<>$1 ORDER BY id" | md5sum | cut -d' ' -f1
}

# ---------- [1/9] 准备 ----------
echo
echo "[1/9] 准备：两个租户、目标账号 alice/bob/nobody、各自令牌"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\": \"acme\", \"name\": \"ACME 公司\", \"admin_password\": \"$ACME_PW\"}"
expect_code "创建租户 acme" 200 0

login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")

for name in alice bob nobody; do
  db_exec "INSERT INTO user (tenant_id, username, password_hash)
           SELECT 1, '$name', password_hash FROM user WHERE id=$ADMIN_ID"
done
ALICE_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='alice'")
BOB_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='bob'")
NOBODY_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='nobody'")

login default alice "$TEST_ADMIN_PW"
expect_code "alice 初始密码可以登录" 200 0
ALICE_TOKEN_1=$LOGIN_TOKEN
login default alice "$TEST_ADMIN_PW"
expect_code "alice 第二个会话登录" 200 0
ALICE_TOKEN_2=$LOGIN_TOKEN
login default bob "$TEST_ADMIN_PW"
BOB_TOKEN=$LOGIN_TOKEN
login default nobody "$TEST_ADMIN_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

http PUT "$(url "$ALICE_ID")" "$NOBODY_TOKEN" '{"status":0}'
expect_code "准备确认：nobody 没有 perm:manage" 403 1003
expect "被拒绝后 alice 仍启用且令牌还在" \
  "$(user_state "$ALICE_ID")|$(token_count_of "$ALICE_ID")" "1|0|NULL|2"
expect "准备完成：目标 id 不是管理员自己" \
  "$([ "$ALICE_ID" != "$ADMIN_ID" ] && echo yes || echo no)" "yes"

# ---------- [2/9] 未登录、坏令牌、无权限 ----------
echo
echo "[2/9] 未登录 1001、无权限 1003；鉴权先于 id 和请求体解析"
BEFORE=$(db_digest)
http PUT "$(url "$ALICE_ID")" "" '{"status":0}'
expect_code "不带令牌" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http_raw PUT "/api/v1/users/%FF" "" "fffe"
expect_code "无令牌 + 非法 UTF-8 路径和请求体：仍返回统一 1001，而不是框架 400" 401 1001
expect "非法 UTF-8 + 未登录：数据库没有变化" "$(db_digest)" "$BEFORE"

http PUT "$(url not-an-id)" "no-such-token" "not-json"
expect_code "坏令牌 + 非法 id + 非法 JSON：仍返回 1001" 401 1001
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http PUT "$(url not-an-id)" "$NOBODY_TOKEN" "not-json"
expect_code "无权限 + 非法 id + 非法 JSON：仍返回 1003" 403 1003
http_raw PUT "/api/v1/users/%FF" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8 路径和请求体：仍返回统一 1003，而不是框架 400" 403 1003
expect "提示带权限码和根部门" "$(jget "'perm:manage' in d.get('msg', '') and '部门 1' in d.get('msg', '')")" "True"
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [3/9] 参数错误 ----------
echo
echo "[3/9] 参数缺失、非法 status、空密码、非法 id、非法 JSON：1000 且数据不变"
CASES=(
  "空请求体|"
  "空对象|{}"
  "只有未知字段|{\"tenant_id\":2}"
  "new_password 为 null 且无 status|{\"new_password\":null}"
  "new_password 为空|{\"new_password\":\"\"}"
  "status 为 2|{\"status\":2}"
  "status 为 -1|{\"status\":-1}"
  "status 为字符串|{\"status\":\"0\"}"
  "new_password 为数字|{\"new_password\":123}"
  "不是 JSON|{status:0}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}
  text=${item#*|}
  BEFORE=$(db_digest)
  http PUT "$(url "$ALICE_ID")" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库没有变化" "$(db_digest)" "$BEFORE"
done

BEFORE=$(db_digest)
http PUT "$(url abc)" "$ADMIN_TOKEN" '{"status":0}'
expect_code "用户 id 不是整数" 400 1000
expect "数据库没有变化" "$(db_digest)" "$BEFORE"
http_raw PUT "/api/v1/users/%FF" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8 路径和请求体：鉴权后返回统一 1000" 400 1000
expect "非法 UTF-8 + 管理员：数据库没有变化" "$(db_digest)" "$BEFORE"
http_raw PUT "$(url "$ALICE_ID")" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 合法 id + 非法 UTF-8 请求体：统一 1000" 400 1000
expect "数据库没有变化" "$(db_digest)" "$BEFORE"
http PUT "/api/v1/users/999999" "$ADMIN_TOKEN" '{"status":0}'
expect_code "本租户内不存在的用户" 404 1004
expect "数据库没有变化" "$(db_digest)" "$BEFORE"
http PUT "/api/v1/users/%39%39%39%39%39%39" "$ADMIN_TOKEN" '{"status":0}'
expect_code "合法百分号编码的 id 在鉴权后正常解码（999999 不存在，返回 1004 而不是 1000）" 404 1004
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [4/9] 跨租户 ----------
echo
echo "[4/9] 另一租户的管理员 id：1004，不暴露对象是否存在（标准检查 4）"
BEFORE=$(db_digest)
http PUT "$(url "$ACME_ADMIN_ID")" "$ADMIN_TOKEN" '{"status":0}'
expect_code "default 管理员操作 acme 的 admin" 404 1004
expect "acme 管理员状态和令牌不变" \
  "$(user_state "$ACME_ADMIN_ID")|$(token_count_of "$ACME_ADMIN_ID")" "1|0|NULL|1"
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

http PUT "$(url "$ALICE_ID")" "$ACME_TOKEN" '{"status":0}'
expect_code "acme 管理员操作 default 的 alice" 404 1004
expect "alice 状态和令牌不变" \
  "$(user_state "$ALICE_ID")|$(token_count_of "$ALICE_ID")" "1|0|NULL|2"
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [5/9] 不能停用自己 ----------
echo
echo "[5/9] 不能停用当前登录的自己：1009，密码也不会被同时修改"
ADMIN_HASH_BEFORE=$(hash_of "$ADMIN_ID")
BEFORE=$(db_digest)
http PUT "$(url "$ADMIN_ID")" "$ADMIN_TOKEN" \
  "{\"new_password\":\"ShouldNotApply_123\",\"status\":0}"
expect_code "管理员停用自己" 409 1009
expect "提示说明不能停用自己" "$(jget "'自己' in d.get('msg', '')")" "True"
expect "数据库完全不变（包括请求里的新密码）" "$(db_digest)" "$BEFORE"
expect "管理员仍启用且哈希不变" \
  "$(user_state "$ADMIN_ID")|$(hash_of "$ADMIN_ID")" "1|0|NULL|$ADMIN_HASH_BEFORE"

# ---------- [6/9] 重置密码 ----------
echo
echo "[6/9] 重置 alice 密码：哈希变化，新密码可登录，旧密码失败，已有令牌不失效"
OLD_ALICE_HASH=$(hash_of "$ALICE_ID")
OTHER_BEFORE=$(other_user_digest "$ALICE_ID")
AUDIT_BEFORE=$(db_count audit_log)
http PUT "$(url "$ALICE_ID")" "$ADMIN_TOKEN" \
  "{\"new_password\":\"$ALICE_NEW_PW\"}"
expect_code "管理员重置 alice 密码" 200 0
expect "data 返回 id 和 username" \
  "$(jget 'json.dumps(d.get("data"), sort_keys=True, ensure_ascii=False)')" \
  "{\"id\": $ALICE_ID, \"username\": \"alice\"}"
NEW_ALICE_HASH=$(hash_of "$ALICE_ID")
expect "password_hash 已变化" "$([ "$NEW_ALICE_HASH" != "$OLD_ALICE_HASH" ] && echo changed || echo same)" "changed"
expect "新哈希为 argon2，不含新密码明文" \
  "$([ "${NEW_ALICE_HASH:0:10}" = '$argon2id$' ] && echo yes || echo no)-$(db "SELECT count(*) FROM user WHERE id=$ALICE_ID AND password_hash LIKE '%$ALICE_NEW_PW%'")" \
  "yes-0"
expect "其他用户整行不变" "$(other_user_digest "$ALICE_ID")" "$OTHER_BEFORE"
expect "重置密码没有删除 alice 的已有令牌" "$(token_count_of "$ALICE_ID")" "2"
expect "审计多 1 条 user.update，记录 password_reset，不含密码" \
  "$(audit_for "$ALICE_ID")" \
  "1|$ADMIN_ID|user.update|user:$ALICE_ID|{\"changes\":[\"password_reset\"],\"username\":\"alice\"}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

http POST "$TENANTS_URL" "$ALICE_TOKEN_1" "not-json"
expect_code "重置密码后 alice 的旧令牌仍有效（无管理权限返回 1003，不是 1001）" 403 1003

login default alice "$TEST_ADMIN_PW"
expect_code "旧密码登录失败" 401 1001
login default alice "$ALICE_NEW_PW"
expect_code "新密码登录成功" 200 0
ALICE_TOKEN_3=$LOGIN_TOKEN

# ---------- [7/9] 停用 ----------
echo
echo "[7/9] 停用 alice：status=0，全部令牌删除并立即失效，其他用户不受影响"
# 人为写入失败次数和锁定时间，确认停用本身不会把它们误清零
db_exec "UPDATE user SET failed_count=5, locked_until=datetime('now','+10 minutes') WHERE id=$ALICE_ID"
OTHER_BEFORE=$(other_user_digest "$ALICE_ID")
http PUT "$(url "$ALICE_ID")" "$ADMIN_TOKEN" '{"status":0}'
expect_code "停用 alice" 200 0
expect "status=0；failed_count 和 locked_until 保留（启用时才清零）" \
  "$(db "SELECT status||'|'||failed_count||'|'||(locked_until IS NOT NULL) FROM user WHERE id=$ALICE_ID")" \
  "0|5|1"
expect "alice 的 3 个令牌行全部删除" "$(token_count_of "$ALICE_ID")" "0"
expect "其他用户整行不变" "$(other_user_digest "$ALICE_ID")" "$OTHER_BEFORE"
expect "bob 的令牌不受影响" "$(token_count_of "$BOB_ID")" "1"
expect "审计追加 disabled" \
  "$(audit_for "$ALICE_ID" | tail -1)" \
  "1|$ADMIN_ID|user.update|user:$ALICE_ID|{\"changes\":[\"disabled\"],\"username\":\"alice\"}"

BEFORE=$(db_digest)
http POST "$TENANTS_URL" "$ALICE_TOKEN_1" "not-json"
expect_code "停用后旧令牌立即返回 1001" 401 1001
expect "旧令牌请求没有改动数据库" "$(db_digest)" "$BEFORE"
http POST "$TENANTS_URL" "$ALICE_TOKEN_3" "not-json"
expect_code "停用后另一个旧令牌也立即返回 1001" 401 1001
login default alice "$ALICE_NEW_PW"
expect_code "停用期间即使密码正确也不能登录" 401 1001
expect "停用账号登录失败不增加令牌" "$(token_count_of "$ALICE_ID")" "0"

# ---------- [8/9] 启用、同时重置和停用 ----------
echo
echo "[8/9] 启用清零失败次数和锁定时间；旧令牌不复活；重置+停用可同时提交"
http PUT "$(url "$ALICE_ID")" "$ADMIN_TOKEN" '{"status":1}'
expect_code "启用 alice" 200 0
expect "status=1，failed_count=0，locked_until=NULL" "$(user_state "$ALICE_ID")" "1|0|NULL"
expect "启用不会恢复已删除的旧令牌" "$(token_count_of "$ALICE_ID")" "0"
expect "审计追加 enabled" \
  "$(audit_for "$ALICE_ID" | tail -1)" \
  "1|$ADMIN_ID|user.update|user:$ALICE_ID|{\"changes\":[\"enabled\"],\"username\":\"alice\"}"

http POST "$TENANTS_URL" "$ALICE_TOKEN_1" "not-json"
expect_code "启用后停用前的旧令牌仍然无效，需要重新登录" 401 1001
login default alice "$ALICE_NEW_PW"
expect_code "启用后用新密码重新登录成功" 200 0
ALICE_TOKEN_NEW=$LOGIN_TOKEN
expect "重新登录产生 1 个新令牌" "$(token_count_of "$ALICE_ID")" "1"

BOB_OLD_HASH=$(hash_of "$BOB_ID")
http PUT "$(url "$BOB_ID")" "$ADMIN_TOKEN" \
  "{\"new_password\":\"$BOB_NEW_PW\",\"status\":0}"
expect_code "同时重置 bob 密码并停用" 200 0
expect "bob 的密码哈希已变化" "$([ "$(hash_of "$BOB_ID")" != "$BOB_OLD_HASH" ] && echo changed || echo same)" "changed"
expect "bob 已停用且令牌删除" \
  "$(db "SELECT status FROM user WHERE id=$BOB_ID")|$(token_count_of "$BOB_ID")" "0|0"
expect "审计的 changes 按重置、停用顺序记录" \
  "$(audit_for "$BOB_ID")" \
  "1|$ADMIN_ID|user.update|user:$BOB_ID|{\"changes\":[\"password_reset\",\"disabled\"],\"username\":\"bob\"}"
login default bob "$BOB_NEW_PW"
expect_code "bob 停用期间新密码也不能登录" 401 1001

# 对一个正常账号单独执行 status=1，也会按规则清零失败次数和锁定时间
db_exec "UPDATE user SET failed_count=4, locked_until=datetime('now','+5 minutes') WHERE id=$NOBODY_ID"
http PUT "$(url "$NOBODY_ID")" "$ADMIN_TOKEN" '{"status":1}'
expect_code "对启用中的 nobody 执行 status=1" 200 0
expect "失败次数和锁定时间同样被清零" "$(user_state "$NOBODY_ID")" "1|0|NULL"

# ---------- [9/9] 日志 ----------
echo
echo "[9/9] 日志不打印密码、哈希和令牌"
expect "服务日志有内容（否则下面的检查没有意义）" \
  "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "日志里没有明文密码" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$ALICE_NEW_PW" -e "$BOB_NEW_PW" \
    -e 'ShouldNotApply_123' "$SERVER_LOG")" "0"
expect "日志里没有密码哈希" \
  "$(grep -c -F -e "$OLD_ALICE_HASH" -e "$NEW_ALICE_HASH" -e "$ADMIN_HASH_BEFORE" "$SERVER_LOG")" "0"
expect "日志里没有令牌" \
  "$(grep -c -F -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$BOB_TOKEN" \
    -e "$ALICE_TOKEN_1" -e "$ALICE_TOKEN_2" -e "$ALICE_TOKEN_3" -e "$ALICE_TOKEN_NEW" \
    -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
