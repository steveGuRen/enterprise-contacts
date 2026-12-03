#!/usr/bin/env bash
# 节点 3：POST /api/v1/auth/login（登录）
# 验证：登录成功后令牌可用、登录信息和审计日志被正确写入；密码错误会计失败次数；
# 连续失败 5 次锁定 10 分钟；租户编码或用户名不存在时不提示是哪一项错；
# 两个租户的同名账号互不混淆；用节点 2 的接口建的租户可以登录。
# 它是公开接口，不做标准检查里的 1（未登录）、3（无权限）；标准检查 4 的形式是「同名账号各归各的租户」。
source "$(dirname "$0")/lib.sh"

build_server
report_init 03_login

new_work_dir n03
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/auth/login
ACME_PW="Acme_123456"
WRONG_PW="Wrong_123456"

# body <租户编码> <用户名> <密码>：拼出登录请求体
body() {
  printf '{"tenant": "%s", "username": "%s", "password": "%s"}' "$1" "$2" "$3"
}

# state <租户id> <用户名>：账号的 连续失败次数|是否在锁定期内（1 是，0 否）
state() {
  db "SELECT failed_count||'|'||(locked_until IS NOT NULL AND locked_until > datetime('now')) FROM user WHERE tenant_id=$1 AND username='$2'"
}

# token_owner <令牌>：令牌对应的 用户id|租户id
token_owner() {
  db "SELECT t.user_id||'|'||u.tenant_id FROM token t JOIN user u ON u.id=t.user_id WHERE t.token='$1'"
}

# ---------- [1/9] 准备 ----------
echo
echo "[1/9] 准备：用节点 2 的接口创建租户 acme，并准备几个测试账号"
SETUP_TOKEN=$(new_token 1)
http POST /api/v1/tenants "$SETUP_TOKEN" "{\"code\": \"acme\", \"name\": \"ACME 公司\", \"admin_password\": \"$ACME_PW\"}"
expect_code "管理员创建租户 acme" 200 0
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")
expect "acme 的管理员账号已建好（id=2）" "$ACME_ADMIN_ID" "2"
# lockme、off：默认租户里的账号，密码与管理员相同；off 是已停用的账号
db_exec "INSERT INTO user (tenant_id, username, password_hash) SELECT 1, 'lockme', password_hash FROM user WHERE id=1"
db_exec "INSERT INTO user (tenant_id, username, password_hash, status) SELECT 1, 'off', password_hash, 0 FROM user WHERE id=1"
expect "准备完成时还没有登录令牌（除脚本自己写入的 1 个）" "$(db_count token)" "1"
SETUP_AUDIT=$(db_count audit_log)

# ---------- [2/9] 正常登录 ----------
echo
echo "[2/9] 用 default / admin 登录（标准检查 2）"
http POST $URL "" "$(body default admin "$TEST_ADMIN_PW")"
expect_code "登录成功" 200 0
expect "data 里只有 token 一个字段" "$(jget 'sorted(d.get("data").keys())')" "['token']"
TOKEN_DEFAULT=$(jget 'd.get("data").get("token")')
expect "令牌是 64 个十六进制字符（32 字节）" \
  "$(printf '%s' "$TOKEN_DEFAULT" | grep -cE '^[0-9a-f]{64}$')" "1"
expect "token 表新增 1 行：属于 admin（id=1），有效期约 7 天，令牌与返回的一致" \
  "$(db "SELECT user_id||'|'||(expires_at > datetime('now', '+6 days') AND expires_at <= datetime('now', '+7 days'))||'|'||length(token) FROM token WHERE token='$TOKEN_DEFAULT'")" \
  "1|1|64"
expect "token 表共 2 行（脚本写入的 1 个 + 登录得到的 1 个）" "$(db_count token)" "2"
expect "最近登录时间被更新为刚刚" \
  "$(db "SELECT (last_login_at IS NOT NULL) AND (julianday('now') - julianday(last_login_at)) * 86400 < 60 FROM user WHERE id=1")" "1"
expect "连续失败次数为 0，没有被锁定" "$(state 1 admin)" "0|0"
expect "审计日志多 1 条登录记录：记在账号所属的租户名下，操作人是本人，不含密码" \
  "$(db "SELECT tenant_id||'|'||ifnull(user_id,'NULL')||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='auth.login'")" \
  '1|1|auth.login|user:1|{"username":"admin"}'
expect "审计日志共 $((SETUP_AUDIT + 1)) 条" "$(db_count audit_log)" "$((SETUP_AUDIT + 1))"
http POST /api/v1/tenants "$TOKEN_DEFAULT" "not-json"
expect_code "用登录得到的令牌访问需要登录的接口：通过登录检查（返回的是参数错误，不是未登录）" 400 1000

# ---------- [3/9] 用新建的租户登录 ----------
echo
echo "[3/9] 用 acme / admin 和创建租户时设置的密码登录"
http POST $URL "" "$(body acme admin "$ACME_PW")"
expect_code "登录成功" 200 0
TOKEN_ACME=$(jget 'd.get("data").get("token")')
expect "令牌属于 acme 的 admin（id=2，租户 2）" "$(token_owner "$TOKEN_ACME")" "2|2"
expect "审计日志再多 1 条，记在 acme 租户名下" \
  "$(db "SELECT tenant_id||'|'||ifnull(user_id,'NULL')||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='auth.login' ORDER BY id" | tail -1)" \
  '2|2|auth.login|user:2|{"username":"admin"}'
http POST /api/v1/tenants "$TOKEN_ACME" "not-json"
expect_code "acme 管理员的令牌能通过登录检查（返回无权限，是因为 acme 不是默认租户）" 403 1003

# ---------- [4/9] 密码错误 ----------
echo
echo "[4/9] 密码错误"
BEFORE_TOKENS=$(db_count token)
BEFORE_AUDIT=$(db_count audit_log)
http POST $URL "" "$(body default admin "$WRONG_PW")"
expect_code "密码错误" 401 1001
expect "连续失败次数加 1" "$(state 1 admin)" "1|0"
expect "没有新增令牌" "$(db_count token)" "$BEFORE_TOKENS"
expect "登录失败不写审计日志" "$(db_count audit_log)" "$BEFORE_AUDIT"
http POST $URL "" "$(body default admin "$TEST_ADMIN_PW")"
expect_code "密码正确后登录成功" 200 0
expect "登录成功后连续失败次数归零" "$(state 1 admin)" "0|0"

# ---------- [5/9] 连续失败 5 次锁定 ----------
echo
echo "[5/9] 连续失败 5 次后锁定 10 分钟"
for n in 1 2 3 4; do
  http POST $URL "" "$(body default lockme "$WRONG_PW")"
  expect_code "lockme 第 $n 次密码错误" 401 1001
  expect "lockme 第 $n 次失败后：连续失败 $n 次，未锁定" "$(state 1 lockme)" "$n|0"
done
BEFORE_TOKENS=$(db_count token)
http POST $URL "" "$(body default lockme "$WRONG_PW")"
expect_code "lockme 第 5 次密码错误" 401 1001
expect "第 5 次失败后：连续失败 5 次，已被锁定" "$(state 1 lockme)" "5|1"
expect "锁定时间约为 10 分钟后" \
  "$(db "SELECT CASE WHEN (julianday(locked_until) - julianday('now')) * 1440 >= 9.9 THEN 'about-10-min' ELSE 'wrong:' || locked_until END FROM user WHERE username='lockme'")" \
  "about-10-min"
http POST $URL "" "$(body default lockme "$TEST_ADMIN_PW")"
expect_code "锁定期间密码正确也被拒绝" 401 1001
expect "提示里说明了账号被锁定" "$(jget "'锁定' in d.get('msg', '')")" "True"
expect "锁定期间的尝试不再累加失败次数" "$(state 1 lockme)" "5|1"
expect "锁定期间没有新增令牌" "$(db_count token)" "$BEFORE_TOKENS"
expect "锁定只针对这个账号：admin 不受影响" "$(state 1 admin)" "0|0"

# ---------- [6/9] 锁定时间过后 ----------
echo
echo "[6/9] 锁定时间过后可以重新登录"
# 不真的等 10 分钟：把锁定时间改成已经过去
db_exec "UPDATE user SET locked_until = datetime('now', '-1 second') WHERE username='lockme'"
expect "锁定时间已过去：不再处于锁定期" "$(state 1 lockme)" "5|0"
http POST $URL "" "$(body default lockme "$TEST_ADMIN_PW")"
expect_code "lockme 用正确密码登录成功" 200 0
expect "登录成功后失败次数归零，锁定时间被清除" \
  "$(db "SELECT failed_count||'|'||ifnull(locked_until,'NULL') FROM user WHERE username='lockme'")" "0|NULL"

# ---------- [7/9] 租户编码或用户名不存在 ----------
echo
echo "[7/9] 租户编码或用户名不存在时不提示是哪一项错"
BEFORE=$(db_digest)
http POST $URL "" "$(body no-such-tenant admin "$TEST_ADMIN_PW")"
expect_code "租户编码不存在" 401 1001
MSG_TENANT=$(jget 'd.get("msg")')
expect "数据库没有变化" "$(db_digest)" "$BEFORE"
http POST $URL "" "$(body default no-such-user "$TEST_ADMIN_PW")"
expect_code "用户名不存在" 401 1001
MSG_USER=$(jget 'd.get("msg")')
expect "数据库没有变化" "$(db_digest)" "$BEFORE"
http POST $URL "" "$(body default admin "$WRONG_PW")"
expect_code "密码错误（用来比较提示文字）" 401 1001
MSG_PASSWORD=$(jget 'd.get("msg")')
expect "三种失败的提示完全相同" "$MSG_TENANT|$MSG_USER|$MSG_PASSWORD" "$MSG_TENANT|$MSG_TENANT|$MSG_TENANT"
# 上面这次密码错误让 admin 的失败次数加了 1，所以从这里重新取比对基准
BEFORE=$(db_digest)
http POST $URL "" "$(body acme no-such-user "$TEST_ADMIN_PW")"
expect_code "账号只在本租户内查找：acme 里没有这个用户名" 401 1001
expect "以上请求都没有改动数据库" "$(db_digest)" "$BEFORE"

# ---------- [8/9] 两个租户的同名账号 ----------
echo
echo "[8/9] 两个租户都有 admin，各自登录后拿到的令牌对应不同的租户（标准检查 4）"
expect "两个令牌不相同" "$([ "$TOKEN_DEFAULT" != "$TOKEN_ACME" ] && echo different || echo same)" "different"
expect "default 的令牌对应 1|1，acme 的令牌对应 2|2" \
  "$(printf '%s\n%s\n' "$(token_owner "$TOKEN_DEFAULT")" "$(token_owner "$TOKEN_ACME")" | tr '\n' ' ')" \
  "1|1 2|2 "

# ---------- [9/9] 停用的账号、参数非法、日志 ----------
echo
echo "[9/9] 已停用的账号、参数非法（标准检查 5）、日志里没有敏感信息"
BEFORE_TOKENS=$(db_count token)
http POST $URL "" "$(body default off "$TEST_ADMIN_PW")"
expect_code "已停用的账号即使密码正确也不能登录" 401 1001
expect "提示里说明了账号被停用" "$(jget "'停用' in d.get('msg', '')")" "True"
expect "没有为停用的账号签发令牌" "$(db_count token)" "$BEFORE_TOKENS"

while IFS= read -r case; do
  label=${case%%|*}
  text=${case#*|}
  BEFORE=$(db_digest)
  http POST $URL "" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库没有变化" "$(db_digest)" "$BEFORE"
done <<'CASES'
缺少 tenant 字段|{"username": "admin", "password": "Admin_123456"}
租户编码为空|{"tenant": "", "username": "admin", "password": "Admin_123456"}
用户名只有空格|{"tenant": "default", "username": "   ", "password": "Admin_123456"}
密码为空|{"tenant": "default", "username": "admin", "password": ""}
不是 JSON|{tenant: default}
字段类型不对（password 是数字）|{"tenant": "default", "username": "admin", "password": 123}
CASES
BEFORE=$(db_digest)
http POST $URL "" ""
expect_code "请求体为空" 400 1000
expect "请求体为空：数据库没有变化" "$(db_digest)" "$BEFORE"

expect "服务日志有内容（否则下面的检查没有意义）" \
  "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "服务日志里没有明文密码" "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$WRONG_PW" "$SERVER_LOG")" "0"
expect "服务日志里没有令牌" "$(grep -c -F -e "$TOKEN_DEFAULT" -e "$TOKEN_ACME" "$SERVER_LOG")" "0"
stop_server

# ---------- 汇总 ----------
echo
echo "汇总"
report_finish
