#!/usr/bin/env bash
# 节点 8：POST /api/v1/roles（新建角色）
# 验证：role/role_permission/审计正确；同租户重名 1009；未知、重复、空权限码 1000；
# 任一项非法时整单不写入；另一租户可同名；伪造 tenant_id 无效；无 perm:manage 返回 1003。
source "$(dirname "$0")/lib.sh"

build_server
report_init 08_create_role

new_work_dir n08
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/roles
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ACME_PW="Acme_123456"

login() {
  local body
  body=$(printf '{"tenant": "%s", "username": "%s", "password": "%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# role_row <租户> <名称>
role_row() {
  db "SELECT id||'|'||tenant_id||'|'||name||'|'||builtin FROM role WHERE tenant_id=$1 AND name='$2'"
}

# role_perms <角色id>：按权限码排序，逗号连接
role_perms() {
  db "SELECT group_concat(code, ',') FROM (SELECT code FROM role_permission WHERE role_id=$1 ORDER BY code)"
}

# role_audit <角色id>
role_audit() {
  db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='role.create' AND target='role:$1'"
}

# role_body <名称> <权限码 JSON 数组>
role_body() { printf '{"name":"%s","permission_codes":%s}' "$1" "$2"; }

echo
echo "[1/6] 准备：default/acme 管理员、无授权账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME 公司\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")
http POST "$USERS_URL" "$ADMIN_TOKEN" '{"username":"nobody","password":"Nobody_123456"}'
expect_code "创建无授权账号 nobody" 200 0
login default nobody "Nobody_123456"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 未登录、坏令牌、无权限：1001/1003，先鉴权后解析"
BEFORE=$(db_digest)
http POST "$URL" "" "$(role_body HR '["contact:read"]')"
expect_code "无令牌" 401 1001
http_raw POST "$URL" "" "fffe"
expect_code "无令牌 + 非法 UTF-8：仍为统一 1001" 401 1001
http POST "$URL" "no-such-token" "not-json"
expect_code "坏令牌 + 非法 JSON：仍为 1001" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

http POST "$URL" "$NOBODY_TOKEN" "$(role_body HR '["contact:read"]')"
expect_code "nobody 没有 perm:manage" 403 1003
http_raw POST "$URL" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为统一 1003" 403 1003
expect "无权限请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 参数错误：1000，角色、权限、审计都不增加"
CASES=(
  "请求体为空|"
  "不是 JSON|{name:HR}"
  "缺少 name|{\"permission_codes\":[]}"
  "name 为空|{\"name\":\"\",\"permission_codes\":[]}"
  "name 只有空格|{\"name\":\"  \",\"permission_codes\":[]}"
  "name 为数字|{\"name\":123,\"permission_codes\":[]}"
  "缺少 permission_codes|{\"name\":\"HR\"}"
  "permission_codes 不是数组|{\"name\":\"HR\",\"permission_codes\":\"contact:read\"}"
  "权限码不是字符串|{\"name\":\"HR\",\"permission_codes\":[1]}"
  "未知权限码|{\"name\":\"HR\",\"permission_codes\":[\"no:such\"]}"
  "权限码为空字符串|{\"name\":\"HR\",\"permission_codes\":[\"\"]}"
  "权限码只有空格|{\"name\":\"HR\",\"permission_codes\":[\"  \"]}"
  "权限码重复|{\"name\":\"HR\",\"permission_codes\":[\"contact:read\",\"contact:read\"]}"
  "trim 后重复|{\"name\":\"HR\",\"permission_codes\":[\"contact:read\",\" contact:read \"]}"
  "混合合法与非法权限码|{\"name\":\"HR\",\"permission_codes\":[\"contact:read\",\"no:such\"]}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}
  text=${item#*|}
  BEFORE=$(db_digest)
  http POST "$URL" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
http_raw POST "$URL" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8：统一 1000" 400 1000

echo
echo "[4/6] 正常创建：角色、权限行、审计逐字段核对"
ROLES_BEFORE=$(db_count role)
RP_BEFORE=$(db_count role_permission)
AUDIT_BEFORE=$(db_count audit_log)
http POST "$URL" "$ADMIN_TOKEN" \
  "$(role_body '  HR  ' '["perm:manage","contact:read","contact:readx"]' )"
# 上面故意放未知码，确认事务回滚后再发合法请求
expect_code "含未知权限码的创建失败且无部分写入" 400 1000
expect "失败后 role/role_permission/审计均不增加" \
  "$(db_count role)|$(db_count role_permission)|$(db_count audit_log)" \
  "$ROLES_BEFORE|$RP_BEFORE|$AUDIT_BEFORE"

http POST "$URL" "$ADMIN_TOKEN" \
  "$(role_body '  HR  ' '["perm:manage","contact:read","audit:read"]')"
expect_code "创建 HR 成功（名称 trim、权限码排序）" 200 0
ROLE_ID=$(jget 'd.get("data").get("id")')
expect "响应字段正确" \
  "$(jget 'json.dumps(d.get("data"), sort_keys=True, ensure_ascii=False)')" \
  "{\"builtin\": false, \"id\": $ROLE_ID, \"name\": \"HR\", \"permission_codes\": [\"audit:read\", \"contact:read\", \"perm:manage\"]}"
expect "role 表多 1 行，名称已 trim、builtin=0" "$(role_row 1 HR)" "$ROLE_ID|1|HR|0"
expect "role_permission 恰好 3 行" "$(role_perms "$ROLE_ID")" "audit:read,contact:read,perm:manage"
expect "审计多 1 条，操作人/对象/detail 正确" \
  "$(role_audit "$ROLE_ID")" \
  "1|$ADMIN_ID|role.create|role:$ROLE_ID|{\"name\":\"HR\",\"permission_codes\":[\"audit:read\",\"contact:read\",\"perm:manage\"]}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

http POST "$URL" "$ADMIN_TOKEN" "$(role_body empty_role '[]')"
expect_code "允许创建不带任何权限码的空角色" 200 0
EMPTY_ID=$(jget 'd.get("data").get("id")')
expect "空角色没有 role_permission 行" "$(db "SELECT count(*) FROM role_permission WHERE role_id=$EMPTY_ID")" "0"

echo
echo "[5/6] 同租户重名与跨租户隔离"
BEFORE=$(db_digest)
http POST "$URL" "$ADMIN_TOKEN" "$(role_body HR '["contact:write"]')"
expect_code "同租户角色名重复" 409 1009
expect "提示角色名已存在" "$(jget "'已存在' in d.get('msg','')")" "True"
http POST "$URL" "$ADMIN_TOKEN" "$(role_body ' HR ' '["contact:write"]')"
expect_code "trim 后重名也返回 1009" 409 1009
expect "重名失败后数据库不变（权限行不会挂到旧角色）" "$(db_digest)" "$BEFORE"

http POST "$URL" "$ACME_TOKEN" \
  "{\"tenant_id\":1,\"name\":\"HR\",\"permission_codes\":[\"contact:read\"]}"
expect_code "acme 可创建同名 HR，忽略伪造的 tenant_id=1" 200 0
ACME_ROLE_ID=$(jget 'd.get("data").get("id")')
expect "acme HR 属于租户 2" "$(role_row 2 HR)" "$ACME_ROLE_ID|2|HR|0"
expect "default HR 的权限行没有被 acme 请求修改" \
  "$(role_perms "$ROLE_ID")" "audit:read,contact:read,perm:manage"
expect "acme 审计记在租户 2 和 acme 管理员名下" \
  "$(role_audit "$ACME_ROLE_ID")" \
  "2|$ACME_ADMIN_ID|role.create|role:$ACME_ROLE_ID|{\"name\":\"HR\",\"permission_codes\":[\"contact:read\"]}"

echo
echo "[6/6] 日志不打印敏感信息"
expect "日志包含启动记录" "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
