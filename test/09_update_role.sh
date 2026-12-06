#!/usr/bin/env bash
# 节点 9：PUT /api/v1/roles/{id}（修改角色名称和权限码）
# 验证：名称和权限集合整体替换；去掉的删除、新增的插入；空数组可清空；
# 重名 1009、内置 super_admin 1009、跨租户/不存在 1004、非法权限码 1000，失败时数据不变；
# 修改后已有 role_grant 立即按新权限生效；审计只记录最终名称和权限码。
source "$(dirname "$0")/lib.sh"

build_server
report_init 09_update_role

new_work_dir n09
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

ROLES=/api/v1/roles
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
GRANTS_URL=/api/v1/grants
ACME_PW="Acme_123456"
CLERK_PW="Clerk_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

role_row() { db "SELECT id||'|'||tenant_id||'|'||name||'|'||builtin FROM role WHERE id=$1"; }
role_perms() { db "SELECT group_concat(code, ',') FROM (SELECT code FROM role_permission WHERE role_id=$1 ORDER BY code)"; }
audit_rows() { db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='role.update' AND target='role:$1' ORDER BY id"; }
role_body() { printf '{"name":"%s","permission_codes":%s}' "$1" "$2"; }

echo
echo "[1/7] 准备：普通角色、第二个角色、被授权的普通用户"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN

http POST "$ROLES" "$ADMIN_TOKEN" '{"name":"HR","permission_codes":["contact:read","audit:read"]}'
expect_code "创建 HR" 200 0
HR_ID=$(jget 'd.get("data").get("id")')
http POST "$ROLES" "$ADMIN_TOKEN" '{"name":"Other","permission_codes":["contact:write"]}'
expect_code "创建 Other" 200 0
OTHER_ID=$(jget 'd.get("data").get("id")')
http POST "$ROLES" "$ACME_TOKEN" '{"name":"HR","permission_codes":["contact:read"]}'
expect_code "acme 创建同名 HR" 200 0
ACME_HR_ID=$(jget 'd.get("data").get("id")')
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")

http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"clerk\",\"password\":\"$CLERK_PW\"}"
expect_code "创建 clerk" 200 0
CLERK_ID=$(jget 'd.get("data").get("id")')
# 节点 12 才提供授权接口，这里直接按表结构准备一条根部门授权
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$CLERK_ID,$HR_ID,$ROOT,2,$ADMIN_ID)"
login default clerk "$CLERK_PW"
CLERK_TOKEN=$LOGIN_TOKEN
SUPER_ID=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='super_admin'")

echo
echo "[2/7] 未登录、无权限、非法 id 和非法 UTF-8 的顺序"
BEFORE=$(db_digest)
http PUT "$ROLES/$HR_ID" "" "$(role_body HR '[]')"
expect_code "无令牌" 401 1001
http_raw PUT "$ROLES/%FF" "" "fffe"
expect_code "无令牌 + 非法路径/UTF-8：统一 1001" 401 1001
http PUT "$ROLES/%FF" "$CLERK_TOKEN" "{}"
expect_code "clerk 无 perm:manage：1003 优先于非法 id" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/7] 参数错误、目标不存在、跨租户、内置角色：数据不变"
CASES=(
  "空请求体|"
  "空对象|{}"
  "缺少 name|{\"permission_codes\":[]}"
  "缺少权限码|{\"name\":\"HR\"}"
  "name 为空|{\"name\":\"  \",\"permission_codes\":[]}"
  "权限码不是数组|{\"name\":\"HR\",\"permission_codes\":\"contact:read\"}"
  "未知权限码|{\"name\":\"HR\",\"permission_codes\":[\"no:such\"]}"
  "重复权限码|{\"name\":\"HR\",\"permission_codes\":[\"contact:read\",\" contact:read \"]}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}; text=${item#*|}; BEFORE=$(db_digest)
  http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
BEFORE=$(db_digest)
http PUT "$ROLES/abc" "$ADMIN_TOKEN" '{"name":"HR","permission_codes":[]}'
expect_code "角色 id 非整数" 400 1000
http_raw PUT "$ROLES/%FF" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8 路径和请求体：统一 1000" 400 1000
http PUT "$ROLES/999999" "$ADMIN_TOKEN" '{"name":"X","permission_codes":[]}'
expect_code "不存在的角色" 404 1004
http PUT "$ROLES/$ACME_HR_ID" "$ADMIN_TOKEN" '{"name":"Hacked","permission_codes":[]}'
expect_code "跨租户修改角色：1004" 404 1004
expect "失败请求后数据库不变" "$(db_digest)" "$BEFORE"

BEFORE=$(db_digest)
SUPER_PERMS=$(role_perms "$SUPER_ID")
http PUT "$ROLES/$SUPER_ID" "$ADMIN_TOKEN" '{"name":"super_admin2","permission_codes":[]}'
expect_code "修改内置 super_admin：1009" 409 1009
expect "内置角色名称、权限和其他数据全部不变" "$(db_digest)" "$BEFORE"
expect "super_admin 仍有 6 个权限码" "$(role_perms "$SUPER_ID")" "$SUPER_PERMS"

echo
echo "[4/7] 正常更新：改名、删旧权限、加新权限"
AUDIT_BEFORE=$(db_count audit_log)
http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" \
  "$(role_body '  HR Renamed  ' '["perm:manage","contact:write","contact:read"]')"
expect_code "更新成功（名称 trim、权限排序）" 200 0
expect "响应返回最终集合" \
  "$(jget 'json.dumps(d.get("data"),sort_keys=True,ensure_ascii=False)')" \
  "{\"builtin\": false, \"id\": $HR_ID, \"name\": \"HR Renamed\", \"permission_codes\": [\"contact:read\", \"contact:write\", \"perm:manage\"]}"
expect "role 行名称已改，tenant_id/builtin 不变" "$(role_row "$HR_ID")" "$HR_ID|1|HR Renamed|0"
expect "权限集合与请求完全一致，旧的 audit:read 已删除" \
  "$(role_perms "$HR_ID")" "contact:read,contact:write,perm:manage"
expect "审计新增 1 条，记录最终名称和权限" \
  "$(audit_rows "$HR_ID")" \
  "1|$ADMIN_ID|role.update|role:$HR_ID|{\"name\":\"HR Renamed\",\"permission_codes\":[\"contact:read\",\"contact:write\",\"perm:manage\"]}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

echo
echo "[5/7] 重名与非法更新整体回滚"
BEFORE=$(db_digest)
http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" "$(role_body Other '["audit:read"]')"
expect_code "改成同租户已有角色名：1009" 409 1009
expect "重名失败时名称、权限和审计均不变" "$(db_digest)" "$BEFORE"
http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" \
  '{"name":"HR Renamed","permission_codes":["contact:write","no:such"]}'
expect_code "权限列表中混入未知码：1000" 400 1000
expect "未知码失败时原权限集合没有被先删后插破坏" "$(db_digest)" "$BEFORE"

echo
echo "[6/7] 空集合、自身名称不变、跨租户同名、授权即时生效"
http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" \
  "$(role_body 'HR Renamed' '["contact:read","contact:write","perm:manage"]')"
expect_code "名称不变、权限不变的更新允许" 200 0
http PUT "$ROLES/$ACME_HR_ID" "$ACME_TOKEN" \
  "$(role_body 'HR Renamed' '[]')"
expect_code "acme 可以使用与 default 相同的新名称（跨租户同名允许）" 200 0

# clerk 的授权仍指向 HR_ID。当前 HR 有 perm:manage，所以能管理角色。
http POST "$ROLES" "$CLERK_TOKEN" '{"name":"ByClerk","permission_codes":[]}'
expect_code "增加 perm:manage 后，clerk 的已有授权立即生效" 200 0
http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" "$(role_body 'HR Renamed' '["contact:read"]')"
expect_code "移除 perm:manage 和 contact:write" 200 0
http POST "$ROLES" "$CLERK_TOKEN" '{"name":"ByClerk2","permission_codes":[]}'
expect_code "权限移除后，clerk 再调用需要 perm:manage 的接口返回 1003" 403 1003
expect "clerk 的 role_grant 行仍在（本节点不改授权）" \
  "$(db "SELECT count(*) FROM role_grant WHERE user_id=$CLERK_ID AND role_id=$HR_ID")" "1"

http PUT "$ROLES/$HR_ID" "$ADMIN_TOKEN" "$(role_body 'HR Renamed' '[]')"
expect_code "空权限数组可以清空全部权限" 200 0
expect "role_permission 中该角色为 0 行" "$(db "SELECT count(*) FROM role_permission WHERE role_id=$HR_ID")" "0"

echo
echo "[7/7] 日志检查"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$CLERK_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$CLERK_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
