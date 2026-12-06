#!/usr/bin/env bash
# 节点 10：DELETE /api/v1/roles/{id}
# 验证：role 行删除，role_permission/role_grant 级联删除；被删授权立即失去 perm:manage；
# 内置 super_admin 1009；跨租户/不存在 1004；重复删除 1004；无权限 1003；非法 id 1000；
# 失败请求全库不变；成功写 role.delete 审计，data=null。
source "$(dirname "$0")/lib.sh"

build_server
report_init 10_delete_role

new_work_dir n10
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

ROLES=/api/v1/roles
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ACME_PW="Acme_123456"
CLERK_PW="Clerk_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

role_exists() { db "SELECT count(*) FROM role WHERE id=$1"; }
rp_count() { db "SELECT count(*) FROM role_permission WHERE role_id=$1"; }
grant_count() { db "SELECT count(*) FROM role_grant WHERE role_id=$1"; }
audit_last() { db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='role.delete' AND target='role:$1' ORDER BY id DESC LIMIT 1"; }

echo
echo "[1/6] 准备：两个可删除角色，其中一个已授权给 clerk"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN

http POST "$ROLES" "$ADMIN_TOKEN" '{"name":"ToDelete","permission_codes":["perm:manage","contact:read"]}'
expect_code "创建 ToDelete" 200 0
ROLE_ID=$(jget 'd.get("data").get("id")')
http POST "$ROLES" "$ADMIN_TOKEN" '{"name":"Keep","permission_codes":["contact:read"]}'
expect_code "创建 Keep" 200 0
KEEP_ID=$(jget 'd.get("data").get("id")')
http POST "$ROLES" "$ACME_TOKEN" '{"name":"ToDelete","permission_codes":["contact:read"]}'
expect_code "acme 创建同名角色" 200 0
ACME_ROLE_ID=$(jget 'd.get("data").get("id")')

http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"clerk\",\"password\":\"$CLERK_PW\"}"
expect_code "创建 clerk" 200 0
CLERK_ID=$(jget 'd.get("data").get("id")')
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$CLERK_ID,$ROLE_ID,$ROOT,2,$ADMIN_ID)"
GRANT_ID=$(db "SELECT id FROM role_grant WHERE role_id=$ROLE_ID")
login default clerk "$CLERK_PW"
CLERK_TOKEN=$LOGIN_TOKEN
SUPER_ID=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='super_admin'")
expect "删除前：角色有 2 条权限、1 条授权" "$(rp_count "$ROLE_ID")|$(grant_count "$ROLE_ID")" "2|1"
http POST "$ROLES" "$CLERK_TOKEN" '{"name":"BeforeDelete","permission_codes":[]}'
expect_code "删除前 clerk 凭该角色的 perm:manage 可以创建角色" 200 0

echo
echo "[2/6] 未登录、无权限、非法 id：1001/1003/1000"
BEFORE=$(db_digest)
http DELETE "$ROLES/$ROLE_ID"
expect_code "无令牌" 401 1001
http_raw DELETE "$ROLES/%FF" "" "fffe"
expect_code "无令牌 + 非法路径：统一 1001" 401 1001
http DELETE "$ROLES/$SUPER_ID" "$CLERK_TOKEN"
expect_code "clerk 有 perm:manage，因此这里进入业务检查（内置角色 1009），不是 1003" 409 1009
# 用没有授权的 nobody 验证 1003
http POST "$USERS_URL" "$ADMIN_TOKEN" '{"username":"nobody","password":"Nobody_123456"}'
expect_code "创建 nobody" 200 0
login default nobody "Nobody_123456"
NOBODY_TOKEN=$LOGIN_TOKEN
BEFORE=$(db_digest)
http DELETE "$ROLES/$ROLE_ID" "$NOBODY_TOKEN"
expect_code "没有 perm:manage 的 nobody：1003" 403 1003
http_raw DELETE "$ROLES/%FF" "$NOBODY_TOKEN" ""
expect_code "无权限 + 非法 UTF-8 路径：仍为 1003" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"
http DELETE "$ROLES/abc" "$ADMIN_TOKEN"
expect_code "角色 id 非整数" 400 1000
http_raw DELETE "$ROLES/%FF" "$ADMIN_TOKEN" ""
expect_code "管理员 + 非法 UTF-8 路径：统一 1000" 400 1000
expect "非法 id 后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 内置、不存在、跨租户、重复删除：失败且数据不变"
BEFORE=$(db_digest)
http DELETE "$ROLES/$SUPER_ID" "$ADMIN_TOKEN"
expect_code "删除内置 super_admin：1009" 409 1009
expect "内置角色及其 6 条权限、admin 授权全部不变" "$(db_digest)" "$BEFORE"
http DELETE "$ROLES/999999" "$ADMIN_TOKEN"
expect_code "不存在的角色：1004" 404 1004
http DELETE "$ROLES/$ACME_ROLE_ID" "$ADMIN_TOKEN"
expect_code "跨租户删除：1004" 404 1004
expect "acme 角色仍存在且权限完整" "$(role_exists "$ACME_ROLE_ID")|$(rp_count "$ACME_ROLE_ID")" "1|1"
expect "失败后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[4/6] 正常删除：role、role_permission、role_grant 级联清理"
AUDIT_BEFORE=$(db_count audit_log)
http DELETE "$ROLES/$ROLE_ID" "$ADMIN_TOKEN"
expect_code "删除 ToDelete 成功" 200 0
expect "data=null" "$(jget 'd.get("data") is None')" "True"
expect "role 行已删除" "$(role_exists "$ROLE_ID")" "0"
expect "role_permission 级联删除" "$(rp_count "$ROLE_ID")" "0"
expect "role_grant 级联删除" "$(grant_count "$ROLE_ID")" "0"
expect "被删的授权 id 不存在" "$(db "SELECT count(*) FROM role_grant WHERE id=$GRANT_ID")" "0"
expect "其他角色 Keep 不受影响" "$(role_exists "$KEEP_ID")|$(rp_count "$KEEP_ID")" "1|1"
expect "clerk 用户和令牌仍在，只是授权没了" \
  "$(db "SELECT status FROM user WHERE id=$CLERK_ID")|$(db "SELECT count(*) FROM token WHERE user_id=$CLERK_ID")" "1|1"
expect "审计新增 role.delete，detail 只有角色名" \
  "$(audit_last "$ROLE_ID")" \
  "1|$ADMIN_ID|role.delete|role:$ROLE_ID|{\"name\":\"ToDelete\"}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

echo
echo "[5/6] 授权立即失效、重复删除返回 1004、其他租户不受影响"
BEFORE=$(db_digest)
http POST "$ROLES" "$CLERK_TOKEN" '{"name":"AfterDelete","permission_codes":[]}'
expect_code "删除角色及授权后，clerk 原权限立即失效：1003" 403 1003
expect "无权限请求不写库" "$(db_digest)" "$BEFORE"
http DELETE "$ROLES/$ROLE_ID" "$ADMIN_TOKEN"
expect_code "重复删除同一角色：1004" 404 1004
expect "重复删除没有新增审计" "$(db_digest)" "$BEFORE"
http DELETE "$ROLES/$ACME_ROLE_ID" "$ACME_TOKEN"
expect_code "acme 管理员可以删除自己的同名角色" 200 0
expect "default 的 Keep 仍存在" "$(role_exists "$KEEP_ID")" "1"

echo
echo "[6/6] 日志检查"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$CLERK_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$CLERK_TOKEN" -e "$NOBODY_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
