#!/usr/bin/env bash
# 节点 13：DELETE /api/v1/grants/{id}
# 验证：授权行删除、data=null、grant.delete 审计；被回收账号的原令牌立即失去 perm:manage；
# 不存在/重复/跨租户 1004；未登录 1001、无权限 1003、非法 id/路径 1000；失败不写库。
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/grants_fixture.sh"

PORT=18113
BASE="http://127.0.0.1:$PORT"
build_server
report_init 13_delete_grant

new_work_dir n13
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

CLERK_PW="Clerk_123456"
NOBODY_PW="Nobody_123456"

grant_setup
grant_create_user "$ADMIN_TOKEN" clerk "$CLERK_PW"
expect_code "default 创建 clerk" 200 0
CLERK_ID=$NEW_USER_ID
grant_create_user "$ADMIN_TOKEN" nobody "$NOBODY_PW"
expect_code "default 创建 nobody" 200 0
grant_create_role "$ADMIN_TOKEN" Manager '["perm:manage"]'
expect_code "default 创建 Manager" 200 0
MANAGER_ID=$NEW_ROLE_ID

http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
  "{\"user_id\":$CLERK_ID,\"role_id\":$MANAGER_ID,\"dept_id\":$ROOT_ID,\"scope\":2}"
expect_code "admin 授予 clerk 根部门 scope=2 的管理角色" 200 0
GRANT_ID=$(jget 'd.get("data").get("id")')
grant_login default clerk "$CLERK_PW"
CLERK_TOKEN=$LOGIN_TOKEN
grant_login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

grant_create_user "$ACME_TOKEN" acmeuser "$CLERK_PW"
expect_code "acme 创建 acmeuser" 200 0
ACME_USER_ID=$NEW_USER_ID
grant_create_role "$ACME_TOKEN" AcmeManager '["perm:manage"]'
expect_code "acme 创建 AcmeManager" 200 0
ACME_ROLE_ID=$NEW_ROLE_ID
http POST "$GRANTS_URL" "$ACME_TOKEN" \
  "{\"user_id\":$ACME_USER_ID,\"role_id\":$ACME_ROLE_ID,\"dept_id\":$ACME_ROOT_ID,\"scope\":1}"
expect_code "acme 创建自己的授权" 200 0
ACME_GRANT_ID=$(jget 'd.get("data").get("id")')

echo
echo "[1/5] 删除前 clerk 可管理；鉴权先于路径解析"
http POST "$ROLES_URL" "$CLERK_TOKEN" '{"name":"BeforeDelete","permission_codes":[]}'
expect_code "删除前 clerk 凭授权可以创建角色" 200 0

BEFORE=$(db_digest)
http DELETE "$GRANTS_URL/$GRANT_ID"
expect_code "无令牌" 401 1001
http_raw DELETE "$GRANTS_URL/%FF" "" ""
expect_code "无令牌 + 非法 UTF-8 路径：仍为统一 1001" 401 1001
http DELETE "$GRANTS_URL/$GRANT_ID" "$NOBODY_TOKEN"
expect_code "没有 perm:manage 的 nobody：1003" 403 1003
http_raw DELETE "$GRANTS_URL/%FF" "$NOBODY_TOKEN" ""
expect_code "无权限 + 非法 UTF-8 路径：仍为 1003" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[2/5] 非法 id、不存在和跨租户：1000/1004，数据不变"
http DELETE "$GRANTS_URL/abc" "$ADMIN_TOKEN"
expect_code "授权 id 非整数" 400 1000
http_raw DELETE "$GRANTS_URL/%FF" "$ADMIN_TOKEN" ""
expect_code "管理员 + 非法 UTF-8 路径：统一 1000" 400 1000
http DELETE "$GRANTS_URL/999999" "$ADMIN_TOKEN"
expect_code "授权不存在" 404 1004
http DELETE "$GRANTS_URL/$ACME_GRANT_ID" "$ADMIN_TOKEN"
expect_code "跨租户删除 acme 授权：1004" 404 1004
expect "default 的目标授权仍在" "$(db "SELECT tenant_id||'|'||user_id||'|'||role_id||'|'||dept_id||'|'||scope FROM role_grant WHERE id=$GRANT_ID")" \
  "1|$CLERK_ID|$MANAGER_ID|$ROOT_ID|2"
expect "acme 授权仍在且属于 acme" "$(db "SELECT tenant_id FROM role_grant WHERE id=$ACME_GRANT_ID")" "2"
expect "失败请求均未写库" "$(db_digest)" "$BEFORE"

echo
echo "[3/5] 正常删除：行消失，审计和操作人正确"
AUDIT_BEFORE=$(db_count audit_log)
http DELETE "$GRANTS_URL/$GRANT_ID" "$ADMIN_TOKEN"
expect_code "删除 default 授权成功" 200 0
expect "data=null" "$(jget 'd.get("data") is None')" "True"
expect "授权行已删除" "$(db "SELECT count(*) FROM role_grant WHERE id=$GRANT_ID")" "0"
expect "clerk 用户和令牌仍在，只回收授权" \
  "$(db "SELECT status FROM user WHERE id=$CLERK_ID")|$(db "SELECT count(*) FROM token WHERE user_id=$CLERK_ID")" "1|1"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"
expect "grant.delete 审计的租户/操作人/对象/detail 正确" \
  "$(grant_audit grant.delete "grant:$GRANT_ID")" \
  "1|$ADMIN_ID|grant.delete|grant:$GRANT_ID|{\"dept_id\":$ROOT_ID,\"role_id\":$MANAGER_ID,\"scope\":2,\"user_id\":$CLERK_ID}"

echo
echo "[4/5] 权限立即失效；重复删除 1004 且不新增审计"
BEFORE=$(db_digest)
http POST "$ROLES_URL" "$CLERK_TOKEN" '{"name":"AfterDelete","permission_codes":[]}'
expect_code "删除后 clerk 原令牌立即失去 perm:manage：1003" 403 1003
expect "权限拒绝不写库" "$(db_digest)" "$BEFORE"
http DELETE "$GRANTS_URL/$GRANT_ID" "$ADMIN_TOKEN"
expect_code "重复删除同一授权：1004" 404 1004
expect "重复删除不写审计、不改变其他数据" "$(db_digest)" "$BEFORE"

echo
echo "[5/5] acme 可删除自己的授权；default 数据不受影响"
http DELETE "$GRANTS_URL/$ACME_GRANT_ID" "$ACME_TOKEN"
expect_code "acme 管理员删除本租户授权" 200 0
expect "acme 授权行已删除" "$(db "SELECT count(*) FROM role_grant WHERE id=$ACME_GRANT_ID")" "0"
expect "acme 删除审计记在租户 2 和 acme 管理员名下" \
  "$(grant_audit grant.delete "grant:$ACME_GRANT_ID")" \
  "2|$ACME_ADMIN_ID|grant.delete|grant:$ACME_GRANT_ID|{\"dept_id\":$ACME_ROOT_ID,\"role_id\":$ACME_ROLE_ID,\"scope\":1,\"user_id\":$ACME_USER_ID}"
expect "default 管理员自己的根授权仍存在" \
  "$(db "SELECT count(*) FROM role_grant WHERE tenant_id=1 AND user_id=$ADMIN_ID")" "1"

expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$CLERK_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$CLERK_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
