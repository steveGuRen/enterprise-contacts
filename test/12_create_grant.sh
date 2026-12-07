#!/usr/bin/env bash
# 节点 12：POST /api/v1/grants
# 验证：授权行、created_by、grant.create 审计；scope 仅 1/2；重复 1009；
# 用户/角色/部门跨租户 1004；未登录 1001、无 perm:manage 1003、非法 UTF-8/JSON 1000；
# 所有失败均不写库，请求体里的 tenant_id 不能改变授权归属。
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/grants_fixture.sh"

PORT=18112
BASE="http://127.0.0.1:$PORT"
build_server
report_init 12_create_grant

new_work_dir n12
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
NOBODY_ID=$NEW_USER_ID
grant_create_role "$ADMIN_TOKEN" Viewer '["contact:read"]'
expect_code "default 创建 Viewer" 200 0
VIEWER_ID=$NEW_ROLE_ID
DEV_ID=$(grant_add_dept 1 "$ROOT_ID" 研发部 dev)
expect "直接准备 default 研发部" "$?" "0"

grant_create_user "$ACME_TOKEN" acmeuser "$CLERK_PW"
expect_code "acme 创建 acmeuser" 200 0
ACME_USER_ID=$NEW_USER_ID
grant_create_role "$ACME_TOKEN" AcmeRole '["contact:read"]'
expect_code "acme 创建 AcmeRole" 200 0
ACME_ROLE_ID=$NEW_ROLE_ID
ACME_DEPT_ID=$(grant_add_dept 2 "$ACME_ROOT_ID" 外部部门 outside)

grant_body() {
  printf '{"user_id":%s,"role_id":%s,"dept_id":%s,"scope":%s}' \
    "${1:-$CLERK_ID}" "${2:-$VIEWER_ID}" "${3:-$DEV_ID}" "${4:-2}"
}

echo
echo "[1/5] 鉴权先于请求体：1001/1003，失败不写库"
BEFORE=$(db_digest)
http POST "$GRANTS_URL" "" "$(grant_body)"
expect_code "无令牌" 401 1001
http_raw POST "$GRANTS_URL" "" "fffe"
expect_code "无令牌 + 非法 UTF-8：仍为统一 1001" 401 1001
http POST "$GRANTS_URL" "no-such-token" "not-json"
expect_code "坏令牌 + 非法 JSON：仍为 1001" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

grant_login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN
# 登录会更新 last_login_at、写令牌和登录审计；权限拒绝的快照从登录完成后开始。
BEFORE=$(db_digest)
http POST "$GRANTS_URL" "$NOBODY_TOKEN" "$(grant_body)"
expect_code "nobody 没有 perm:manage" 403 1003
http_raw POST "$GRANTS_URL" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为统一 1003" 403 1003
expect "无权限请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[2/5] scope、JSON 和必填字段非法：1000，且不产生授权或审计"
INVALID_CASES=(
  "请求体为空|"
  "非法 JSON|{user_id:1}"
  "缺少 user_id|{\"role_id\":$VIEWER_ID,\"dept_id\":$DEV_ID,\"scope\":2}"
  "缺少 role_id|{\"user_id\":$CLERK_ID,\"dept_id\":$DEV_ID,\"scope\":2}"
  "缺少 dept_id|{\"user_id\":$CLERK_ID,\"role_id\":$VIEWER_ID,\"scope\":2}"
  "缺少 scope|{\"user_id\":$CLERK_ID,\"role_id\":$VIEWER_ID,\"dept_id\":$DEV_ID}"
  "scope=0|$(grant_body "$CLERK_ID" "$VIEWER_ID" "$DEV_ID" 0)"
  "scope=3|$(grant_body "$CLERK_ID" "$VIEWER_ID" "$DEV_ID" 3)"
  "scope=-1|$(grant_body "$CLERK_ID" "$VIEWER_ID" "$DEV_ID" -1)"
  "scope 为字符串|$(grant_body "$CLERK_ID" "$VIEWER_ID" "$DEV_ID" '"2"')"
  "user_id 为字符串|$(grant_body '"1"' "$VIEWER_ID" "$DEV_ID" 2)"
)
for item in "${INVALID_CASES[@]}"; do
  label=${item%%|*}
  text=${item#*|}
  BEFORE=$(db_digest)
  http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
http_raw POST "$GRANTS_URL" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8：统一 1000" 400 1000

echo
echo "[3/5] 用户、角色、部门跨租户或不存在：1004，不泄露对象是否存在"
BEFORE=$(db_digest)
http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$(grant_body "$ACME_USER_ID" "$VIEWER_ID" "$DEV_ID" 2)"
expect_code "user_id 属于 acme" 404 1004
http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$(grant_body "$CLERK_ID" "$ACME_ROLE_ID" "$DEV_ID" 2)"
expect_code "role_id 属于 acme" 404 1004
http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$(grant_body "$CLERK_ID" "$VIEWER_ID" "$ACME_DEPT_ID" 2)"
expect_code "dept_id 属于 acme" 404 1004
http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$(grant_body 999999 "$VIEWER_ID" "$DEV_ID" 2)"
expect_code "user_id 不存在" 404 1004
http POST "$GRANTS_URL" "$ACME_TOKEN" "$(grant_body "$CLERK_ID" "$ACME_ROLE_ID" "$ACME_DEPT_ID" 2)"
expect_code "acme 管理员不能使用 default 用户" 404 1004
expect "跨租户/不存在目标均未写库" "$(db_digest)" "$BEFORE"

echo
echo "[4/5] 正常创建：租户取自令牌，字段、created_by、审计逐项核对"
AUDIT_BEFORE=$(db_count audit_log)
http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
  "{\"tenant_id\":2,\"user_id\":$CLERK_ID,\"role_id\":$VIEWER_ID,\"dept_id\":$DEV_ID,\"scope\":2}"
expect_code "创建 clerk 在研发部的 scope=2 授权（忽略伪造 tenant_id）" 200 0
GRANT_ID=$(jget 'd.get("data").get("id")')
expect "成功响应只有 data.id" \
  "$(jget 'sorted(d.keys()) == ["code","data","msg"] and d["data"] == {"id":'"$GRANT_ID"' }')" "True"
expect "role_grant 行字段正确" \
  "$(db "SELECT tenant_id||'|'||user_id||'|'||role_id||'|'||dept_id||'|'||scope||'|'||created_by FROM role_grant WHERE id=$GRANT_ID")" \
  "1|$CLERK_ID|$VIEWER_ID|$DEV_ID|2|$ADMIN_ID"
expect "created_at 非空" "$(db "SELECT length(created_at)>0 FROM role_grant WHERE id=$GRANT_ID")" "1"
expect "审计只增加 1 条" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"
expect "grant.create 审计的租户、操作人、对象和 detail 正确" \
  "$(grant_audit grant.create "grant:$GRANT_ID")" \
  "1|$ADMIN_ID|grant.create|grant:$GRANT_ID|{\"dept_id\":$DEV_ID,\"role_id\":$VIEWER_ID,\"scope\":2,\"user_id\":$CLERK_ID}"

echo
echo "[5/5] 重复授权 1009；同三元组的另一 scope 允许"
BEFORE=$(db_digest)
http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$(grant_body "$CLERK_ID" "$VIEWER_ID" "$DEV_ID" 2)"
expect_code "完全相同的用户/角色/部门/scope 重复" 409 1009
expect "重复授权失败后数据库不变" "$(db_digest)" "$BEFORE"
http POST "$GRANTS_URL" "$ADMIN_TOKEN" "$(grant_body "$CLERK_ID" "$VIEWER_ID" "$DEV_ID" 1)"
expect_code "相同用户/角色/部门但 scope=1 是另一条授权" 200 0
expect "此时恰好有 2 条目标授权、2 条创建审计" \
  "$(db "SELECT count(*) FROM role_grant WHERE user_id=$CLERK_ID AND role_id=$VIEWER_ID AND dept_id=$DEV_ID")|$(db "SELECT count(*) FROM audit_log WHERE action='grant.create' AND target LIKE 'grant:%'")" \
  "2|2"

expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$CLERK_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
