#!/usr/bin/env bash
# 节点 17：POST /api/v1/depts（新建部门）
# 验证：默认/显式父部门、trim、响应与审计；同级重名和租户内编码重复 1009；
# 跨租户或不存在的父部门 1004；未登录 1001、无 perm:manage 1003；
# 非法 UTF-8/JSON 的错误优先级；失败时全库不变；日志不含密码和令牌。
PORT="${PORT:-18117}"
source "$(dirname "$0")/lib.sh"

build_server
report_init 17_create_dept

new_work_dir n17
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/depts
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ACME_PW="Acme_123456"
NOBODY_PW="Nobody_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

dept_row() {
  db "SELECT id||'|'||tenant_id||'|'||ifnull(parent_id,'NULL')||'|'||name||'|'||code||'|'||sort_no||'|'||ifnull(leader_id,'NULL')||'|'||status FROM dept WHERE id=$1"
}

audit_for() {
  db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='dept.create' AND target='dept:$1'"
}

echo
echo "[1/6] 准备：default/acme 管理员、default 无授权账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
ACME_ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 未登录、坏令牌、无权限：先鉴权后解析请求体"
BEFORE=$(db_digest)
http POST "$URL" "" '{"name":"研发部","code":"rd"}'
expect_code "无令牌" 401 1001
http_raw POST "$URL" "" "fffe"
expect_code "无令牌 + 非法 UTF-8：仍为 1001" 401 1001
http POST "$URL" "no-such-token" "not-json"
expect_code "坏令牌 + 非法 JSON：仍为 1001" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

http POST "$URL" "$NOBODY_TOKEN" '{"name":"研发部","code":"rd"}'
expect_code "nobody 没有根部门 perm:manage" 403 1003
http_raw POST "$URL" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为 1003" 403 1003
expect "提示使用 perm:manage 和根部门" \
  "$(jget "'perm:manage' in d.get('msg','') and '部门 $ROOT_ID' in d.get('msg','')")" "True"
expect "无权限请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 参数错误：1000，且不写部门或审计"
CASES=(
  "空请求体|"
  "不是 JSON|{name:研发部}"
  "缺少 name|{\"code\":\"rd\"}"
  "缺少 code|{\"name\":\"研发部\"}"
  "name 为空|{\"name\":\"\",\"code\":\"rd\"}"
  "name 只有空格|{\"name\":\"  \",\"code\":\"rd\"}"
  "code 为空|{\"name\":\"研发部\",\"code\":\"\"}"
  "code 只有空格|{\"name\":\"研发部\",\"code\":\"  \"}"
  "name 为数字|{\"name\":123,\"code\":\"rd\"}"
  "code 为数字|{\"name\":\"研发部\",\"code\":123}"
  "parent_id 为字符串|{\"name\":\"研发部\",\"code\":\"rd\",\"parent_id\":\"$ROOT_ID\"}"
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
expect "非法 UTF-8 后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[4/6] 正常创建：默认根部门、显式父部门、默认值和审计"
AUDIT_BEFORE=$(db_count audit_log)
http POST "$URL" "$ADMIN_TOKEN" \
  "{\"name\":\"  研发部  \",\"code\":\"  rd  \",\"tenant_id\":2}"
expect_code "省略 parent_id 时挂到本租户根部门，忽略伪造 tenant_id" 200 0
DEV_ID=$(jget 'd.get("data").get("id")')
expect "响应字段完整且不含 tenant_id/时间" \
  "$(jget 'json.dumps(d.get("data"), sort_keys=True, ensure_ascii=False)')" \
  "{\"code\": \"rd\", \"id\": $DEV_ID, \"leader_id\": null, \"name\": \"研发部\", \"parent_id\": $ROOT_ID, \"sort_no\": 0, \"status\": 1}"
expect "dept 行属于 default，trim 和默认值正确" \
  "$(dept_row "$DEV_ID")" "$DEV_ID|1|$ROOT_ID|研发部|rd|0|NULL|1"
expect "dept.create 审计字段正确" \
  "$(audit_for "$DEV_ID")" \
  "1|$ADMIN_ID|dept.create|dept:$DEV_ID|{\"code\":\"rd\",\"name\":\"研发部\",\"parent_id\":$ROOT_ID}"
expect "审计只增加 1 条" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

http POST "$URL" "$ADMIN_TOKEN" \
  "{\"name\":\"后端组\",\"code\":\"backend\",\"parent_id\":$DEV_ID}"
expect_code "显式 parent_id 创建子部门" 200 0
BACKEND_ID=$(jget 'd.get("data").get("id")')
expect "子部门 parent_id 正确" "$(dept_row "$BACKEND_ID")" \
  "$BACKEND_ID|1|$DEV_ID|后端组|backend|0|NULL|1"

http POST "$URL" "$ADMIN_TOKEN" \
  "{\"name\":\"研发部\",\"code\":\"rd-sub\",\"parent_id\":$DEV_ID}"
expect_code "不同父部门下允许同名" 200 0
SUB_SAME_NAME_ID=$(jget 'd.get("data").get("id")')
expect "同名部门挂在不同父部门下" "$(dept_row "$SUB_SAME_NAME_ID")" \
  "$SUB_SAME_NAME_ID|1|$DEV_ID|研发部|rd-sub|0|NULL|1"

echo
echo "[5/6] 冲突、不存在和跨租户父部门"
BEFORE=$(db_digest)
http POST "$URL" "$ADMIN_TOKEN" '{"name":"研发部","code":"another","parent_id":'"$ROOT_ID"'}'
expect_code "同一根部门下名称重复" 409 1009
expect "提示同级名称已存在" "$(jget "'名称' in d.get('msg','')")" "True"
http POST "$URL" "$ADMIN_TOKEN" '{"name":"另一个研发部","code":" rd "}'
expect_code "trim 后租户内编码重复" 409 1009
expect "提示编码已存在" "$(jget "'编码' in d.get('msg','')")" "True"
expect "冲突后数据库完全不变（无部分写入或审计）" "$(db_digest)" "$BEFORE"

http POST "$URL" "$ADMIN_TOKEN" '{"name":"幽灵部门","code":"ghost","parent_id":999999}'
expect_code "父部门不存在" 404 1004
http POST "$URL" "$ADMIN_TOKEN" "{\"name\":\"跨租户\",\"code\":\"cross\",\"parent_id\":$ACME_ROOT_ID}"
expect_code "default 使用 acme 父部门：1004" 404 1004
expect "失败后数据库不变" "$(db_digest)" "$BEFORE"

http POST "$URL" "$ACME_TOKEN" '{"name":"研发部","code":"rd"}'
expect_code "acme 可使用相同 code，租户间唯一隔离" 200 0
ACME_DEPT_ID=$(jget 'd.get("data").get("id")')
expect "acme 新部门属于租户 2 和 acme 根部门" "$(dept_row "$ACME_DEPT_ID")" \
  "$ACME_DEPT_ID|2|$ACME_ROOT_ID|研发部|rd|0|NULL|1"
http POST "$URL" "$ACME_TOKEN" "{\"name\":\"越权\",\"code\":\"cross-back\",\"parent_id\":$DEV_ID}"
expect_code "acme 使用 default 父部门：1004" 404 1004

echo
echo "[6/6] 日志安全与收尾"
expect "日志包含启动记录" "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
