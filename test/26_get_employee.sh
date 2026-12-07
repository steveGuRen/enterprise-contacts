#!/usr/bin/env bash
# 节点 26：GET /api/v1/employees/{id}
# 验证：详情字段和部门名；admin 可见全部（含离职）；scope1/scope2/多授权并集；
# 范围外、不存在、跨租户统一 1004；完全无 contact:read 为 1003；只读、不写审计。
PORT=18126
source "$(dirname "$0")/lib.sh"

build_server
report_init 26_get_employee

new_work_dir n26
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

EMPLOYEES=/api/v1/employees
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ROLES_URL=/api/v1/roles
ACME_PW="Acme_123456"
USER_PW="User_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

make_employee() {
  local emp_no=$1 name=$2 dept=$3
  http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
    "{\"emp_no\":\"$emp_no\",\"name\":\"$name\",\"mobile\":\"1380000$4\",\"email\":\"$emp_no@example.com\",\"title\":\"工程师\",\"dept_id\":$dept}"
  expect_code "创建员工 $emp_no" 200 0
  LAST_EMP=$(jget 'd.get("data").get("id")')
}

echo
echo "[1/6] 准备组织、员工、只读角色和有限范围账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$ROOT,'研发部','dev')"
DEV=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='dev'")
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$DEV,'后端组','backend')"
BACKEND=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='backend'")
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$ROOT,'市场部','market')"
MARKET=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='market'")
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")

make_employee E001 张三 "$DEV" 0001; DEV_E=$LAST_EMP
make_employee E002 李四 "$BACKEND" 0002; BACKEND_E=$LAST_EMP
make_employee E003 王五 "$MARKET" 0003; MARKET_E=$LAST_EMP
make_employee E004 赵六 "$ROOT" 0004; ROOT_E=$LAST_EMP
http DELETE "$EMPLOYEES/$ROOT_E" "$ADMIN_TOKEN"
expect_code "根部门员工离职" 200 0

http POST "$ROLES_URL" "$ADMIN_TOKEN" '{"name":"Viewer","permission_codes":["contact:read"]}'
expect_code "创建 contact:read 角色" 200 0
VIEWER_ROLE=$(jget 'd.get("data").get("id")')
for username in limited nobody; do
  http POST "$USERS_URL" "$ADMIN_TOKEN" \
    "{\"username\":\"$username\",\"password\":\"$USER_PW\"}"
  expect_code "创建 $username" 200 0
  if [ "$username" = limited ]; then LIMITED_ID=$(jget 'd.get("data").get("id")'); fi
done
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$LIMITED_ID,$VIEWER_ROLE,$DEV,2,$ADMIN_ID)"
login default limited "$USER_PW"; LIMITED_TOKEN=$LOGIN_TOKEN
login default nobody "$USER_PW"; NOBODY_TOKEN=$LOGIN_TOKEN
login acme admin "$ACME_PW"; ACME_TOKEN=$LOGIN_TOKEN
http POST "$EMPLOYEES" "$ACME_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"外租户\",\"dept_id\":$ACME_ROOT}"
expect_code "acme 创建员工" 200 0
ACME_E=$(jget 'd.get("data").get("id")')

echo
echo "[2/6] 未登录、无权限和鉴权顺序"
BEFORE=$(db_digest)
http GET "$EMPLOYEES/$DEV_E"
expect_code "无令牌" 401 1001
http GET "$EMPLOYEES/%FF" "$NOBODY_TOKEN"
expect_code "无 contact:read 优先于非法路径：1003" 403 1003
http GET "$EMPLOYEES/$DEV_E" "$NOBODY_TOKEN"
expect_code "没有任何 contact:read 授权：1003" 403 1003
expect "拒绝的读取不改变数据库" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 管理员详情与数据库一致"
http GET "$EMPLOYEES/$DEV_E" "$ADMIN_TOKEN"
expect_code "管理员读取研发部员工" 200 0
expect "详情字段和部门名完整正确，不暴露 tenant_id/时间戳" \
  "$(jget 'json.dumps(d.get("data"),sort_keys=True,ensure_ascii=False)')" \
  "{\"dept_id\": $DEV, \"dept_name\": \"研发部\", \"email\": \"E001@example.com\", \"emp_no\": \"E001\", \"id\": $DEV_E, \"mobile\": \"13800000001\", \"name\": \"张三\", \"pinyin_abbr\": \"zs\", \"pinyin_full\": \"zhangsan\", \"status\": 1, \"title\": \"工程师\"}"
expect "data 恰好包含约定的 11 个字段" \
  "$(jget 'sorted(d["data"].keys())')" \
  "['dept_id', 'dept_name', 'email', 'emp_no', 'id', 'mobile', 'name', 'pinyin_abbr', 'pinyin_full', 'status', 'title']"
http GET "$EMPLOYEES/$ROOT_E" "$ADMIN_TOKEN"
expect_code "管理员可以读取已离职员工详情" 200 0
expect "离职详情 status=0，部门名仍返回" \
  "$(jget '(d["data"]["status"],d["data"]["dept_name"])')" "(0, '测试企业')"

echo
echo "[4/6] scope=2 可见本部门及后代，范围外返回 1004"
http GET "$EMPLOYEES/$DEV_E" "$LIMITED_TOKEN"
expect_code "scope=2：可见授权部门本身" 200 0
http GET "$EMPLOYEES/$BACKEND_E" "$LIMITED_TOKEN"
expect_code "scope=2：可见后代部门员工" 200 0
http GET "$EMPLOYEES/$MARKET_E" "$LIMITED_TOKEN"
expect_code "同租户但在可见范围外：1004，不泄露员工资料" 404 1004
http GET "$EMPLOYEES/$ROOT_E" "$LIMITED_TOKEN"
expect_code "上级部门不在子树范围：1004" 404 1004
http GET "$EMPLOYEES/999999" "$LIMITED_TOKEN"
expect_code "不存在的员工：1004" 404 1004
http GET "$EMPLOYEES/abc" "$LIMITED_TOKEN"
expect_code "有 contact:read 后非法 id：1000" 400 1000
http GET "$EMPLOYEES/%FF" "$ADMIN_TOKEN"
expect_code "管理员非法 UTF-8 路径：统一 1000" 400 1000

echo
echo "[5/6] 多授权并集和跨租户隔离"
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$LIMITED_ID,$VIEWER_ROLE,$MARKET,1,$ADMIN_ID)"
http GET "$EMPLOYEES/$MARKET_E" "$LIMITED_TOKEN"
expect_code "增加 scope=1 授权后，多条授权取并集" 200 0
http GET "$EMPLOYEES/$ACME_E" "$ADMIN_TOKEN"
expect_code "default 管理员读取 acme 员工：1004" 404 1004
http GET "$EMPLOYEES/$DEV_E" "$ACME_TOKEN"
expect_code "acme 管理员读取 default 员工：1004" 404 1004

echo
echo "[6/6] 详情只读且日志不泄露敏感数据"
BEFORE=$(db_digest)
http GET "$EMPLOYEES/$DEV_E" "$ADMIN_TOKEN"
expect_code "再次读取成功" 200 0
expect "GET 前后数据库完全不变（含审计）" "$(db_digest)" "$BEFORE"
expect "没有 employee.read 审计动作" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='employee.read'")" "0"
expect "日志不含密码、令牌、手机号或邮箱" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$LIMITED_TOKEN" -e '13800000001' -e 'E001@example.com' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
