#!/usr/bin/env bash
# 节点 27：GET /api/v1/depts/{id}/members
# 验证：仅直接成员、仅在职、id 升序、total/page/page_size；
# scope1/scope2/多授权；范围外和跨租户 1004；非法分页 1000；只读。
PORT=18127
source "$(dirname "$0")/lib.sh"

build_server
report_init 27_dept_members

new_work_dir n27
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

EMPLOYEES=/api/v1/employees
DEPT_URL=/api/v1/depts
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ROLES_URL=/api/v1/roles
USER_PW="User_123456"
ACME_PW="Acme_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

make_employee() {
  local emp_no=$1 dept=$2
  http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
    "{\"emp_no\":\"$emp_no\",\"name\":\"员工$emp_no\",\"dept_id\":$dept}"
  expect_code "创建 $emp_no" 200 0
  LAST_EMP=$(jget 'd.get("data").get("id")')
}

echo
echo "[1/6] 准备：研发部 5 名在职、1 名离职，后端组和市场部各 1 名"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"; ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
for spec in "研发部|dev|$ROOT" "市场部|market|$ROOT"; do
  IFS='|' read -r name code parent <<< "$spec"
  db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$parent,'$name','$code')"
done
DEV=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='dev'")
MARKET=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='market'")
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$DEV,'后端组','backend')"
BACKEND=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='backend'")
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")

DEV_IDS=()
for n in 1 2 3 4 5; do
  make_employee "D00$n" "$DEV"
  DEV_IDS+=("$LAST_EMP")
done
make_employee D006 "$DEV"; LEFT_E=$LAST_EMP
http DELETE "$EMPLOYEES/$LEFT_E" "$ADMIN_TOKEN"
expect_code "第六名研发员工离职" 200 0
make_employee B001 "$BACKEND"; BACKEND_E=$LAST_EMP
make_employee M001 "$MARKET"; MARKET_E=$LAST_EMP

http POST "$ROLES_URL" "$ADMIN_TOKEN" '{"name":"Viewer","permission_codes":["contact:read"]}'
VIEWER_ROLE=$(jget 'd.get("data").get("id")')
for username in limited nobody; do
  http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"$username\",\"password\":\"$USER_PW\"}"
  expect_code "创建 $username" 200 0
  if [ "$username" = limited ]; then LIMITED_ID=$(jget 'd.get("data").get("id")'); fi
done
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$LIMITED_ID,$VIEWER_ROLE,$DEV,1,$ADMIN_ID)"
login default limited "$USER_PW"; LIMITED_TOKEN=$LOGIN_TOKEN
login default nobody "$USER_PW"; NOBODY_TOKEN=$LOGIN_TOKEN
login acme admin "$ACME_PW"; ACME_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 鉴权顺序、跨租户部门和不可见部门"
BEFORE=$(db_digest)
http GET "$DEPT_URL/%FF/members" ""
expect_code "无令牌 + 非法部门路径：1001" 401 1001
http GET "$DEPT_URL/%FF/members" "$NOBODY_TOKEN"
expect_code "无 contact:read 优先于非法路径：1003" 403 1003
http GET "$DEPT_URL/$DEV/members" "$NOBODY_TOKEN"
expect_code "无任何 contact:read 授权：1003" 403 1003
http GET "$DEPT_URL/$MARKET/members" "$LIMITED_TOKEN"
expect_code "同租户但不在 scope1 部门范围：1004" 404 1004
http GET "$DEPT_URL/$ACME_ROOT/members" "$ADMIN_TOKEN"
expect_code "跨租户部门：1004" 404 1004
http GET "$DEPT_URL/999999/members" "$ADMIN_TOKEN"
expect_code "部门不存在：1004" 404 1004
expect "拒绝的查询不改变数据库" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 默认列表：只含直接在职成员，不含子部门和离职员工"
http GET "$DEPT_URL/$DEV/members" "$ADMIN_TOKEN"
expect_code "管理员查询研发部成员" 200 0
expect "默认 page=1、page_size=20，total=5" \
  "$(jget '(d["data"]["total"],d["data"]["page"],d["data"]["page_size"],len(d["data"]["items"]))')" "(5, 1, 20, 5)"
EXPECTED_IDS="$(IFS=,; echo "${DEV_IDS[*]}")"
expect "成员按 id 升序且恰好是 5 名直接在职员工" \
  "$(jget '",".join(str(x["id"]) for x in d["data"]["items"])')" "$EXPECTED_IDS"
expect "不含后端组员工和离职员工" \
  "$(jget 'any(x["id"] in ('$BACKEND_E','$LEFT_E') for x in d["data"]["items"])')" "False"
expect "每项 status=1、dept_id=研发部且 dept_name 正确" \
  "$(jget 'all(x["status"]==1 and x["dept_id"]=='"$DEV"' and x["dept_name"]=="研发部" for x in d["data"]["items"])')" "True"

echo
echo "[4/6] 分页 total 为过滤后总数，page_size 上限 100"
http GET "$DEPT_URL/$DEV/members?page=2&page_size=2" "$ADMIN_TOKEN"
expect_code "第二页查询成功" 200 0
expect "第二页为第 3、4 个 id，total 仍为 5" \
  "$(jget '(d["data"]["total"],d["data"]["page"],d["data"]["page_size"],[x["id"] for x in d["data"]["items"]])')" \
  "(5, 2, 2, [${DEV_IDS[2]}, ${DEV_IDS[3]}])"
http GET "$DEPT_URL/$DEV/members?page=3&page_size=2" "$ADMIN_TOKEN"
expect_code "第三页只有最后 1 条" 200 0
expect "第三页 items=[] 前的最后一条且 total=5" \
  "$(jget '(d["data"]["total"],len(d["data"]["items"]),d["data"]["items"][0]["id"])')" "(5, 1, ${DEV_IDS[4]})"
http GET "$DEPT_URL/$DEV/members?page=99&page_size=2" "$ADMIN_TOKEN"
expect_code "超出最后页返回空数组但保留 total" 200 0
expect "空页 items=[]、total=5" "$(jget '(d["data"]["items"],d["data"]["total"])')" "([], 5)"

BAD_QUERIES=("page=0" "page=-1" "page=abc" "page=1.5" "page_size=0" "page_size=-2" "page_size=abc" "page_size=101")
for q in "${BAD_QUERIES[@]}"; do
  BEFORE=$(db_digest)
  http GET "$DEPT_URL/$DEV/members?$q" "$ADMIN_TOKEN"
  expect_code "非法分页 $q：1000" 400 1000
  expect "非法分页 $q：数据库不变" "$(db_digest)" "$BEFORE"
done
http GET "$DEPT_URL/$DEV/members?page_size=100" "$ADMIN_TOKEN"
expect_code "page_size=100 是上限内合法值" 200 0
expect "响应回显 page_size=100" "$(jget 'd["data"]["page_size"]')" "100"

echo
echo "[5/6] scope1、scope2、多授权并集"
http GET "$DEPT_URL/$DEV/members" "$LIMITED_TOKEN"
expect_code "scope1 可查授权部门本身" 200 0
expect "scope1 只看到本部门 5 人" "$(jget 'd["data"]["total"]')" "5"
http GET "$DEPT_URL/$BACKEND/members" "$LIMITED_TOKEN"
expect_code "scope1 不含子部门：1004" 404 1004
db_exec "UPDATE role_grant SET scope=2 WHERE user_id=$LIMITED_ID AND dept_id=$DEV"
http GET "$DEPT_URL/$BACKEND/members" "$LIMITED_TOKEN"
expect_code "改为 scope2 后可查子部门" 200 0
expect "后端组只有 1 名直接成员" "$(jget '(d["data"]["total"],d["data"]["items"][0]["id"])')" "(1, $BACKEND_E)"
http GET "$DEPT_URL/$MARKET/members" "$LIMITED_TOKEN"
expect_code "scope2 仍不含同级市场部" 404 1004
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$LIMITED_ID,$VIEWER_ROLE,$MARKET,1,$ADMIN_ID)"
http GET "$DEPT_URL/$MARKET/members" "$LIMITED_TOKEN"
expect_code "增加市场部 scope1 授权后取并集" 200 0
expect "市场部成员可见且 total=1" "$(jget 'd["data"]["total"]')" "1"

echo
echo "[6/6] 只读和日志"
BEFORE=$(db_digest)
http GET "$DEPT_URL/$DEV/members?page=1&page_size=2" "$ADMIN_TOKEN"
expect_code "最终只读查询成功" 200 0
expect "查询前后数据库完全不变" "$(db_digest)" "$BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$LIMITED_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
