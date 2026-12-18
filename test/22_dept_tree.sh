#!/usr/bin/env bash
# 节点 22：GET /api/v1/depts/tree
# 验证：管理员完整树与数据库 parent_id 一致；root_id/dept_id 等价；depth=0/1/省略；
# 无 root 的深度、有限授权裁剪、不可见根/跨租户 1004；非法 query 1000；
# 未登录 1001、无 contact:read 1003（先于 query 解析）；只读性与日志安全。
PORT="${PORT:-18122}"
source "$(dirname "$0")/lib.sh"

build_server
report_init 22_dept_tree

new_work_dir n22
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/depts/tree
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ACME_PW="Acme_123456"
USER_PW="Viewer_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

create_dept() {
  local token=$1 parent=$2 name=$3 code=$4
  http POST /api/v1/depts "$token" \
    "{\"name\":\"$name\",\"code\":\"$code\",\"parent_id\":$parent}"
  expect_code "准备部门 $name" 200 0 >&2
  jget 'd.get("data").get("id")'
}

grant_viewer() {
  local username=$1 dept=$2 scope=$3
  http POST /api/v1/users "$ADMIN_TOKEN" "{\"username\":\"$username\",\"password\":\"$USER_PW\"}"
  expect_code "创建账号 $username" 200 0 >&2
  local uid role
  uid=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='$username'")
  role=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='viewer'")
  if [ "$scope" != "0" ]; then
    db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by) VALUES (1,$uid,$role,$dept,$scope,$ADMIN_ID)"
  fi
}

all_ids() {
  python3 -c 'import json,sys
d=json.loads(sys.argv[1]); out=[]
def walk(n):
    out.append(n["id"])
    for child in n["children"]: walk(child)
for root in d["data"]["tree"]: walk(root)
print(json.dumps(out))' "$RESP"
}

root_ids() { jget 'json.dumps([n["id"] for n in d["data"]["tree"]])'; }

echo
echo "[1/7] 准备：根-D1-D2-D3、市场部-独立组、有限 viewer、无权限账号和 acme"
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

D1_ID=$(create_dept "$ADMIN_TOKEN" "$ROOT_ID" D1 d1)
D2_ID=$(create_dept "$ADMIN_TOKEN" "$D1_ID" D2 d2)
D3_ID=$(create_dept "$ADMIN_TOKEN" "$D2_ID" D3 d3)
MARKET_ID=$(create_dept "$ADMIN_TOKEN" "$ROOT_ID" 市场部 market)
TEAM_ID=$(create_dept "$ADMIN_TOKEN" "$MARKET_ID" 独立组 team)
db_exec "UPDATE dept SET sort_no=20 WHERE id=$D1_ID"
db_exec "UPDATE dept SET sort_no=10 WHERE id=$MARKET_ID"

http POST /api/v1/roles "$ADMIN_TOKEN" '{"name":"viewer","permission_codes":["contact:read"]}'
expect_code "创建 viewer" 200 0
http POST /api/v1/roles "$ADMIN_TOKEN" '{"name":"manager","permission_codes":["perm:manage"]}'
expect_code "创建 manager" 200 0
grant_viewer limited "$D1_ID" 2
login default limited "$USER_PW"
LIMITED_TOKEN=$LOGIN_TOKEN
grant_viewer scope1 "$D2_ID" 1
login default scope1 "$USER_PW"
SCOPE1_TOKEN=$LOGIN_TOKEN
grant_viewer nobody "$D1_ID" 0
login default nobody "$USER_PW"
NOBODY_TOKEN=$LOGIN_TOKEN
http POST /api/v1/users "$ADMIN_TOKEN" "{\"username\":\"manager\",\"password\":\"$USER_PW\"}"
expect_code "创建 manager" 200 0
MANAGER_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='manager'")
MANAGER_ROLE=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='manager'")
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by) VALUES (1,$MANAGER_ID,$MANAGER_ROLE,$ROOT_ID,2,$ADMIN_ID)"
login default manager "$USER_PW"
MANAGER_TOKEN=$LOGIN_TOKEN

echo
echo "[2/7] 未登录、无可见权限：1001/1003，且先于 query 解析"
BEFORE=$(db_digest)
http GET "$URL"
expect_code "无令牌" 401 1001
http GET "$URL?root_id=%FF&depth=-1"
expect_code "无令牌 + 非法 query：仍为 1001" 401 1001
http GET "$URL" "no-such-token"
expect_code "坏令牌" 401 1001

http GET "$URL?root_id=not-int&depth=-1" "$NOBODY_TOKEN"
expect_code "没有任何授权 + 非法 query：仍为 1003" 403 1003
http GET "$URL?depth=bad" "$MANAGER_TOKEN"
expect_code "只有 perm:manage + 非法 depth：仍为 1003" 403 1003
expect "拒绝的查询不改变数据库" "$(db_digest)" "$BEFORE"

echo
echo "[3/7] 管理员完整树：根、排序和父子关系"
http GET "$URL" "$ADMIN_TOKEN"
expect_code "管理员查询完整树" 200 0
expect "只有一个租户根" "$(root_ids)" "[$ROOT_ID]"
expect "根下按 sort_no 排序：市场部(10) 在 D1(20) 前" \
  "$(jget '[n["id"] for n in d["data"]["tree"][0]["children"]]')" "[$MARKET_ID, $D1_ID]"
expect "完整树先序包含全部 6 个部门" "$(all_ids)" \
  "[$ROOT_ID, $MARKET_ID, $TEAM_ID, $D1_ID, $D2_ID, $D3_ID]"
expect "D1->D2->D3 父子关系正确" \
  "$(jget 'd["data"]["tree"][0]["children"][1]["children"][0]["id"]')" "$D2_ID"
expect "D2 的 children 只有 D3" \
  "$(jget '[n["id"] for n in d["data"]["tree"][0]["children"][1]["children"][0]["children"]]')" "[$D3_ID]"
expect "节点字段不含 tenant_id/时间" \
  "$(jget 'sorted(d["data"]["tree"][0].keys())')" \
  "['children', 'code', 'id', 'leader_id', 'name', 'parent_id', 'sort_no', 'status']"

echo
echo "[4/7] root_id/dept_id 别名与 depth"
http GET "$URL?root_id=$D1_ID" "$ADMIN_TOKEN"
expect_code "root_id=D1" 200 0
expect "指定 D1 后只返回 D1 子树，D1 成为响应根" "$(all_ids)" "[$D1_ID, $D2_ID, $D3_ID]"
expect "D1 保留不可见的原 parent_id" \
  "$(jget 'd["data"]["tree"][0]["parent_id"]')" "$ROOT_ID"
http GET "$URL?dept_id=$D1_ID" "$ADMIN_TOKEN"
expect_code "dept_id 是等价别名" 200 0
expect "dept_id 结果与 root_id 相同" "$(all_ids)" "[$D1_ID, $D2_ID, $D3_ID]"
http GET "$URL?root_id=$D1_ID&dept_id=$D1_ID" "$ADMIN_TOKEN"
expect_code "两个别名同值可以同时出现" 200 0

http GET "$URL?root_id=$D1_ID&depth=0" "$ADMIN_TOKEN"
expect_code "depth=0 仅指定根" 200 0
expect "只有 D1 且 children=[]" \
  "$(jget 'json.dumps([n["id"] for n in d["data"]["tree"]])+":"+json.dumps(d["data"]["tree"][0]["children"])')" \
  "[$D1_ID]:[]"
http GET "$URL?root_id=$D1_ID&depth=1" "$ADMIN_TOKEN"
expect_code "depth=1 保留根和直接子级" 200 0
expect "返回 D1/D2，不含 D3" "$(all_ids)" "[$D1_ID, $D2_ID]"
expect "D2 在裁剪后 children=[]" \
  "$(jget 'd["data"]["tree"][0]["children"][0]["children"]')" "[]"
http GET "$URL?root_id=$D1_ID&depth=2" "$ADMIN_TOKEN"
expect_code "depth=2 包含三层" 200 0
expect "返回 D1/D2/D3" "$(all_ids)" "[$D1_ID, $D2_ID, $D3_ID]"

http GET "$URL?depth=1" "$ADMIN_TOKEN"
expect_code "不指定根时按可见森林根计算深度" 200 0
expect "只保留根和一级部门，不含 TEAM/D2" "$(all_ids)" "[$ROOT_ID, $MARKET_ID, $D1_ID]"
http GET "$URL?depth=0" "$ADMIN_TOKEN"
expect_code "无 root + depth=0 只返回森林根" 200 0
expect "管理员森林根为租户根" "$(root_ids)" "[$ROOT_ID]"

echo
echo "[5/7] 有限授权、不可见根、跨租户"
http GET "$URL" "$LIMITED_TOKEN"
expect_code "scope=2 有限用户查询" 200 0
expect "只见 D1/D2/D3" "$(all_ids)" "[$D1_ID, $D2_ID, $D3_ID]"
http GET "$URL?root_id=$D1_ID&depth=1" "$LIMITED_TOKEN"
expect_code "有限授权 + 指定根和深度" 200 0
expect "只见 D1/D2" "$(all_ids)" "[$D1_ID, $D2_ID]"
http GET "$URL" "$SCOPE1_TOKEN"
expect_code "scope=1 用户查询" 200 0
expect "只见 D2，不带 D3" "$(all_ids)" "[$D2_ID]"
http GET "$URL?root_id=$D2_ID&depth=0" "$SCOPE1_TOKEN"
expect_code "scope=1 指定可见根" 200 0
expect "只返回 D2" "$(all_ids)" "[$D2_ID]"

BEFORE=$(db_digest)
for root in "$ROOT_ID" "$MARKET_ID" 999999; do
  http GET "$URL?root_id=$root" "$LIMITED_TOKEN"
  expect_code "不可见或不存在的根 $root：统一 1004" 404 1004
done
http GET "$URL?root_id=$ACME_ROOT_ID" "$ADMIN_TOKEN"
expect_code "default 指定 acme 根：1004" 404 1004
http GET "$URL?root_id=$D1_ID" "$ACME_TOKEN"
expect_code "acme 指定 default 根：1004" 404 1004
expect "1004 查询不改变数据库" "$(db_digest)" "$BEFORE"

http GET "$URL" "$ACME_TOKEN"
expect_code "acme 管理员只见自己的根" 200 0
expect "acme 树只有 acme 根" "$(all_ids)" "[$ACME_ROOT_ID]"

echo
echo "[6/7] 非法 query：管理员收到 1000，数据库不变"
CASES=(
  "root_id 非整数|root_id=abc"
  "dept_id 非整数|dept_id=1.5"
  "depth 为负数|depth=-1"
  "depth 为小数|depth=1.5"
  "depth 非整数|depth=abc"
  "root_id 重复|root_id=$D1_ID&root_id=$D2_ID"
  "depth 重复|depth=0&depth=1"
  "两个别名不同|root_id=$D1_ID&dept_id=$D2_ID"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}
  query=${item#*|}
  BEFORE=$(db_digest)
  http GET "$URL?$query" "$ADMIN_TOKEN"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
http GET "$URL?root_id=%FF" "$ADMIN_TOKEN"
expect_code "非法 UTF-8 query：统一 1000" 400 1000

echo
echo "[7/7] 只读性、伪造租户参数与日志安全"
BEFORE=$(db_digest)
http GET "$URL?tenant_id=2&user_id=999" "$ADMIN_TOKEN"
expect_code "忽略未知 tenant_id/user_id 参数" 200 0
expect "仍是 default 完整树" "$(all_ids)" \
  "[$ROOT_ID, $MARKET_ID, $TEAM_ID, $D1_ID, $D2_ID, $D3_ID]"
expect "查询前后全库完全不变" "$(db_digest)" "$BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$LIMITED_TOKEN" -e "$SCOPE1_TOKEN" -e "$NOBODY_TOKEN" -e "$MANAGER_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
