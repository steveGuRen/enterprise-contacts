#!/usr/bin/env bash
# 节点 21：GET /api/v1/me/tree
# 验证：scope=2 子树不含上级、scope=1 仅本部门、多授权并集与森林组装、
# 无权限/无授权为空、跨租户隔离、排序和节点字段、GET 全库只读；无令牌 1001；日志不含令牌。
PORT="${PORT:-18121}"
source "$(dirname "$0")/lib.sh"

build_server
report_init 21_me_tree

new_work_dir n21
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/me/tree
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

make_viewer() {
  local username=$1
  http POST /api/v1/users "$ADMIN_TOKEN" "{\"username\":\"$username\",\"password\":\"$USER_PW\"}"
  expect_code "创建账号 $username" 200 0 >&2
  local uid role
  uid=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='$username'")
  role=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='viewer'")
  if [ "$3" != "0" ]; then
    db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by) VALUES (1,$uid,$role,$2,$3,$ADMIN_ID)"
  fi
  echo "$uid"
}

# tree_ids：按响应先序输出 id，便于核对集合与嵌套。
tree_ids() { jget 'json.dumps([n["id"] for n in d["data"]["tree"]])'; }

# all_ids：按先序展开最近响应中的全部可见节点 id。
all_ids() {
  python3 -c 'import json,sys
d=json.loads(sys.argv[1]); out=[]
def walk(n):
    out.append(n["id"])
    for child in n["children"]:
        walk(child)
for root in d["data"]["tree"]:
    walk(root)
print(json.dumps(out))' "$RESP"
}

echo
echo "[1/6] 准备：根-D1-D2-D3、市场部/独立组、viewer 角色和 acme 租户"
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
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")

D1_ID=$(create_dept "$ADMIN_TOKEN" "$ROOT_ID" D1 d1)
D2_ID=$(create_dept "$ADMIN_TOKEN" "$D1_ID" D2 d2)
D3_ID=$(create_dept "$ADMIN_TOKEN" "$D2_ID" D3 d3)
MARKET_ID=$(create_dept "$ADMIN_TOKEN" "$ROOT_ID" 市场部 market)
TEAM_ID=$(create_dept "$ADMIN_TOKEN" "$MARKET_ID" 独立组 team)
db_exec "UPDATE dept SET sort_no=20 WHERE id=$D2_ID"
db_exec "UPDATE dept SET sort_no=10 WHERE id=$D3_ID"

http POST /api/v1/roles "$ADMIN_TOKEN" '{"name":"viewer","permission_codes":["contact:read"]}'
expect_code "创建只有 contact:read 的 viewer 角色" 200 0
http POST /api/v1/roles "$ADMIN_TOKEN" '{"name":"manager","permission_codes":["perm:manage"]}'
expect_code "创建没有 contact:read 的 manager 角色" 200 0

NOTHING_ID=$(make_viewer nobody "$D1_ID" 0)
login default nobody "$USER_PW"
NOBODY_TOKEN=$LOGIN_TOKEN
SCOPE2_ID=$(make_viewer scope2 "$D1_ID" 2)
login default scope2 "$USER_PW"
SCOPE2_TOKEN=$LOGIN_TOKEN
SCOPE1_ID=$(make_viewer scope1 "$D1_ID" 1)
login default scope1 "$USER_PW"
SCOPE1_TOKEN=$LOGIN_TOKEN
UNION_ID=$(make_viewer union "$D2_ID" 1)
ROLE_ID=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='viewer'")
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by) VALUES (1,$UNION_ID,$ROLE_ID,$MARKET_ID,2,$ADMIN_ID)"
login default union "$USER_PW"
UNION_TOKEN=$LOGIN_TOKEN
MANAGER_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
http POST /api/v1/users "$ADMIN_TOKEN" "{\"username\":\"manager\",\"password\":\"$USER_PW\"}"
expect_code "创建 manager" 200 0
MANAGER_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='manager'")
MANAGER_ROLE=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='manager'")
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by) VALUES (1,$MANAGER_ID,$MANAGER_ROLE,$ROOT_ID,2,$ADMIN_ID)"
login default manager "$USER_PW"
MANAGER_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 未登录和无效令牌；无授权/无 contact:read 返回空森林"
BEFORE=$(db_digest)
http GET "$URL"
expect_code "无令牌" 401 1001
http GET "$URL" "no-such-token"
expect_code "坏令牌" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

http GET "$URL" "$NOBODY_TOKEN"
expect_code "没有任何授权的已登录用户：200" 200 0
expect "空授权返回空树" "$(jget 'd["data"]["tree"]')" "[]"
http GET "$URL" "$MANAGER_TOKEN"
expect_code "只有 perm:manage、没有 contact:read：200" 200 0
expect "无 contact:read 时也是空树" "$(jget 'd["data"]["tree"]')" "[]"
expect "这些查询没有修改数据库" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] scope=2：D1 及全部后代，但不含根或其他上级"
http GET "$URL" "$SCOPE2_TOKEN"
expect_code "scope=2 查询成功" 200 0
expect "森林根只有 D1" "$(jget '[n["id"] for n in d["data"]["tree"]]')" "[$D1_ID]"
expect "D1 子树恰好是 D1/D2/D3" "$(all_ids)" "[$D1_ID, $D2_ID, $D3_ID]"
expect "不包含根、市场部或独立组" "$(all_ids)" "[$D1_ID, $D2_ID, $D3_ID]"
expect "D1 的 parent_id 仍是不可见的根 id，但 D1 作为森林根" \
  "$(jget 'd["data"]["tree"][0]["parent_id"]')" "$ROOT_ID"
expect "D2 下仍有 D3" \
  "$(jget 'd["data"]["tree"][0]["children"][0]["id"]')" "$D2_ID"
expect "D3 是叶子" \
  "$(jget 'd["data"]["tree"][0]["children"][0]["children"][0]["children"]')" "[]"

echo
echo "[4/6] scope=1：仅 D1，不带 D2/D3"
http GET "$URL" "$SCOPE1_TOKEN"
expect_code "scope=1 查询成功" 200 0
expect "只返回 D1 一个节点" "$(tree_ids)" "[$D1_ID]"
expect "D1 children 为空数组" "$(jget 'd["data"]["tree"][0]["children"]')" "[]"

echo
echo "[5/6] 多授权并集、排序、字段与跨租户隔离"
http GET "$URL" "$UNION_TOKEN"
expect_code "D2 scope=1 + 市场部 scope=2 查询成功" 200 0
expect "两个不相交授权形成两棵森林树，根顺序按 sort_no/id（D2=20，市场部=0）" \
  "$(jget '[n["id"] for n in d["data"]["tree"]]')" "[$MARKET_ID, $D2_ID]"
expect "D2 不因 D1 不可见而带出 D3" \
  "$(jget 'd["data"]["tree"][1]["children"]')" "[]"
expect "市场部下包含独立组" \
  "$(jget '[n["id"] for n in d["data"]["tree"][0]["children"]]')" "[$TEAM_ID]"
expect "可见节点字段完整且不含 tenant_id/时间" \
  "$(jget 'sorted(d["data"]["tree"][0].keys())')" \
  "['children', 'code', 'id', 'leader_id', 'name', 'parent_id', 'sort_no', 'status']"

http GET "$URL" "$ACME_TOKEN"
expect_code "acme 管理员只有 acme 根授权，但角色含 contact:read" 200 0
expect "只返回 acme 根，不含 default 部门" "$(tree_ids)" "[$ACME_ROOT_ID]"
expect "acme 根的 tenant 隔离由数据保证，parent_id=null" \
  "$(jget 'd["data"]["tree"][0]["parent_id"]')" "None"

echo
echo "[6/6] 只读性、伪造参数与日志安全"
BEFORE=$(db_digest)
http GET "$URL?tenant_id=2&user_id=$ACME_ADMIN_ID" "$SCOPE2_TOKEN"
expect_code "忽略伪造 tenant_id/user_id 查询参数" 200 0
expect "结果仍是当前用户自己的 D1 子树" "$(tree_ids)" "[$D1_ID]"
expect "查询前后全库不变（含审计、令牌）" "$(db_digest)" "$BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SCOPE2_TOKEN" -e "$SCOPE1_TOKEN" -e "$UNION_TOKEN" -e "$MANAGER_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
