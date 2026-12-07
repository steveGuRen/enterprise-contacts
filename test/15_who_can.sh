#!/usr/bin/env bash
# 节点 15：GET /api/v1/grants/who-can?dept_id=&code=
# 组织：root(上级) -> D(研发部) -> child(后端组)，另有 sibling(市场部)。
# 甲在 D scope=2；乙在 child scope=2；丙在 root scope=2；丁在 root scope=1；
# one 在 D scope=1。查 D 应含甲、丙、one，不含乙、丁；并验证多授权去重和 employee_id。
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/grants_fixture.sh"

PORT=18115
BASE="http://127.0.0.1:$PORT"
build_server
report_init 15_who_can

new_work_dir n15
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

PW="Clerk_123456"
NOBODY_PW="$PW"

grant_setup
grant_create_role "$ADMIN_TOKEN" Reader '["contact:read"]'
expect_code "default 创建 Reader" 200 0
READER_ID=$NEW_ROLE_ID
grant_create_role "$ADMIN_TOKEN" OtherReader '["contact:read"]'
expect_code "default 创建 OtherReader" 200 0
OTHER_ROLE_ID=$NEW_ROLE_ID
grant_create_role "$ADMIN_TOKEN" NoRead '["audit:read"]'
expect_code "default 创建无 contact:read 的角色" 200 0
NOREAD_ID=$NEW_ROLE_ID

for name in jia yi bing ding one other nobody; do
  grant_create_user "$ADMIN_TOKEN" "$name" "$PW"
  expect_code "创建用户 $name" 200 0
  case "$name" in
    jia) JIA_ID=$NEW_USER_ID ;;
    yi) YI_ID=$NEW_USER_ID ;;
    bing) BING_ID=$NEW_USER_ID ;;
    ding) DING_ID=$NEW_USER_ID ;;
    one) ONE_ID=$NEW_USER_ID ;;
    other) OTHER_ID=$NEW_USER_ID ;;
    nobody) NOBODY_ID=$NEW_USER_ID ;;
  esac
done

D_ID=$(grant_add_dept 1 "$ROOT_ID" 研发部 dev)
CHILD_ID=$(grant_add_dept 1 "$D_ID" 后端组 backend)
SIBLING_ID=$(grant_add_dept 1 "$ROOT_ID" 市场部 marketing)

# grant_for <user> <role> <dept> <scope>
grant_for() {
  http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
    "{\"user_id\":$1,\"role_id\":$2,\"dept_id\":$3,\"scope\":$4}"
  expect_code "授权 user=$1 role=$2 dept=$3 scope=$4" 200 0
}
grant_for "$JIA_ID" "$READER_ID" "$D_ID" 2
grant_for "$JIA_ID" "$OTHER_ROLE_ID" "$D_ID" 1   # 同一用户重复满足，结果仍只出现一次
grant_for "$YI_ID" "$READER_ID" "$CHILD_ID" 2
grant_for "$BING_ID" "$READER_ID" "$ROOT_ID" 2
grant_for "$DING_ID" "$READER_ID" "$ROOT_ID" 1
grant_for "$ONE_ID" "$READER_ID" "$D_ID" 1
grant_for "$OTHER_ID" "$NOREAD_ID" "$D_ID" 2

# 给 jia 关联一个真实员工，验证 employee_id 原样返回。
db_exec "INSERT INTO employee (tenant_id,emp_no,name,dept_id) VALUES (1,'E-JIA','甲',$D_ID)"
JIA_EMP_ID=$(db "SELECT id FROM employee WHERE tenant_id=1 AND emp_no='E-JIA'")
db_exec "UPDATE user SET employee_id=$JIA_EMP_ID WHERE id=$JIA_ID"

grant_create_user "$ACME_TOKEN" acmeuser "$PW"
expect_code "acme 创建 acmeuser" 200 0
ACME_USER_ID=$NEW_USER_ID
grant_create_role "$ACME_TOKEN" AcmeReader '["contact:read"]'
expect_code "acme 创建 AcmeReader" 200 0
ACME_ROLE_ID=$NEW_ROLE_ID
http POST "$GRANTS_URL" "$ACME_TOKEN" \
  "{\"user_id\":$ACME_USER_ID,\"role_id\":$ACME_ROLE_ID,\"dept_id\":$ACME_ROOT_ID,\"scope\":2}"
expect_code "acme 根部门 scope=2 授权" 200 0

grant_login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN
WHO="$GRANTS_URL/who-can"
QUERY="dept_id=$D_ID&code=contact:read"

# expect_user_ids <说明> <逗号分隔的期望用户 id，按升序>
expect_user_ids() {
  local label=$1 expected=$2
  local actual
  actual=$(jget '",".join(str(u["user_id"]) for u in d["data"]["items"])')
  expect "$label（用户 id 升序、去重）" "$actual" "$expected"
}

# expect_who_matches_db <说明> <tenant_id> <dept_id> <code>：
# 不依赖接口结果，直接用递归祖先链查库，与当前响应的 user_id 集合比较。
expect_who_matches_db() {
  local label=$1 tid=$2 dept=$3 code=$4 expected actual
  expected=$(db "
    WITH RECURSIVE up(id) AS (
      SELECT id FROM dept WHERE id=$dept AND tenant_id=$tid
      UNION ALL
      SELECT d.parent_id FROM dept d JOIN up ON d.id=up.id
      WHERE d.parent_id IS NOT NULL AND d.tenant_id=$tid
    )
    SELECT DISTINCT g.user_id
    FROM role_grant g
    JOIN role_permission rp ON rp.role_id=g.role_id
    JOIN up ON up.id=g.dept_id
    WHERE g.tenant_id=$tid AND rp.code='$code'
      AND (g.scope=2 OR g.dept_id=$dept)
    ORDER BY g.user_id" | paste -sd, -)
  actual=$(jget '",".join(str(u["user_id"]) for u in d["data"]["items"])')
  expect "$label：与独立递归 SQL 结果一致" "$actual" "$expected"
}

echo
echo "[1/5] 未登录、无权限与非法/缺失 query"
BEFORE=$(db_digest)
http GET "$WHO?$QUERY"
expect_code "无令牌" 401 1001
http GET "$WHO?$QUERY" "no-such-token"
expect_code "坏令牌" 401 1001
http GET "$WHO?$QUERY" "$NOBODY_TOKEN"
expect_code "没有 perm:manage：1003" 403 1003
http GET "$WHO?dept_id=abc&code=bad" "$NOBODY_TOKEN"
expect_code "无权限优先于参数错误：1003" 403 1003
expect "鉴权失败不写库" "$(db_digest)" "$BEFORE"

http GET "$WHO?code=contact:read" "$ADMIN_TOKEN"
expect_code "缺少 dept_id" 400 1000
http GET "$WHO?dept_id=$D_ID" "$ADMIN_TOKEN"
expect_code "缺少 code" 400 1000
http GET "$WHO?dept_id=$D_ID&code=" "$ADMIN_TOKEN"
expect_code "code 为空" 400 1000
http GET "$WHO?dept_id=$D_ID&code=%20%20" "$ADMIN_TOKEN"
expect_code "code 只有空格" 400 1000
http GET "$WHO?dept_id=abc&code=contact:read" "$ADMIN_TOKEN"
expect_code "dept_id 非整数" 400 1000
http GET "$WHO?dept_id=&code=contact:read" "$ADMIN_TOKEN"
expect_code "dept_id 为空" 400 1000
http GET "$WHO?dept_id=%FF&code=contact:read" "$ADMIN_TOKEN"
expect_code "dept_id 非法 UTF-8 编码" 400 1000
http GET "$WHO?dept_id=$D_ID&code=no:such" "$ADMIN_TOKEN"
expect_code "未知权限码" 400 1000
http GET "$WHO?dept_id=$D_ID&code=contact:read&code=audit:read" "$ADMIN_TOKEN"
expect_code "重复 code 参数" 400 1000
http GET "$WHO?dept_id=$D_ID&dept_id=$CHILD_ID&code=contact:read" "$ADMIN_TOKEN"
expect_code "重复 dept_id 参数" 400 1000

echo
echo "[2/5] 核心场景：查 D 只含本部门/可覆盖 D 的上级授权"
http GET "$WHO?$QUERY" "$ADMIN_TOKEN"
expect_code "查询 D 上的 contact:read" 200 0
EXPECTED_D=$(printf '%s' "$ADMIN_ID,$JIA_ID,$BING_ID,$ONE_ID" | tr ',' '\n' | sort -n | paste -sd, -)
expect_user_ids "D 集合：甲、丙、one 和 admin；不含乙、丁及无该权限者" "$EXPECTED_D"
expect_who_matches_db "查 D contact:read" 1 "$D_ID" contact:read
expect "响应 data 只有 items，用户项只有约定的三个字段" \
  "$(jget 'sorted(d["data"].keys()) == ["items"] and all(sorted(u.keys()) == ["employee_id","user_id","username"] for u in d["data"]["items"])')" "True"
expect "甲因两条角色授权只出现一次" \
  "$(jget 'sum(u["user_id"]=='"$JIA_ID"' for u in d["data"]["items"])')" "1"
expect "甲的 employee_id 和 username 正确" \
  "$(jget '[(u["username"],u["employee_id"]) for u in d["data"]["items"] if u["user_id"]=='"$JIA_ID"']')" \
  "[('jia', $JIA_EMP_ID)]"
expect "未关联员工的用户 employee_id=null" \
  "$(jget '[u["employee_id"] for u in d["data"]["items"] if u["user_id"]=='"$BING_ID"']')" "[None]"

echo
echo "[3/5] 向后代、上级和兄弟部门查询，scope 边界正确"
http GET "$WHO?dept_id=$CHILD_ID&code=contact:read" "$ADMIN_TOKEN"
expect_code "查询 child" 200 0
EXPECTED_CHILD=$(printf '%s' "$ADMIN_ID,$JIA_ID,$YI_ID,$BING_ID" | tr ',' '\n' | sort -n | paste -sd, -)
expect_user_ids "child 含甲(D2)、乙(child2)、丙(root2)，不含 one(D1)" "$EXPECTED_CHILD"
expect_who_matches_db "查 child contact:read" 1 "$CHILD_ID" contact:read

http GET "$WHO?dept_id=$ROOT_ID&code=contact:read" "$ADMIN_TOKEN"
expect_code "查询 root" 200 0
EXPECTED_ROOT=$(printf '%s' "$ADMIN_ID,$BING_ID,$DING_ID" | tr ',' '\n' | sort -n | paste -sd, -)
expect_user_ids "root 不含下级 D/child 的授权，但丁的 root1 在本部门有效" "$EXPECTED_ROOT"
expect_who_matches_db "查 root contact:read" 1 "$ROOT_ID" contact:read

http GET "$WHO?dept_id=$SIBLING_ID&code=contact:read" "$ADMIN_TOKEN"
expect_code "查询 sibling" 200 0
EXPECTED_SIBLING=$(printf '%s' "$ADMIN_ID,$BING_ID" | tr ',' '\n' | sort -n | paste -sd, -)
expect_user_ids "sibling 不含甲/乙/one，只有 root2 的丙和 admin" "$EXPECTED_SIBLING"
expect_who_matches_db "查 sibling contact:read" 1 "$SIBLING_ID" contact:read

http GET "$WHO?dept_id=$D_ID&code=audit:read" "$ADMIN_TOKEN"
expect_code "改查 audit:read" 200 0
expect_user_ids "只有 audit:read 角色和 super_admin 符合" "$ADMIN_ID,$OTHER_ID"
expect_who_matches_db "查 D audit:read" 1 "$D_ID" audit:read
http GET "$WHO?dept_id=$D_ID&code=%20contact%3Aread%20%20" "$ADMIN_TOKEN"
expect_code "code 前后空格 trim 后仍可查询" 200 0
expect_who_matches_db "trim 后的 code" 1 "$D_ID" contact:read

echo
echo "[4/5] 跨租户/不存在部门 1004；acme 查询与 default 隔离"
BEFORE=$(db_digest)
http GET "$WHO?dept_id=$ACME_ROOT_ID&code=contact:read" "$ADMIN_TOKEN"
expect_code "default 查询 acme 部门：1004" 404 1004
http GET "$WHO?dept_id=999999&code=contact:read" "$ADMIN_TOKEN"
expect_code "部门不存在：1004" 404 1004
expect "失败查询不写库" "$(db_digest)" "$BEFORE"
http GET "$WHO?dept_id=$ACME_ROOT_ID&code=contact:read" "$ACME_TOKEN"
expect_code "acme 查询自己的根部门" 200 0
expect_user_ids "acme 只有 acmeadmin 和 acmeuser，不含 default 用户" "$ACME_ADMIN_ID,$ACME_USER_ID"
expect_who_matches_db "acme 根部门" 2 "$ACME_ROOT_ID" contact:read
expect "acme 结果不含 jia/bing" \
  "$(jget 'any(u["username"] in ("jia","bing") for u in d["data"]["items"])')" "False"

echo
echo "[5/5] 只读性与日志"
AUDIT_BEFORE=$(db_count audit_log)
BEFORE=$(db_digest)
http GET "$WHO?$QUERY" "$ADMIN_TOKEN"
expect_code "再次查询成功" 200 0
expect "查询前后数据库完全不变" "$(db_digest)" "$BEFORE"
expect "GET who-can 不新增审计" "$(db_count audit_log)" "$AUDIT_BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
