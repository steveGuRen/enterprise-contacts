#!/usr/bin/env bash
# 节点 16：GET /api/v1/me/permissions
# 验证：root scope=2 展开全部后代；D scope=1 仅 D；D scope=2 含全部后代但不含上级/兄弟；
# 多权限码、多授权并集和重叠去重；无授权 items=[]；删除授权后原令牌结果立即收缩；
# 未登录 1001、坏令牌 1001、非法 query 1000；响应不含其他用户数据，GET 不写审计。
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/grants_fixture.sh"

PORT=18116
BASE="http://127.0.0.1:$PORT"
build_server
report_init 16_my_permissions

new_work_dir n16
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

PW="Clerk_123456"
grant_setup
grant_create_role "$ADMIN_TOKEN" Reader '["contact:read","audit:read"]'
expect_code "default 创建 Reader（两个权限码）" 200 0
READER_ID=$NEW_ROLE_ID

for name in rootone scopeone scopetwo union empty manager; do
  grant_create_user "$ADMIN_TOKEN" "$name" "$PW"
  expect_code "创建用户 $name" 200 0
  case "$name" in
    rootone) ROOTONE_ID=$NEW_USER_ID ;;
    scopeone) SCOPEONE_ID=$NEW_USER_ID ;;
    scopetwo) SCOPETWO_ID=$NEW_USER_ID ;;
    union) UNION_ID=$NEW_USER_ID ;;
    empty) EMPTY_ID=$NEW_USER_ID ;;
    manager) MANAGER_ID=$NEW_USER_ID ;;
  esac
done

D_ID=$(grant_add_dept 1 "$ROOT_ID" 研发部 dev)
BACKEND_ID=$(grant_add_dept 1 "$D_ID" 后端组 backend)
FRONTEND_ID=$(grant_add_dept 1 "$D_ID" 前端组 frontend)
MARKETING_ID=$(grant_add_dept 1 "$ROOT_ID" 市场部 marketing)
ALL_DEPT_IDS=$(db "SELECT id FROM dept WHERE tenant_id=1 ORDER BY id" | paste -sd, -)

grant_for() {
  local uid=$1 role=$2 dept=$3 scope=$4
  http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
    "{\"user_id\":$uid,\"role_id\":$role,\"dept_id\":$dept,\"scope\":$scope}"
  expect_code "授权 user=$uid dept=$dept scope=$scope" 200 0
  LAST_GRANT_ID=$(jget 'd.get("data").get("id")')
}

grant_for "$ROOTONE_ID" "$READER_ID" "$ROOT_ID" 2
grant_for "$SCOPEONE_ID" "$READER_ID" "$D_ID" 1
grant_for "$SCOPETWO_ID" "$READER_ID" "$D_ID" 2
grant_for "$UNION_ID" "$READER_ID" "$D_ID" 2
UNION_GRANT_D=$LAST_GRANT_ID
grant_for "$UNION_ID" "$READER_ID" "$BACKEND_ID" 1
grant_for "$UNION_ID" "$READER_ID" "$MARKETING_ID" 1

# login_me <用户名>：设置 ME_TOKEN，并把当前响应切换为 /me/permissions。
login_me() {
  grant_login default "$1" "$PW"
  expect_code "$1 登录" 200 0
  ME_TOKEN=$LOGIN_TOKEN
  http GET "$ME_PERMISSIONS_URL" "$ME_TOKEN"
  expect_code "$1 查询我的权限" 200 0
}

# expect_permission <code> <逗号分隔的期望部门 id>；空串表示该 code 不存在。
expect_permission() {
  local code=$1 expected=$2 actual
  actual=$(jget '",".join(",".join(str(i) for i in x["dept_ids"]) for x in d["data"]["items"] if x["code"]=="'"$code"'")')
  expect "$code 的 dept_ids" "$actual" "$expected"
  if [ -n "$expected" ]; then
    expect "$code 的部门 id 升序且无重复" \
      "$(jget 'next(x["dept_ids"] for x in d["data"]["items"] if x["code"]=="'"$code"'") == sorted(set(next(x["dept_ids"] for x in d["data"]["items"] if x["code"]=="'"$code"'")))')" "True"
  fi
}

expect_only_codes() {
  expect "权限码按字典序且只含期望集合" \
    "$(jget 'json.dumps([x["code"] for x in d["data"]["items"]])')" "$1"
}

echo
echo "[1/6] 未登录、坏令牌、非法 query 与响应 envelope"
BEFORE=$(db_digest)
http GET "$ME_PERMISSIONS_URL"
expect_code "无令牌" 401 1001
http_raw GET "$ME_PERMISSIONS_URL?x=%FF" "" ""
expect_code "无令牌 + 非法 query：仍为 1001" 401 1001
http GET "$ME_PERMISSIONS_URL" "no-such-token"
expect_code "坏令牌" 401 1001
expect "鉴权失败不写库" "$(db_digest)" "$BEFORE"

grant_login default empty "$PW"
EMPTY_TOKEN=$LOGIN_TOKEN
http GET "$ME_PERMISSIONS_URL?unexpected=1" "$EMPTY_TOKEN"
expect_code "未知 query 被忽略" 200 0
http GET "$ME_PERMISSIONS_URL?tenant_id=2" "$EMPTY_TOKEN"
expect_code "伪造 tenant_id query 被忽略" 200 0
http GET "$ME_PERMISSIONS_URL?x=%FF" "$EMPTY_TOKEN"
expect_code "本接口未定义 query 参数，未知/非法编码的未知参数均忽略" 200 0
echo
echo "[2/6] 无授权账号：items=[]，不返回 admin 或其他用户权限"
http GET "$ME_PERMISSIONS_URL" "$EMPTY_TOKEN"
expect_code "empty 查询成功" 200 0
expect "无任何授权时 data.items=[]" "$(jget 'd["data"]["items"]')" "[]"
expect "响应结构只有 code/msg/data/items" \
  "$(jget 'sorted(d.keys()) == ["code","data","msg"] and d["data"] == {"items":[]}')" "True"

echo
echo "[3/6] scope=1 仅 D；scope=2 含 D 及全部后代，不含上级和兄弟"
login_me scopeone
expect_only_codes '["audit:read", "contact:read"]'
expect_permission contact:read "$D_ID"
expect_permission audit:read "$D_ID"
expect "scope1 不含 root/backend/frontend/marketing" \
  "$(jget 'set(d["data"]["items"][0]["dept_ids"]) == {'"$D_ID"'}')" "True"

login_me scopetwo
SUBTREE_IDS=$(printf '%s\n' "$D_ID" "$BACKEND_ID" "$FRONTEND_ID" | sort -n | paste -sd, -)
expect_permission contact:read "$SUBTREE_IDS"
expect_permission audit:read "$SUBTREE_IDS"
expect "scope2 不含 root 和兄弟 marketing" \
  "$(jget 'all('"$ROOT_ID"' not in x["dept_ids"] and '"$MARKETING_ID"' not in x["dept_ids"] for x in d["data"]["items"])')" "True"

echo
echo "[4/6] root scope=2 展开全树；多授权取并集且重叠部门去重"
login_me rootone
expect_permission contact:read "$ALL_DEPT_IDS"
expect_permission audit:read "$ALL_DEPT_IDS"
expect "root scope2 含根、D、两个子部门和 marketing，共 5 个" \
  "$(jget 'all(len(x["dept_ids"])==5 for x in d["data"]["items"])')" "True"

login_me union
UNION_IDS=$(printf '%s\n' "$D_ID" "$BACKEND_ID" "$FRONTEND_ID" "$MARKETING_ID" | sort -n | paste -sd, -)
expect_permission contact:read "$UNION_IDS"
expect_permission audit:read "$UNION_IDS"
expect "D2 与 backend1 重叠只出现一次，且不含 root" \
  "$(jget 'all(x["dept_ids"].count('"$BACKEND_ID"')==1 and '"$ROOT_ID"' not in x["dept_ids"] for x in d["data"]["items"])')" "True"

echo
echo "[5/6] 删除一条授权后立即重算；acme 数据不能串入"
# union 的 D2 删除后，只剩 backend1 和 marketing1。
http DELETE "$GRANTS_URL/$UNION_GRANT_D" "$ADMIN_TOKEN"
expect_code "管理员删除 union 的 D2 授权" 200 0
http GET "$ME_PERMISSIONS_URL" "$ME_TOKEN"
expect_code "union 使用原令牌再次查询" 200 0
AFTER_DELETE=$(printf '%s\n' "$BACKEND_ID" "$MARKETING_ID" | sort -n | paste -sd, -)
expect_permission contact:read "$AFTER_DELETE"
expect_permission audit:read "$AFTER_DELETE"

# manager 有 default 根部门 perm:manage，可直接删除自己的授权；随后 /me/permissions 为空。
grant_create_role "$ADMIN_TOKEN" Manager '["perm:manage"]'
expect_code "创建 Manager" 200 0
MANAGER_ROLE=$NEW_ROLE_ID
grant_for "$MANAGER_ID" "$MANAGER_ROLE" "$ROOT_ID" 2
MANAGER_GRANT=$(db "SELECT id FROM role_grant WHERE user_id=$MANAGER_ID AND role_id=$MANAGER_ROLE")
grant_login default manager "$PW"
MANAGER_TOKEN=$LOGIN_TOKEN
http DELETE "$GRANTS_URL/$MANAGER_GRANT" "$MANAGER_TOKEN"
expect_code "manager 删除自己的管理授权" 200 0
http GET "$ME_PERMISSIONS_URL" "$MANAGER_TOKEN"
expect_code "删除后原令牌仍可登录查询自己的权限" 200 0
expect "manager 的 Reader 授权不存在，删除后 items=[]" "$(jget 'd["data"]["items"]')" "[]"

grant_create_user "$ACME_TOKEN" acmeuser "$PW"
expect_code "acme 创建 acmeuser" 200 0
ACME_USER_ID=$NEW_USER_ID
grant_create_role "$ACME_TOKEN" AcmeReader '["contact:read"]'
expect_code "acme 创建 AcmeReader" 200 0
ACME_ROLE_ID=$NEW_ROLE_ID
http POST "$GRANTS_URL" "$ACME_TOKEN" \
  "{\"user_id\":$ACME_USER_ID,\"role_id\":$ACME_ROLE_ID,\"dept_id\":$ACME_ROOT_ID,\"scope\":2}"
expect_code "acme 给 acmeuser 授权" 200 0
grant_login acme acmeuser "$PW"
ACME_USER_TOKEN=$LOGIN_TOKEN
http GET "$ME_PERMISSIONS_URL" "$ACME_USER_TOKEN"
expect_code "acmeuser 查询自己的权限" 200 0
ACME_ALL=$(db "SELECT id FROM dept WHERE tenant_id=2 ORDER BY id" | paste -sd, -)
expect_permission contact:read "$ACME_ALL"
expect "acme 不返回 default 的部门 id" \
  "$(jget 'all(i not in ('"$ALL_DEPT_IDS"') for x in d["data"]["items"] for i in x["dept_ids"])')" "True"

echo
echo "[6/6] 只读性、独立 SQL 对比与日志"
login_me scopetwo
AUDIT_BEFORE=$(db_count audit_log)
BEFORE=$(db_digest)
http GET "$ME_PERMISSIONS_URL" "$ME_TOKEN"
expect_code "再次查询成功" 200 0
expect "查询前后数据库不变" "$(db_digest)" "$BEFORE"
expect "GET /me/permissions 不新增审计" "$(db_count audit_log)" "$AUDIT_BEFORE"
# 直接按接口的 (code,dept_id) 扁平序列与独立递归 SQL 对照。
EXPECTED_FLAT=$(db "
  WITH RECURSIVE reach(grant_id,dept_id) AS (
    SELECT g.id,g.dept_id FROM role_grant g
    WHERE g.tenant_id=1 AND g.user_id=$SCOPETWO_ID
    UNION
    SELECT r.grant_id,d.id FROM dept d
    JOIN reach r ON d.parent_id=r.dept_id
    JOIN role_grant g ON g.id=r.grant_id
    WHERE g.scope=2 AND d.tenant_id=1
  )
  SELECT DISTINCT rp.code,r.dept_id FROM reach r
  JOIN role_grant g ON g.id=r.grant_id
  JOIN role_permission rp ON rp.role_id=g.role_id
  ORDER BY rp.code,r.dept_id" | tr '|' ':' | tr '\n' ';')
ACTUAL_FLAT=$(jget '";".join(x["code"]+":"+str(i) for x in d["data"]["items"] for i in x["dept_ids"])+(";" if d["data"]["items"] else "")')
expect "scopetwo 的全部 (code,dept_id) 与独立递归 SQL 一致" "$ACTUAL_FLAT" "$EXPECTED_FLAT"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$ME_TOKEN" -e "$EMPTY_TOKEN" -e "$MANAGER_TOKEN" -e "$ACME_USER_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
