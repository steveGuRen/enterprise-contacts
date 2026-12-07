#!/usr/bin/env bash
# 节点 14：GET /api/v1/grants?user_id=
# 验证：全部列表和按用户过滤的字段、顺序与 SQL 完全一致；附带 username/role_name/dept_name；
# 只返回本租户；user_id 跨租户/不存在 1004；非法/重复 query 1000；未登录 1001、无权限 1003；
# 空结果为 items=[]，GET 不写审计、不改变数据库。
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/grants_fixture.sh"

PORT=18114
BASE="http://127.0.0.1:$PORT"
build_server
report_init 14_list_grants

new_work_dir n14
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

CLERK_PW="Clerk_123456"
NOBODY_PW="Nobody_123456"

grant_setup
grant_create_user "$ADMIN_TOKEN" clerk "$CLERK_PW"
expect_code "default 创建 clerk" 200 0
CLERK_ID=$NEW_USER_ID
grant_create_user "$ADMIN_TOKEN" other "$CLERK_PW"
expect_code "default 创建 other" 200 0
OTHER_ID=$NEW_USER_ID
grant_create_user "$ADMIN_TOKEN" nobody "$NOBODY_PW"
expect_code "default 创建 nobody" 200 0
grant_create_role "$ADMIN_TOKEN" Reader '["contact:read"]'
expect_code "default 创建 Reader" 200 0
READER_ID=$NEW_ROLE_ID
grant_create_role "$ADMIN_TOKEN" Auditor '["audit:read"]'
expect_code "default 创建 Auditor" 200 0
AUDITOR_ID=$NEW_ROLE_ID
DEV_ID=$(grant_add_dept 1 "$ROOT_ID" 研发部 dev)
BACKEND_ID=$(grant_add_dept 1 "$DEV_ID" 后端组 backend)

http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
  "{\"user_id\":$CLERK_ID,\"role_id\":$READER_ID,\"dept_id\":$DEV_ID,\"scope\":1}"
expect_code "clerk 研发部 scope=1" 200 0
CLERK_GRANT1=$(jget 'd.get("data").get("id")')
http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
  "{\"user_id\":$CLERK_ID,\"role_id\":$AUDITOR_ID,\"dept_id\":$BACKEND_ID,\"scope\":2}"
expect_code "clerk 后端组 scope=2" 200 0
CLERK_GRANT2=$(jget 'd.get("data").get("id")')
http POST "$GRANTS_URL" "$ADMIN_TOKEN" \
  "{\"user_id\":$OTHER_ID,\"role_id\":$READER_ID,\"dept_id\":$ROOT_ID,\"scope\":2}"
expect_code "other 根部门 scope=2" 200 0
OTHER_GRANT=$(jget 'd.get("data").get("id")')

grant_create_user "$ACME_TOKEN" acmeuser "$CLERK_PW"
expect_code "acme 创建 acmeuser" 200 0
ACME_USER_ID=$NEW_USER_ID
grant_create_role "$ACME_TOKEN" AcmeReader '["contact:read"]'
expect_code "acme 创建 AcmeReader" 200 0
ACME_ROLE_ID=$NEW_ROLE_ID
http POST "$GRANTS_URL" "$ACME_TOKEN" \
  "{\"user_id\":$ACME_USER_ID,\"role_id\":$ACME_ROLE_ID,\"dept_id\":$ACME_ROOT_ID,\"scope\":2}"
expect_code "acme 创建自己的授权" 200 0

grant_login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

# expected_grants <租户> [user_id]：SQL 输出与接口相同的字段和 id DESC 顺序。
expected_grants() {
  local tid=$1 uid=${2:-} where="g.tenant_id=$1" dump
  [ -n "$uid" ] && where="$where AND g.user_id=$uid"
  dump=$(db "SELECT g.id,g.user_id,u.username,g.role_id,r.name,g.dept_id,d.name,
                    g.scope,g.created_by,g.created_at
             FROM role_grant g
             JOIN user u ON u.id=g.user_id AND u.tenant_id=g.tenant_id
             JOIN role r ON r.id=g.role_id AND r.tenant_id=g.tenant_id
             JOIN dept d ON d.id=g.dept_id AND d.tenant_id=g.tenant_id
             WHERE $where ORDER BY g.id DESC")
  GRANTS_DUMP="$dump" python3 - <<'PY'
import json, os
keys = ["id", "user_id", "username", "role_id", "role_name", "dept_id",
        "dept_name", "scope", "created_by", "created_at"]
items = []
for line in os.environ["GRANTS_DUMP"].splitlines():
    if not line:
        continue
    cells = line.split("|")
    item = dict(zip(keys, cells))
    for key in ("id", "user_id", "role_id", "dept_id", "scope", "created_by"):
        item[key] = int(item[key])
    items.append(item)
print(json.dumps(items, sort_keys=True, ensure_ascii=False))
PY
}

expect_items_match_db() {
  local label=$1 expected actual
  shift
  expected=$(expected_grants "$@")
  actual=$(jget 'json.dumps(d.get("data").get("items"), sort_keys=True, ensure_ascii=False)')
  expect "$label" "$actual" "$expected"
}

echo
echo "[1/5] 未登录、坏令牌、无权限与非法 query"
BEFORE=$(db_digest)
http GET "$GRANTS_URL"
expect_code "无令牌" 401 1001
http GET "$GRANTS_URL?user_id=$CLERK_ID" "no-such-token"
expect_code "坏令牌" 401 1001
http GET "$GRANTS_URL" "$NOBODY_TOKEN"
expect_code "没有 perm:manage 的 nobody：1003" 403 1003
http GET "$GRANTS_URL?user_id=abc" "$NOBODY_TOKEN"
expect_code "无权限时先返回 1003 而不是 query 1000" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"

for query in "user_id=abc" "user_id=" "user_id=1.5" "user_id=%FF" "user_id=$CLERK_ID&user_id=$OTHER_ID"; do
  http GET "$GRANTS_URL?$query" "$ADMIN_TOKEN"
  expect_code "非法 user_id query：$query" 400 1000
done
expect "非法 query 后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[2/5] 全部列表与数据库逐字段一致，包含名字字段"
http GET "$GRANTS_URL" "$ADMIN_TOKEN"
expect_code "default 管理员查询全部授权" 200 0
expect "data 只有 items，响应结构为 code/msg/data" \
  "$(jget 'sorted(d.keys()) == ["code","data","msg"] and sorted(d["data"].keys()) == ["items"]')" "True"
expect_items_match_db "全部授权按 id 倒序且十个字段与 SQL 完全一致" 1
expect "default 共 4 条授权（含 admin 初始授权）" "$(jget 'len(d["data"]["items"])')" "4"
expect "第一条是 other 的最新授权" \
  "$(jget '[d["data"]["items"][0]["id"],d["data"]["items"][0]["user_id"]]')" "[$OTHER_GRANT, $OTHER_ID]"
expect "clerk 的两条附带正确用户名、角色名和部门名" \
  "$(jget 'sorted((g["id"],g["username"],g["role_name"],g["dept_name"],g["scope"]) for g in d["data"]["items"] if g["user_id"]=='"$CLERK_ID"')')" \
  "[($CLERK_GRANT1, 'clerk', 'Reader', '研发部', 1), ($CLERK_GRANT2, 'clerk', 'Auditor', '后端组', 2)]"
expect "列表不返回 tenant_id 或其他内部字段" \
  "$(jget 'sorted(d["data"]["items"][0].keys())')" \
  "['created_at', 'created_by', 'dept_id', 'dept_name', 'id', 'role_id', 'role_name', 'scope', 'user_id', 'username']"

echo
echo "[3/5] user_id 过滤、无授权用户和伪造 tenant_id"
http GET "$GRANTS_URL?user_id=$CLERK_ID" "$ADMIN_TOKEN"
expect_code "按 clerk 过滤成功" 200 0
expect_items_match_db "clerk 列表与 SQL 完全一致" 1 "$CLERK_ID"
expect "只返回 clerk 的 2 条" \
  "$(jget 'len(d["data"]["items"]) and all(g["user_id"]=='"$CLERK_ID"' for g in d["data"]["items"])')" "True"
http GET "$GRANTS_URL?user_id=$OTHER_ID" "$ADMIN_TOKEN"
expect_code "按 other 过滤成功" 200 0
expect_items_match_db "other 列表与 SQL 一致" 1 "$OTHER_ID"
NOBODY_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='nobody'")
http GET "$GRANTS_URL?user_id=$NOBODY_ID" "$ADMIN_TOKEN"
expect_code "合法用户但没有授权：200" 200 0
expect "空列表是 [] 而不是 null" "$(jget 'd["data"]["items"]')" "[]"
http GET "$GRANTS_URL?user_id=$CLERK_ID&tenant_id=2" "$ADMIN_TOKEN"
expect_code "伪造 tenant_id 查询参数被忽略" 200 0
expect_items_match_db "结果仍只按令牌租户和 clerk 过滤" 1 "$CLERK_ID"

echo
echo "[4/5] 跨租户/不存在 user_id：1004；acme 只看自己"
BEFORE=$(db_digest)
http GET "$GRANTS_URL?user_id=$ACME_USER_ID" "$ADMIN_TOKEN"
expect_code "default 用 acme 的 user_id 查询：1004" 404 1004
http GET "$GRANTS_URL?user_id=999999" "$ADMIN_TOKEN"
expect_code "user_id 不存在：1004" 404 1004
expect "失败查询不改变数据库" "$(db_digest)" "$BEFORE"
http GET "$GRANTS_URL" "$ACME_TOKEN"
expect_code "acme 查询自己的列表" 200 0
expect_items_match_db "acme 列表只含本租户授权" 2
expect "acme 看不到 default 的 Clerk/Reader/研发部" \
  "$(jget 'any(g["username"] in ("clerk","other") or g["role_name"] in ("Reader","Auditor") for g in d["data"]["items"])')" "False"

echo
echo "[5/5] 只读性：无审计、全库摘要不变"
AUDIT_BEFORE=$(db_count audit_log)
BEFORE=$(db_digest)
http GET "$GRANTS_URL?user_id=$CLERK_ID" "$ADMIN_TOKEN"
expect_code "再次查询成功" 200 0
expect "查询前后数据库完全不变" "$(db_digest)" "$BEFORE"
expect "GET 不新增任何审计" "$(db_count audit_log)" "$AUDIT_BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$CLERK_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
