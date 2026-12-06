#!/usr/bin/env bash
# 节点 11：GET /api/v1/roles
# 验证：角色数量、顺序、id、名称、builtin、权限码与直接查库完全一致；
# 只返回当前租户，忽略 tenant_id 查询参数；包含内置角色和空权限角色；
# 未登录 1001、无 perm:manage 1003；GET 不写审计、不改变数据库；日志不含令牌。
source "$(dirname "$0")/lib.sh"

build_server
report_init 11_list_roles

new_work_dir n11
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/roles
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ACME_PW="Acme_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# expected_roles <租户id>：用普通 SQL 取角色和权限行，再由 python 生成与接口一致的 JSON。
expected_roles() {
  local tid=$1 roles_dump perms_dump
  roles_dump=$(db "SELECT id,name,builtin FROM role WHERE tenant_id=$tid ORDER BY id")
  perms_dump=$(db "SELECT r.id,rp.code FROM role r JOIN role_permission rp ON rp.role_id=r.id WHERE r.tenant_id=$tid ORDER BY r.id,rp.code")
  ROLES_DUMP="$roles_dump" PERMS_DUMP="$perms_dump" python3 - <<'PY'
import json, os
roles = []
by_id = {}
for line in os.environ["ROLES_DUMP"].splitlines():
    if not line:
        continue
    rid, name, builtin = line.split("|", 2)
    item = {"id": int(rid), "name": name, "builtin": builtin == "1", "permission_codes": []}
    roles.append(item)
    by_id[int(rid)] = item
for line in os.environ["PERMS_DUMP"].splitlines():
    if not line:
        continue
    rid, code = line.split("|", 1)
    by_id[int(rid)]["permission_codes"].append(code)
print(json.dumps(roles, sort_keys=True, ensure_ascii=False))
PY
}

echo
echo "[1/5] 准备：default 有内置/普通/空权限角色，acme 有自己的角色"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN

http POST "$URL" "$ADMIN_TOKEN" '{"name":"HR","permission_codes":["contact:read","perm:manage"]}'
expect_code "default 创建 HR" 200 0
HR_ID=$(jget 'd.get("data").get("id")')
http POST "$URL" "$ADMIN_TOKEN" '{"name":"Empty","permission_codes":[]}'
expect_code "default 创建 Empty" 200 0
EMPTY_ID=$(jget 'd.get("data").get("id")')
http POST "$URL" "$ACME_TOKEN" '{"name":"AcmeOnly","permission_codes":["audit:read"]}'
expect_code "acme 创建 AcmeOnly" 200 0

http POST "$USERS_URL" "$ADMIN_TOKEN" '{"username":"nobody","password":"Nobody_123456"}'
expect_code "创建 nobody" 200 0
login default nobody "Nobody_123456"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/5] 未登录、坏令牌、无权限"
BEFORE=$(db_digest)
http GET "$URL"
expect_code "无令牌" 401 1001
http GET "$URL" "no-such-token"
expect_code "坏令牌" 401 1001
http GET "$URL" "$NOBODY_TOKEN"
expect_code "没有 perm:manage 的普通用户" 403 1003
expect "拒绝的读请求不改变数据库" "$(db_digest)" "$BEFORE"

echo
echo "[3/5] default 列表与数据库完整一致"
http GET "$URL" "$ADMIN_TOKEN"
expect_code "管理员查询成功" 200 0
expect "响应只有 code/msg/data，data 只有 items" \
  "$(jget 'sorted(d.keys()) == ["code","data","msg"] and sorted(d["data"].keys()) == ["items"]')" "True"
EXPECTED=$(expected_roles 1)
ACTUAL=$(jget 'json.dumps(d.get("data").get("items"), sort_keys=True, ensure_ascii=False)')
expect "角色数组与数据库逐字段、按 id 顺序一致（含权限码顺序）" "$ACTUAL" "$EXPECTED"
expect "default 共 3 个角色：super_admin、HR、Empty" "$(jget 'len(d["data"]["items"])')" "3"
expect "包含内置 super_admin，builtin=true 且有 6 个权限码" \
  "$(jget '[(r["name"],r["builtin"],len(r["permission_codes"])) for r in d["data"]["items"] if r["name"]=="super_admin"]')" \
  "[('super_admin', True, 6)]"
expect "HR 权限码排序正确" \
  "$(jget '[r["permission_codes"] for r in d["data"]["items"] if r["id"]=='"$HR_ID"']')" \
  "[['contact:read', 'perm:manage']]"
expect "Empty 返回空权限数组而不是 null" \
  "$(jget '[r["permission_codes"] for r in d["data"]["items"] if r["id"]=='"$EMPTY_ID"']')" \
  "[[]]"
expect "列表不返回 tenant_id、created_at 或权限码以外的内部字段" \
  "$(jget 'sorted(d["data"]["items"][0].keys())')" "['builtin', 'id', 'name', 'permission_codes']"

echo
echo "[4/5] 租户隔离与查询参数"
http GET "$URL?tenant_id=2" "$ADMIN_TOKEN"
expect_code "default 管理员带 tenant_id=2 查询参数仍只看 default" 200 0
expect "结果仍是 default 的 3 个角色，不含 AcmeOnly" \
  "$(jget 'len(d["data"]["items"])')-$(jget 'any(r["name"]=="AcmeOnly" for r in d["data"]["items"])')" "3-False"
EXPECTED=$(expected_roles 1)
expect "带伪造 tenant_id 的完整结果仍与 default 数据库一致" \
  "$(jget 'json.dumps(d.get("data").get("items"), sort_keys=True, ensure_ascii=False)')" \
  "$EXPECTED"

http GET "$URL" "$ACME_TOKEN"
expect_code "acme 管理员查询自己的列表" 200 0
EXPECTED=$(expected_roles 2)
ACTUAL=$(jget 'json.dumps(d.get("data").get("items"), sort_keys=True, ensure_ascii=False)')
expect "acme 只含自己的 super_admin 和 AcmeOnly" "$ACTUAL" "$EXPECTED"
expect "acme 列表不含 default 的 HR/Empty" \
  "$(jget 'any(r["name"] in ("HR","Empty") for r in d["data"]["items"])')" "False"

echo
echo "[5/5] 只读性与日志"
expect "GET 列表没有新增审计日志（此前共 3 次角色创建）" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='role.create'")" "3"
BEFORE=$(db_digest)
http GET "$URL" "$ADMIN_TOKEN"
expect_code "再次查询成功" 200 0
expect "查询前后数据库完全不变" "$(db_digest)" "$BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
