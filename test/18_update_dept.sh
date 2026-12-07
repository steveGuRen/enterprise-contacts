#!/usr/bin/env bash
# 节点 18：PUT /api/v1/depts/{id}（完整更新部门资料）
# 验证：五项必填、trim、排序/负责人/状态更新、updated_at、审计；parent_id 不可借 PUT 修改；
# 同级重名和租户内编码重复 1009；负责人跨租户/不存在 1004；目标跨租户 1004；
# 未登录 1001、无 perm:manage 1003；非法 UTF-8 优先级；失败时全库不变；日志不含敏感信息。
PORT="${PORT:-18118}"
source "$(dirname "$0")/lib.sh"

build_server
report_init 18_update_dept

new_work_dir n18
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

dept_body() {
  printf '{"name":"%s","code":"%s","sort_no":%s,"leader_id":%s,"status":%s}' \
    "$1" "$2" "$3" "$4" "$5"
}

dept_row() {
  db "SELECT id||'|'||tenant_id||'|'||ifnull(parent_id,'NULL')||'|'||name||'|'||code||'|'||sort_no||'|'||ifnull(leader_id,'NULL')||'|'||status FROM dept WHERE id=$1"
}

updated_at_of() { db "SELECT updated_at FROM dept WHERE id=$1"; }

other_depts_digest() {
  db "SELECT * FROM dept WHERE id<>$1 ORDER BY id" | md5sum | cut -d' ' -f1
}

audit_for() {
  db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='dept.update' AND target='dept:$1' ORDER BY id"
}

echo
echo "[1/7] 准备：两个租户、研发部/市场部、本租户与 acme 员工"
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

http POST "$URL" "$ADMIN_TOKEN" "{\"name\":\"研发部\",\"code\":\"dev\",\"parent_id\":$ROOT_ID}"
expect_code "创建研发部" 200 0
DEV_ID=$(jget 'd.get("data").get("id")')
http POST "$URL" "$ADMIN_TOKEN" "{\"name\":\"市场部\",\"code\":\"market\",\"parent_id\":$ROOT_ID}"
expect_code "创建市场部" 200 0
MARKET_ID=$(jget 'd.get("data").get("id")')
http POST "$URL" "$ADMIN_TOKEN" "{\"name\":\"后端组\",\"code\":\"backend\",\"parent_id\":$DEV_ID}"
expect_code "创建后端组" 200 0
BACKEND_ID=$(jget 'd.get("data").get("id")')
http POST "$URL" "$ACME_TOKEN" "{\"name\":\"ACME研发\",\"code\":\"acme-dev\",\"parent_id\":$ACME_ROOT_ID}"
expect_code "acme 创建部门" 200 0
ACME_DEPT_ID=$(jget 'd.get("data").get("id")')

db_exec "INSERT INTO employee (tenant_id,emp_no,name,dept_id,status) VALUES (1,'E001','研发负责人',$DEV_ID,1)"
LEADER_ID=$(db "SELECT id FROM employee WHERE tenant_id=1 AND emp_no='E001'")
db_exec "INSERT INTO employee (tenant_id,emp_no,name,dept_id,status) VALUES (2,'A001','ACME员工',$ACME_DEPT_ID,1)"
ACME_EMP_ID=$(db "SELECT id FROM employee WHERE tenant_id=2 AND emp_no='A001'")

http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN
VALID_BODY=$(dept_body 研发部 dev 0 null 1)

echo
echo "[2/7] 未登录、坏令牌、无权限：鉴权先于 id 和请求体"
BEFORE=$(db_digest)
http PUT "$URL/$DEV_ID" "" "$VALID_BODY"
expect_code "无令牌" 401 1001
http_raw PUT "/api/v1/depts/%FF" "" "fffe"
expect_code "无令牌 + 非法 UTF-8 路径和请求体：仍为 1001" 401 1001
http PUT "$URL/not-an-id" "no-such-token" "not-json"
expect_code "坏令牌 + 非法 id + 非法 JSON：仍为 1001" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

http PUT "$URL/not-an-id" "$NOBODY_TOKEN" "not-json"
expect_code "无权限 + 非法 id + 非法 JSON：仍为 1003" 403 1003
http_raw PUT "/api/v1/depts/%FF" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为 1003" 403 1003
expect "提示使用 perm:manage 和根部门" \
  "$(jget "'perm:manage' in d.get('msg','') and '部门 $ROOT_ID' in d.get('msg','')")" "True"
expect "无权限请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/7] 参数错误和非法 id：1000，数据不变"
CASES=(
  "空请求体|"
  "不是 JSON|{name:研发部}"
  "缺少 name|{\"code\":\"dev\",\"sort_no\":0,\"leader_id\":null,\"status\":1}"
  "缺少 code|{\"name\":\"研发部\",\"sort_no\":0,\"leader_id\":null,\"status\":1}"
  "缺少 sort_no|{\"name\":\"研发部\",\"code\":\"dev\",\"leader_id\":null,\"status\":1}"
  "缺少 leader_id|{\"name\":\"研发部\",\"code\":\"dev\",\"sort_no\":0,\"status\":1}"
  "缺少 status|{\"name\":\"研发部\",\"code\":\"dev\",\"sort_no\":0,\"leader_id\":null}"
  "name 为空|{\"name\":\"  \",\"code\":\"dev\",\"sort_no\":0,\"leader_id\":null,\"status\":1}"
  "code 为空|{\"name\":\"研发部\",\"code\":\"\",\"sort_no\":0,\"leader_id\":null,\"status\":1}"
  "status 为 2|{\"name\":\"研发部\",\"code\":\"dev\",\"sort_no\":0,\"leader_id\":null,\"status\":2}"
  "status 为字符串|{\"name\":\"研发部\",\"code\":\"dev\",\"sort_no\":0,\"leader_id\":null,\"status\":\"1\"}"
  "sort_no 为小数|{\"name\":\"研发部\",\"code\":\"dev\",\"sort_no\":1.5,\"leader_id\":null,\"status\":1}"
  "leader_id 为字符串|{\"name\":\"研发部\",\"code\":\"dev\",\"sort_no\":0,\"leader_id\":\"1\",\"status\":1}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}
  text=${item#*|}
  BEFORE=$(db_digest)
  http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done

BEFORE=$(db_digest)
http PUT "$URL/abc" "$ADMIN_TOKEN" "$VALID_BODY"
expect_code "部门 id 不是整数" 400 1000
http_raw PUT "/api/v1/depts/%FF" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8 路径和请求体：统一 1000" 400 1000
http_raw PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "fffe"
expect_code "合法 id + 非法 UTF-8 请求体：统一 1000" 400 1000
expect "非法参数后数据库不变" "$(db_digest)" "$BEFORE"
http PUT "$URL/999999" "$ADMIN_TOKEN" "$VALID_BODY"
expect_code "本租户不存在的部门" 404 1004
http PUT "$URL/%39%39%39%39%39%39" "$ADMIN_TOKEN" "$VALID_BODY"
expect_code "合法百分号编码 id 正常解码，不存在仍为 1004" 404 1004
expect "不存在目标不会写审计或改库" "$(db_digest)" "$BEFORE"

echo
echo "[4/7] 跨租户目标与负责人：统一 1004"
BEFORE=$(db_digest)
http PUT "$URL/$ACME_DEPT_ID" "$ADMIN_TOKEN" "$VALID_BODY"
expect_code "default 管理员修改 acme 部门：1004" 404 1004
http PUT "$URL/$DEV_ID" "$ACME_TOKEN" "$VALID_BODY"
expect_code "acme 管理员修改 default 部门：1004" 404 1004
expect "跨租户目标请求后数据库不变" "$(db_digest)" "$BEFORE"

http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$(dept_body 研发部 dev 0 "$ACME_EMP_ID" 1)"
expect_code "负责人属于另一租户：1004" 404 1004
http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$(dept_body 研发部 dev 0 999999 1)"
expect_code "负责人不存在：1004" 404 1004
expect "非法负责人不会产生部分更新或审计" "$(db_digest)" "$BEFORE"

echo
echo "[5/7] 编码和同级名称冲突：1009，自身排除"
BEFORE=$(db_digest)
http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$(dept_body 研发部 market 0 null 1)"
expect_code "编码改成同租户市场部的 code" 409 1009
http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$(dept_body 市场部 dev 0 null 1)"
expect_code "名称改成同一根部门下市场部的名称" 409 1009
expect "冲突后数据库完全不变" "$(db_digest)" "$BEFORE"

http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$(dept_body ' 研发部 ' ' dev ' 0 null 1)"
expect_code "名称和编码保持自身值（trim 后排除自身）可以成功" 200 0
expect "自身更新仍保持原 parent_id" "$(jget 'd.get("data").get("parent_id")')" "$ROOT_ID"

echo
echo "[6/7] 正常完整更新：字段、updated_at、审计、其他部门"
db_exec "UPDATE dept SET updated_at='2000-01-01 00:00:00' WHERE id=$DEV_ID"
OLD_UPDATED=$(updated_at_of "$DEV_ID")
OTHER_BEFORE=$(other_depts_digest "$DEV_ID")
AUDIT_BEFORE=$(db_count audit_log)
http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" \
  "{\"name\":\"  研发中心  \",\"code\":\"  rd-new  \",\"sort_no\":25,\"leader_id\":$LEADER_ID,\"status\":0,\"parent_id\":$MARKET_ID,\"tenant_id\":2}"
expect_code "完整更新成功，忽略 parent_id 和伪造 tenant_id" 200 0
expect "响应字段与更新结果一致" \
  "$(jget 'json.dumps(d.get("data"), sort_keys=True, ensure_ascii=False)')" \
  "{\"code\": \"rd-new\", \"id\": $DEV_ID, \"leader_id\": $LEADER_ID, \"name\": \"研发中心\", \"parent_id\": $ROOT_ID, \"sort_no\": 25, \"status\": 0}"
expect "数据库逐字段更新，parent_id 未变" "$(dept_row "$DEV_ID")" \
  "$DEV_ID|1|$ROOT_ID|研发中心|rd-new|25|$LEADER_ID|0"
expect "updated_at 已变化" "$([ "$(updated_at_of "$DEV_ID")" != "$OLD_UPDATED" ] && echo changed || echo same)" "changed"
expect "其他部门整行不变" "$(other_depts_digest "$DEV_ID")" "$OTHER_BEFORE"
expect "dept.update 审计 detail 正确且记录原 parent_id" \
  "$(audit_for "$DEV_ID" | tail -1)" \
  "1|$ADMIN_ID|dept.update|dept:$DEV_ID|{\"code\":\"rd-new\",\"leader_id\":$LEADER_ID,\"name\":\"研发中心\",\"parent_id\":$ROOT_ID,\"sort_no\":25,\"status\":0}"
expect "审计只增加 1 条" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

db_exec "UPDATE employee SET status=0 WHERE id=$LEADER_ID"
http PUT "$URL/$DEV_ID" "$ADMIN_TOKEN" "$(dept_body 研发中心 rd-new -5 null 1)"
expect_code "允许离职员工曾任负责人；本次清空 leader_id 并重新启用" 200 0
expect "sort_no=-5、leader_id=null、status=1 已保存" "$(dept_row "$DEV_ID")" \
  "$DEV_ID|1|$ROOT_ID|研发中心|rd-new|-5|NULL|1"
expect "后端组仍指向研发部 id，不受资料更新影响" "$(db "SELECT parent_id FROM dept WHERE id=$BACKEND_ID")" "$DEV_ID"

echo
echo "[7/7] 日志安全与收尾"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
