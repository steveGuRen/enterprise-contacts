#!/usr/bin/env bash
# 节点 20：POST /api/v1/depts/{id}/move
# 验证：D2 从 D1 移到根下时仅 D2.parent_id 改变、D3 仍指向 D2；updated_at 和审计；
# 移到自身/后代、移动根、目标父级同名冲突均 1009；不存在/跨租户目标或父级 1004；
# 非法 id/parent_id/UTF-8 1000；未登录 1001、无 perm:manage 1003；失败全库不变；日志安全。
PORT="${PORT:-18120}"
source "$(dirname "$0")/lib.sh"

build_server
report_init 20_move_dept

new_work_dir n20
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

create_dept() {
  local parent=$1 name=$2 code=$3
  http POST "$URL" "$ADMIN_TOKEN" \
    "{\"name\":\"$name\",\"code\":\"$code\",\"parent_id\":$parent}"
  expect_code "准备部门 $name" 200 0 >&2
  jget 'd.get("data").get("id")'
}

parent_of() { db "SELECT ifnull(parent_id,'NULL') FROM dept WHERE id=$1"; }
updated_at_of() { db "SELECT updated_at FROM dept WHERE id=$1"; }

dept_row() {
  db "SELECT id||'|'||tenant_id||'|'||ifnull(parent_id,'NULL')||'|'||name||'|'||code||'|'||sort_no||'|'||ifnull(leader_id,'NULL')||'|'||status FROM dept WHERE id=$1"
}

other_depts_digest() {
  db "SELECT * FROM dept WHERE id<>$1 ORDER BY id" | md5sum | cut -d' ' -f1
}

audit_for() {
  db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='dept.move' AND target='dept:$1' ORDER BY id"
}

echo
echo "[1/7] 准备：D1-D2-D3 链、目标父部门、同级冲突部门和 acme 数据"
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

D1_ID=$(create_dept "$ROOT_ID" D1 d1)
D2_ID=$(create_dept "$D1_ID" D2 d2)
D3_ID=$(create_dept "$D2_ID" D3 d3)
OTHER_ID=$(create_dept "$ROOT_ID" 其他中心 other)
SAME_NAME_ID=$(create_dept "$OTHER_ID" D2 d2-other)
http POST "$URL" "$ACME_TOKEN" "{\"name\":\"ACME部门\",\"code\":\"acme\",\"parent_id\":$ACME_ROOT_ID}"
expect_code "acme 创建部门" 200 0
ACME_DEPT_ID=$(jget 'd.get("data").get("id")')

http PUT "$URL/$D2_ID" "$ADMIN_TOKEN" \
  "{\"name\":\"D2\",\"code\":\"d2\",\"sort_no\":7,\"leader_id\":null,\"status\":0}"
expect_code "给 D2 准备非默认 sort_no/status" 200 0

http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/7] 未登录、坏令牌、无权限：鉴权先于路径和请求体"
BEFORE=$(db_digest)
http POST "$URL/$D2_ID/move" "" "{\"parent_id\":$ROOT_ID}"
expect_code "无令牌" 401 1001
http_raw POST "/api/v1/depts/%FF/move" "" "fffe"
expect_code "无令牌 + 非法 UTF-8 路径和请求体：仍为 1001" 401 1001
http POST "$URL/not-an-id/move" "no-such-token" "not-json"
expect_code "坏令牌 + 非法 id + 非法 JSON：仍为 1001" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

http POST "$URL/not-an-id/move" "$NOBODY_TOKEN" "not-json"
expect_code "无权限 + 非法 id + 非法 JSON：仍为 1003" 403 1003
http_raw POST "/api/v1/depts/%FF/move" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为 1003" 403 1003
expect "提示使用 perm:manage 和根部门" \
  "$(jget "'perm:manage' in d.get('msg','') and '部门 $ROOT_ID' in d.get('msg','')")" "True"
expect "无权限请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/7] 参数错误、非法 id、不存在和跨租户：1000/1004"
CASES=(
  "空请求体|"
  "不是 JSON|{parent_id:1}"
  "缺少 parent_id|{}"
  "parent_id 为 null|{\"parent_id\":null}"
  "parent_id 为字符串|{\"parent_id\":\"$ROOT_ID\"}"
  "parent_id 为小数|{\"parent_id\":1.5}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}
  text=${item#*|}
  BEFORE=$(db_digest)
  http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
BEFORE=$(db_digest)
http POST "$URL/abc/move" "$ADMIN_TOKEN" "{\"parent_id\":$ROOT_ID}"
expect_code "目标部门 id 非整数" 400 1000
http_raw POST "/api/v1/depts/%FF/move" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8 路径和请求体：统一 1000" 400 1000
expect "非法 id/UTF-8 后数据库不变" "$(db_digest)" "$BEFORE"

http POST "$URL/999999/move" "$ADMIN_TOKEN" "{\"parent_id\":$ROOT_ID}"
expect_code "目标部门不存在" 404 1004
http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" '{"parent_id":999999}'
expect_code "新父部门不存在" 404 1004
http POST "$URL/$ACME_DEPT_ID/move" "$ADMIN_TOKEN" "{\"parent_id\":$ROOT_ID}"
expect_code "default 移动 acme 部门：1004" 404 1004
http POST "$URL/$D2_ID/move" "$ACME_TOKEN" "{\"parent_id\":$ACME_ROOT_ID}"
expect_code "acme 移动 default 部门：1004" 404 1004
http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" "{\"parent_id\":$ACME_DEPT_ID}"
expect_code "新父部门属于 acme：1004" 404 1004
expect "不存在/跨租户请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[4/7] 禁止根部门、自身和后代环；禁止同名同级"
for item in \
  "移动根部门|$ROOT_ID|$OTHER_ID|根部门" \
  "移动 D2 到自身|$D2_ID|$D2_ID|下级" \
  "移动 D2 到后代 D3|$D2_ID|$D3_ID|下级" \
  "移动 D1 到更深的 D3|$D1_ID|$D3_ID|下级"; do
  label=${item%%|*}
  rest=${item#*|}
  id=${rest%%|*}; rest=${rest#*|}; parent=${rest%%|*}; keyword=${rest#*|}
  BEFORE=$(db_digest)
  http POST "$URL/$id/move" "$ADMIN_TOKEN" "{\"parent_id\":$parent}"
  expect_code "$label：1009" 409 1009
  expect "错误说明符合预期" "$(jget "'$keyword' in d.get('msg','')")" "True"
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done

BEFORE=$(db_digest)
http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" "{\"parent_id\":$OTHER_ID}"
expect_code "移到已有同名 D2 的其他中心：1009" 409 1009
expect "同名冲突后数据库不变" "$(db_digest)" "$BEFORE"
expect "D2 仍在 D1 下" "$(parent_of "$D2_ID")" "$D1_ID"

echo
echo "[5/7] 正常移动 D2 到根下：只改 D2.parent_id，D3 仍指向 D2"
db_exec "UPDATE dept SET updated_at='2000-01-01 00:00:00' WHERE id=$D2_ID"
OLD_UPDATED=$(updated_at_of "$D2_ID")
OTHER_BEFORE=$(other_depts_digest "$D2_ID")
D3_ROW_BEFORE=$(dept_row "$D3_ID")
AUDIT_BEFORE=$(db_count audit_log)
http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" \
  "{\"parent_id\":$ROOT_ID,\"tenant_id\":2}"
expect_code "移动成功，忽略伪造 tenant_id" 200 0
expect "响应 parent_id 已变为根" "$(jget 'd.get("data").get("parent_id")')" "$ROOT_ID"
expect "其他资料字段保持不变" \
  "$(jget 'json.dumps([d["data"]["name"],d["data"]["code"],d["data"]["sort_no"],d["data"]["leader_id"],d["data"]["status"]], ensure_ascii=False)')" \
  '["D2", "d2", 7, null, 0]'
expect "数据库仅 D2 行反映新父级和原资料" "$(dept_row "$D2_ID")" \
  "$D2_ID|1|$ROOT_ID|D2|d2|7|NULL|0"
expect "D2.updated_at 已变化" "$([ "$(updated_at_of "$D2_ID")" != "$OLD_UPDATED" ] && echo changed || echo same)" "changed"
expect "D3 整行不变且 parent_id 仍为 D2" "$(dept_row "$D3_ID")" "$D3_ROW_BEFORE"
expect "除 D2 外所有部门整行不变" "$(other_depts_digest "$D2_ID")" "$OTHER_BEFORE"
expect "dept.move 审计记录旧/新父级" \
  "$(audit_for "$D2_ID" | tail -1)" \
  "1|$ADMIN_ID|dept.move|dept:$D2_ID|{\"name\":\"D2\",\"new_parent_id\":$ROOT_ID,\"old_parent_id\":$D1_ID}"
expect "审计只增加 1 条" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

echo
echo "[6/7] 重复移动到同一父级与再次环检查"
http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" "{\"parent_id\":$ROOT_ID}"
expect_code "重复指定当前父级按成功处理" 200 0
http POST "$URL/$D2_ID/move" "$ADMIN_TOKEN" "{\"parent_id\":$D3_ID}"
expect_code "移动后仍不能进入自己的后代 D3" 409 1009
expect "D2 仍在根下、D3 仍在 D2 下" \
  "$(parent_of "$D2_ID")|$(parent_of "$D3_ID")" "$ROOT_ID|$D2_ID"

echo
echo "[7/7] 日志安全与收尾"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
