#!/usr/bin/env bash
# 节点 24：PUT /api/v1/employees/{id}
# 验证：局部更新、完整资料更新、调部门、拼音重算、updated_at、工号唯一、
# 跨租户/不存在 1004、非法参数 1000、鉴权顺序、事务回滚和非敏感字段审计。
PORT=18124
source "$(dirname "$0")/lib.sh"

build_server
report_init 24_update_employee

new_work_dir n24
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

EMPLOYEES=/api/v1/employees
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

row() {
  db "SELECT emp_no||'|'||name||'|'||pinyin_full||'|'||pinyin_abbr||'|'||mobile||'|'||email||'|'||title||'|'||dept_id||'|'||status FROM employee WHERE id=$1"
}

echo
echo "[1/6] 准备租户、部门、两名员工和无权限账号"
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
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$ROOT,'市场部','market')"
MARKET=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='market'")
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")

http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"张三\",\"mobile\":\"13800000000\",\"email\":\"zs@example.com\",\"title\":\"工程师\",\"dept_id\":$DEV}"
expect_code "创建员工 E001" 200 0
E1=$(jget 'd.get("data").get("id")')
http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"E002\",\"name\":\"王五\",\"dept_id\":$ROOT}"
expect_code "创建员工 E002" 200 0
E2=$(jget 'd.get("data").get("id")')
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
http POST "$EMPLOYEES" "$ACME_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"外租户\",\"dept_id\":$ACME_ROOT}"
expect_code "acme 创建同号员工" 200 0
ACME_E=$(jget 'd.get("data").get("id")')

http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 鉴权先于路径和 body 解析"
BEFORE=$(db_digest)
http PUT "$EMPLOYEES/%FF" "" "fffe"
expect_code "无令牌 + 非法路径/UTF-8：1001" 401 1001
http_raw PUT "$EMPLOYEES/$E1" "" "fffe"
expect_code "无令牌 + 非法 body：1001" 401 1001
http PUT "$EMPLOYEES/%FF" "$NOBODY_TOKEN" "{}"
expect_code "无 perm:manage 优先于非法 id：1003" 403 1003
http_raw PUT "$EMPLOYEES/$E1" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 body：1003" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 参数、目标和部门错误均不写库"
CASES=(
  "空对象|{}"
  "未知字段|{\"tenant_id\":2}"
  "emp_no 空白|{\"emp_no\":\"  \"}"
  "name 空白|{\"name\":\" \"}"
  "emp_no 类型错误|{\"emp_no\":1}"
  "dept_id 类型错误|{\"dept_id\":\"$MARKET\"}"
  "非法 JSON|{name:李四}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}; text=${item#*|}; BEFORE=$(db_digest)
  http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
BEFORE=$(db_digest)
http_raw PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8：统一 1000" 400 1000
http PUT "$EMPLOYEES/abc" "$ADMIN_TOKEN" '{"title":"x"}'
expect_code "id 非整数" 400 1000
http PUT "$EMPLOYEES/999999" "$ADMIN_TOKEN" '{"title":"x"}'
expect_code "员工不存在：1004" 404 1004
http PUT "$EMPLOYEES/$ACME_E" "$ADMIN_TOKEN" '{"title":"x"}'
expect_code "跨租户员工：1004" 404 1004
http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" '{"dept_id":999999}'
expect_code "目标部门不存在：1004" 404 1004
http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" "{\"dept_id\":$ACME_ROOT}"
expect_code "目标部门跨租户：1004" 404 1004
expect "上述失败全部回滚，数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[4/6] 全量资料更新：调部门、重算拼音、更新时间和审计"
db_exec "UPDATE employee SET updated_at='2000-01-01 00:00:00' WHERE id=$E1"
CREATED_AT=$(db "SELECT created_at FROM employee WHERE id=$E1")
AUDIT_BEFORE=$(db_count audit_log)
http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" \
  "{\"emp_no\":\" E100 \",\"name\":\" 李四 \",\"mobile\":\" 13900000000 \",\"email\":\" ls@example.com \",\"title\":\" 产品经理 \",\"dept_id\":$MARKET}"
expect_code "完整更新成功" 200 0
expect "data 返回员工 id" "$(jget 'd.get("data").get("id")')" "$E1"
expect "最终字段、拼音、调部门和在职状态正确" \
  "$(row "$E1")" "E100|李四|lisi|ls|13900000000|ls@example.com|产品经理|$MARKET|1"
expect "created_at 不变，updated_at 已从旧值变化" \
  "$(db "SELECT created_at='$CREATED_AT' AND updated_at>'2000-01-01 00:00:00' FROM employee WHERE id=$E1")" "1"
expect "审计新增一条，detail 只含字段名且顺序固定" \
  "$(db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='employee.update' AND target='employee:$E1'")" \
  "1|$ADMIN_ID|employee.update|employee:$E1|{\"changes\":[\"emp_no\",\"name\",\"mobile\",\"email\",\"title\",\"dept_id\"]}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"
expect "审计不含新旧姓名、工号、手机、邮箱或职务" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='employee.update' AND (detail LIKE '%E100%' OR detail LIKE '%李四%' OR detail LIKE '%13900000000%' OR detail LIKE '%ls@example.com%' OR detail LIKE '%产品经理%')")" "0"

echo
echo "[5/6] 局部更新、清空文本、工号唯一与自身同号"
http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" '{"email":"   "}'
expect_code "只提供 email 时其他字段保留，空字符串可清空" 200 0
expect "仅 email 被清空，其他资料不变" \
  "$(row "$E1")" "E100|李四|lisi|ls|13900000000||产品经理|$MARKET|1"
http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" '{"emp_no":" E100 "}'
expect_code "工号与自身相同（trim 后）允许更新" 200 0
BEFORE=$(db_digest)
http PUT "$EMPLOYEES/$E1" "$ADMIN_TOKEN" '{"emp_no":"E002","name":"不应保存"}'
expect_code "工号改成同租户其他员工已用值：1009" 409 1009
expect "冲突时 name 和其他字段也不更新，审计不增加" "$(db_digest)" "$BEFORE"
http PUT "$EMPLOYEES/$ACME_E" "$ACME_TOKEN" '{"emp_no":"E001"}'
expect_code "另一租户不受 default 工号唯一约束影响" 200 0

echo
echo "[6/6] 日志检查并停止自己启动的服务"
expect "日志不含密码、令牌、手机号或邮箱" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e '13900000000' -e 'ls@example.com' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
