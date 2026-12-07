#!/usr/bin/env bash
# 节点 23：POST /api/v1/employees
# 验证：创建、trim、拼音、可选字段、租户隔离、工号唯一、部门校验、审计和鉴权顺序。
PORT=18123
source "$(dirname "$0")/lib.sh"

build_server
report_init 23_create_employee

new_work_dir n23
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/employees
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

employee_row() {
  db "SELECT id||'|'||tenant_id||'|'||emp_no||'|'||name||'|'||pinyin_full||'|'||pinyin_abbr||'|'||mobile||'|'||email||'|'||title||'|'||dept_id||'|'||status FROM employee WHERE id=$1"
}

echo
echo "[1/6] 准备两个租户、部门和无管理权限账号"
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
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN

http POST "$USERS_URL" "$ADMIN_TOKEN" \
  "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 未登录和无 perm:manage：1001/1003 优先于请求体解析"
BEFORE=$(db_digest)
http POST "$URL" "" '{"emp_no":"E001","name":"张三","dept_id":1}'
expect_code "无令牌" 401 1001
http_raw POST "$URL" "" "fffe"
expect_code "无令牌 + 非法 UTF-8：仍为统一 1001" 401 1001
http POST "$URL" "$NOBODY_TOKEN" '{"emp_no":"E001","name":"张三","dept_id":1}'
expect_code "无 perm:manage" 403 1003
http_raw POST "$URL" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为统一 1003" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 参数错误：1000，且不写员工或审计"
CASES=(
  "空请求体|"
  "不是 JSON|{emp_no:E001}"
  "缺少 emp_no|{\"name\":\"张三\",\"dept_id\":$DEV}"
  "缺少 name|{\"emp_no\":\"E001\",\"dept_id\":$DEV}"
  "缺少 dept_id|{\"emp_no\":\"E001\",\"name\":\"张三\"}"
  "emp_no 为空|{\"emp_no\":\"  \",\"name\":\"张三\",\"dept_id\":$DEV}"
  "name 为空|{\"emp_no\":\"E001\",\"name\":\"  \",\"dept_id\":$DEV}"
  "dept_id 类型错误|{\"emp_no\":\"E001\",\"name\":\"张三\",\"dept_id\":\"$DEV\"}"
  "mobile 类型错误|{\"emp_no\":\"E001\",\"name\":\"张三\",\"dept_id\":$DEV,\"mobile\":138}"
)
for item in "${CASES[@]}"; do
  label=${item%%|*}; text=${item#*|}; BEFORE=$(db_digest)
  http POST "$URL" "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库不变" "$(db_digest)" "$BEFORE"
done
BEFORE=$(db_digest)
http_raw POST "$URL" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8：统一 1000" 400 1000
http POST "$URL" "$ADMIN_TOKEN" '{"emp_no":"E404","name":"张三","dept_id":999999}'
expect_code "本租户不存在的部门：1004" 404 1004
http POST "$URL" "$ADMIN_TOKEN" "{\"emp_no\":\"E404\",\"name\":\"张三\",\"dept_id\":$ACME_ROOT}"
expect_code "使用其他租户的部门：1004" 404 1004
expect "部门错误和非法请求均未写库" "$(db_digest)" "$BEFORE"

echo
echo "[4/6] 正常创建：字段、拼音、默认值和审计"
EMP_COUNT=$(db_count employee)
AUDIT_COUNT=$(db_count audit_log)
http POST "$URL" "$ADMIN_TOKEN" \
  "{\"emp_no\":\" E001 \",\"name\":\" 张三 \",\"mobile\":\" 13800000000 \",\"email\":\" zhang@example.com \",\"title\":\" 工程师 \",\"dept_id\":$DEV,\"tenant_id\":2}"
expect_code "创建张三成功，忽略伪造 tenant_id" 200 0
EMP1=$(jget 'd.get("data").get("id")')
expect "data 只返回新员工 id" "$(jget 'json.dumps(d.get("data"),sort_keys=True)')" "{\"id\": $EMP1}"
expect "employee 恰好增加 1 行" "$(db_count employee)" "$((EMP_COUNT + 1))"
expect "员工字段 trim、拼音、租户、部门和状态正确" \
  "$(employee_row "$EMP1")" \
  "$EMP1|1|E001|张三|zhangsan|zs|13800000000|zhang@example.com|工程师|$DEV|1"
expect "创建时间和更新时间由数据库写入" \
  "$(db "SELECT count(*) FROM employee WHERE id=$EMP1 AND created_at<>'' AND updated_at<>''")" "1"
expect "审计只增加一条 employee.create，detail 为空对象" \
  "$(db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='employee.create'")" \
  "1|$ADMIN_ID|employee.create|employee:$EMP1|{}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_COUNT + 1))"
expect "审计不含工号、姓名、手机号或邮箱" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='employee.create' AND (detail LIKE '%E001%' OR detail LIKE '%张三%' OR detail LIKE '%13800000000%' OR detail LIKE '%zhang@example.com%')")" "0"

http POST "$URL" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"E002\",\"name\":\"Alice-123\",\"dept_id\":$ROOT}"
expect_code "省略可选文本也能创建" 200 0
EMP2=$(jget 'd.get("data").get("id")')
expect "可选文本默认空字符串，ASCII 名称保留" \
  "$(employee_row "$EMP2")" "$EMP2|1|E002|Alice-123|alice123|alice123||||$ROOT|1"

echo
echo "[5/6] 工号唯一和跨租户同名规则"
BEFORE=$(db_digest)
http POST "$URL" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"李四\",\"dept_id\":$ROOT}"
expect_code "同租户工号重复：1009" 409 1009
expect "重复工号不写员工和审计" "$(db_digest)" "$BEFORE"
http POST "$URL" "$ADMIN_TOKEN" \
  "{\"emp_no\":\" E001 \",\"name\":\"李四\",\"dept_id\":$ROOT}"
expect_code "trim 后重复仍为 1009" 409 1009
http POST "$URL" "$ACME_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"跨租户同号\",\"dept_id\":$ROOT}"
expect_code "acme 使用 default 部门仍为 1004" 404 1004
http POST "$URL" "$ACME_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"跨租户同号\",\"dept_id\":$ACME_ROOT}"
expect_code "另一租户允许相同工号" 200 0
ACME_EMP=$(jget 'd.get("data").get("id")')
expect "acme 员工工号、租户、部门正确" \
  "$(db "SELECT tenant_id||'|'||emp_no||'|'||dept_id||'|'||status FROM employee WHERE id=$ACME_EMP")" \
  "2|E001|$ACME_ROOT|1"

echo
echo "[6/6] 日志不泄露敏感数据"
expect "服务日志不含密码、令牌、手机号或邮箱" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e '13800000000' -e 'zhang@example.com' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
