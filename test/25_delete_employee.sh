#!/usr/bin/env bash
# 节点 25：DELETE /api/v1/employees/{id}
# 验证：只把 status 改为 0，其他列（含 updated_at）不变；行不删除；
# 重复删除幂等成功且不重复审计；跨租户/不存在 1004；鉴权顺序和非法 id。
PORT=18125
source "$(dirname "$0")/lib.sh"

build_server
report_init 25_delete_employee

new_work_dir n25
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

# 除 status 外的全部员工字段，用于验证“其余字段不变”。
other_columns() {
  db "SELECT id||'|'||tenant_id||'|'||emp_no||'|'||name||'|'||pinyin_full||'|'||pinyin_abbr||'|'||mobile||'|'||email||'|'||title||'|'||dept_id||'|'||created_at||'|'||updated_at FROM employee WHERE id=$1"
}

echo
echo "[1/5] 准备 default/acme 员工和无权限账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")
http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"张三\",\"mobile\":\"13800000000\",\"email\":\"zs@example.com\",\"title\":\"工程师\",\"dept_id\":$ROOT}"
expect_code "创建待离职员工" 200 0
E1=$(jget 'd.get("data").get("id")')
http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"E002\",\"name\":\"李四\",\"dept_id\":$ROOT}"
expect_code "创建第二名员工" 200 0
E2=$(jget 'd.get("data").get("id")')
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
http POST "$EMPLOYEES" "$ACME_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"外租户\",\"dept_id\":$ACME_ROOT}"
expect_code "acme 创建自己的员工" 200 0
ACME_E=$(jget 'd.get("data").get("id")')
http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/5] 未登录、无权限优先于路径解析"
BEFORE=$(db_digest)
http DELETE "$EMPLOYEES/%FF" ""
expect_code "无令牌 + 非法路径：1001" 401 1001
http DELETE "$EMPLOYEES/%FF" "$NOBODY_TOKEN"
expect_code "无 perm:manage：1003 优先于非法 id" 403 1003
expect "鉴权失败后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/5] 非法 id、不存在和跨租户均不写库"
BEFORE=$(db_digest)
http DELETE "$EMPLOYEES/abc" "$ADMIN_TOKEN"
expect_code "id 非整数：1000" 400 1000
http DELETE "$EMPLOYEES/%FF" "$ADMIN_TOKEN"
expect_code "非法 UTF-8 路径：统一 1000" 400 1000
http DELETE "$EMPLOYEES/999999" "$ADMIN_TOKEN"
expect_code "不存在：1004" 404 1004
http DELETE "$EMPLOYEES/$ACME_E" "$ADMIN_TOKEN"
expect_code "跨租户：1004" 404 1004
expect "失败请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[4/5] 成功软删除：status=0，其他列完全不变，审计一条"
BEFORE_OTHER=$(other_columns "$E1")
BEFORE_COUNT=$(db_count employee)
AUDIT_BEFORE=$(db_count audit_log)
http DELETE "$EMPLOYEES/$E1" "$ADMIN_TOKEN"
expect_code "删除成功" 200 0
expect "成功 data=null" "$(jget 'd.get("data") is None')" "True"
expect "employee 行数没有减少" "$(db_count employee)" "$BEFORE_COUNT"
expect "目标行仍在且 status=0" "$(db "SELECT status FROM employee WHERE id=$E1")" "0"
expect "除 status 外所有列（含 updated_at）完全不变" "$(other_columns "$E1")" "$BEFORE_OTHER"
expect "其他员工仍为在职" "$(db "SELECT status FROM employee WHERE id=$E2")" "1"
expect "审计只新增一条 employee.delete，detail={}" \
  "$(db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='employee.delete'")" \
  "1|$ADMIN_ID|employee.delete|employee:$E1|{}"
expect "审计总数只增加 1" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

echo
echo "[5/5] 重复删除幂等，日志无敏感数据"
BEFORE=$(db_digest)
http DELETE "$EMPLOYEES/$E1" "$ADMIN_TOKEN"
expect_code "重复删除已离职员工：仍成功" 200 0
expect "重复删除不修改数据库、不新增审计" "$(db_digest)" "$BEFORE"
http DELETE "$EMPLOYEES/$E2" "$ACME_TOKEN"
expect_code "acme 管理员不能删除 default 员工：1004" 404 1004
expect "跨租户再次拒绝后数据库不变" "$(db_digest)" "$BEFORE"
expect "日志不含密码、令牌、手机号或邮箱" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e '13800000000' -e 'zs@example.com' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
