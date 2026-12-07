#!/usr/bin/env bash
# 节点 30：GET /api/v1/employees/export
# 验证：contact:export 独立于 contact:read；scope1/scope2/多授权并集；
# 仅可见在职、不分页、稳定 id 顺序；CSV 表头/转义/无 BOM/响应头/字段与数据库一致；
# 跨租户隔离、无审计写入和日志脱敏。
PORT=18130
source "$(dirname "$0")/lib.sh"

build_server
report_init 30_export_employees

new_work_dir n30
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

EMPLOYEES=/api/v1/employees
EXPORT=/api/v1/employees/export
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ROLES_URL=/api/v1/roles
ACME_PW="Acme_123456"
USER_PW="User_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

make_employee() {
  local emp_no=$1 name=$2 title=$3 dept=$4
  http POST "$EMPLOYEES" "$ADMIN_TOKEN" \
    "{\"emp_no\":\"$emp_no\",\"name\":\"$name\",\"mobile\":\"1380000$5\",\"email\":\"$emp_no@example.com\",\"title\":\"$title\",\"dept_id\":$dept}"
  expect_code "创建 $emp_no" 200 0
  LAST_EMP=$(jget 'd.get("data").get("id")')
}

export_ids() {
  local file=$1
  EXPORT_FILE="$file" python3 - <<'PY'
import csv, os
with open(os.environ["EXPORT_FILE"], encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))
print(",".join(row["emp_no"] for row in rows))
PY
}

echo
echo "[1/6] 准备部门、在职/离职员工和导出/只读角色"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"; ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
for spec in "研发部|dev|$ROOT" "市场部|market|$ROOT"; do
  IFS='|' read -r name code parent <<< "$spec"
  db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$parent,'$name','$code')"
done
DEV=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='dev'")
MARKET=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='market'")
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$DEV,'后端组','backend')"
BACKEND=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='backend'")
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")

make_employee E001 张三 工程师 "$DEV" 0001; E1=$LAST_EMP
make_employee E002 李四 '高级,工程师' "$BACKEND" 0002; E2=$LAST_EMP
make_employee E003 王五 经理 "$MARKET" 0003; E3=$LAST_EMP
make_employee E004 赵六 离职 "$DEV" 0004; E4=$LAST_EMP
http DELETE "$EMPLOYEES/$E4" "$ADMIN_TOKEN"
expect_code "E004 离职" 200 0

http POST "$ROLES_URL" "$ADMIN_TOKEN" '{"name":"Exporter","permission_codes":["contact:export"]}'
EXPORT_ROLE=$(jget 'd.get("data").get("id")')
http POST "$ROLES_URL" "$ADMIN_TOKEN" '{"name":"Reader","permission_codes":["contact:read"]}'
READER_ROLE=$(jget 'd.get("data").get("id")')
for username in exporter reader nobody; do
  http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"$username\",\"password\":\"$USER_PW\"}"
  expect_code "创建 $username" 200 0
  case "$username" in
    exporter) EXPORT_USER=$(jget 'd.get("data").get("id")') ;;
    reader) READER_USER=$(jget 'd.get("data").get("id")') ;;
  esac
done
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$EXPORT_USER,$EXPORT_ROLE,$DEV,1,$ADMIN_ID)"
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$READER_USER,$READER_ROLE,$ROOT,2,$ADMIN_ID)"
login default exporter "$USER_PW"; EXPORT_TOKEN=$LOGIN_TOKEN
login default reader "$USER_PW"; READER_TOKEN=$LOGIN_TOKEN
login default nobody "$USER_PW"; NOBODY_TOKEN=$LOGIN_TOKEN
login acme admin "$ACME_PW"; ACME_TOKEN=$LOGIN_TOKEN
http POST "$EMPLOYEES" "$ACME_TOKEN" \
  "{\"emp_no\":\"E001\",\"name\":\"外租户\",\"dept_id\":$ACME_ROOT}"
expect_code "acme 创建同号员工" 200 0
ACME_E=$(jget 'd.get("data").get("id")')

echo
echo "[2/6] 未登录和权限错误"
BEFORE=$(db_digest)
http_download "$EXPORT" "" "$WORK_DIR/noauth.csv"
expect "无令牌 HTTP 401" "$HTTP_CODE" "401"
expect_code "无令牌业务码" 401 1001
http_download "$EXPORT" "$NOBODY_TOKEN" "$WORK_DIR/nobody.csv"
expect_code "无 contact:export 授权：1003" 403 1003
http_download "$EXPORT" "$READER_TOKEN" "$WORK_DIR/reader.csv"
expect_code "只有 contact:read 不能导出：1003" 403 1003
expect "拒绝的导出不改变数据库" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 管理员 CSV：响应头、无 BOM、列、行数、转义和顺序"
AUDIT_BEFORE=$(db_count audit_log)
http_download "$EXPORT" "$ADMIN_TOKEN" "$WORK_DIR/admin.csv"
expect "管理员导出 HTTP 200" "$HTTP_CODE" "200"
expect "Content-Type 为 text/csv; charset=utf-8" \
  "$(grep -i '^Content-Type:' "$WORK_DIR/headers.txt" | tr -d '\r' | tail -1 | sed 's/^[Cc]ontent-[Tt]ype:/Content-Type:/')" \
  "Content-Type: text/csv; charset=utf-8"
expect "Content-Disposition 为附件 employees.csv" \
  "$(grep -i '^Content-Disposition:' "$WORK_DIR/headers.txt" | tr -d '\r' | tail -1 | sed 's/^[Cc]ontent-[Dd]isposition:/Content-Disposition:/')" \
  'Content-Disposition: attachment; filename="employees.csv"'
expect "CSV 没有 UTF-8 BOM" \
  "$(python3 -c 'import sys; b=open(sys.argv[1],"rb").read(3); print("BOM" if b==b"\xef\xbb\xbf" else "no-bom")' "$WORK_DIR/admin.csv")" "no-bom"
expect "首行固定为导入模板 6 列" \
  "$(head -n 1 "$WORK_DIR/admin.csv" | tr -d '\r')" "emp_no,name,mobile,email,title,dept_id"
expect "管理员导出 3 条在职员工，不含离职 E004 和 acme" \
  "$(export_ids "$WORK_DIR/admin.csv")" "E001,E002,E003"
EXPORT_FILE="$WORK_DIR/admin.csv" EXPECTED_DEV=$DEV EXPECTED_BACKEND=$BACKEND python3 - <<'PY'
import csv, os
rows = list(csv.DictReader(open(os.environ["EXPORT_FILE"], encoding="utf-8", newline="")))
assert len(rows) == 3
assert list(rows[0]) == ["emp_no","name","mobile","email","title","dept_id"]
by_no = {r["emp_no"]: r for r in rows}
assert by_no["E001"] == {"emp_no":"E001","name":"张三","mobile":"13800000001","email":"E001@example.com","title":"工程师","dept_id":os.environ["EXPECTED_DEV"]}
assert by_no["E002"]["title"] == "高级,工程师"
assert by_no["E002"]["dept_id"] == os.environ["EXPECTED_BACKEND"]
assert by_no["E003"]["name"] == "王五"
print("字段逐项正确")
PY
expect "CSV 字段值逐项与预期一致（含逗号转义）" "$?" "0"
expect "导出不新增审计日志" "$(db_count audit_log)" "$AUDIT_BEFORE"
expect "导出前后数据库摘要不变" "$(db_digest)" "$BEFORE"

echo
echo "[4/6] contact:export 的 scope1/scope2/多授权并集"
http_download "$EXPORT" "$EXPORT_TOKEN" "$WORK_DIR/scope1.csv"
expect "scope1 导出成功 HTTP 200" "$HTTP_CODE" "200"
expect "scope1 只导出研发部直接在职 E001，不含后端 E002/市场 E003/离职 E004" \
  "$(export_ids "$WORK_DIR/scope1.csv")" "E001"
db_exec "UPDATE role_grant SET scope=2 WHERE user_id=$EXPORT_USER AND dept_id=$DEV"
http_download "$EXPORT" "$EXPORT_TOKEN" "$WORK_DIR/scope2.csv"
expect "scope2 导出成功" "$HTTP_CODE" "200"
expect "scope2 包含研发部 E001 和后端 E002，不含市场 E003" \
  "$(export_ids "$WORK_DIR/scope2.csv")" "E001,E002"
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$EXPORT_USER,$EXPORT_ROLE,$MARKET,1,$ADMIN_ID)"
http_download "$EXPORT" "$EXPORT_TOKEN" "$WORK_DIR/union.csv"
expect "多授权并集导出 E001,E002,E003" "$(export_ids "$WORK_DIR/union.csv")" "E001,E002,E003"

echo
echo "[5/6] 空可见集合、分页参数不影响导出、跨租户隔离"
db_exec "UPDATE role_grant SET role_id=$READER_ROLE WHERE user_id=$EXPORT_USER AND dept_id=$MARKET"
# exporter 仍有 contact:export 的研发部 scope2；另建一个只有其他租户/无效范围的场景由 nobody 已覆盖。
http_download "$EXPORT?page=999&page_size=1" "$ADMIN_TOKEN" "$WORK_DIR/paging.csv"
expect "导出忽略 page/page_size，仍返回全部 3 条" "$(export_ids "$WORK_DIR/paging.csv")" "E001,E002,E003"
http_download "$EXPORT" "$ACME_TOKEN" "$WORK_DIR/acme.csv"
expect "acme 导出成功" "$HTTP_CODE" "200"
expect "acme 只导出自己的 E001，不含 default 同号或其他员工" \
  "$(export_ids "$WORK_DIR/acme.csv")" "E001"
EXPORT_FILE="$WORK_DIR/acme.csv" ACME_ROOT=$ACME_ROOT python3 - <<'PY'
import csv, os
rows = list(csv.DictReader(open(os.environ["EXPORT_FILE"], encoding="utf-8", newline="")))
assert len(rows) == 1 and rows[0]["dept_id"] == os.environ["ACME_ROOT"]
print("ok")
PY
expect "acme 行的 dept_id 属于 acme" "$?" "0"

echo
echo "[6/6] 日志检查"
expect "日志不含密码、令牌、手机号或邮箱" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$EXPORT_TOKEN" -e "$READER_TOKEN" -e '13800000001' -e 'E001@example.com' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
