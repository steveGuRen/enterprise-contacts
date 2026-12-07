#!/usr/bin/env bash
# 节点 29：POST /api/v1/employees/import
# 验证：原始 UTF-8 CSV、固定表头、鉴权顺序、逐行独立成败、文件内/库内工号重复、
# 部门校验、1000 行中 10 行失败而 990 行写入、错误行号、汇总审计和租户隔离。
PORT=18129
source "$(dirname "$0")/lib.sh"

build_server
report_init 29_import_employees

new_work_dir n29
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/employees
IMPORT=/api/v1/employees/import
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

echo
echo "[1/6] 准备部门、已有工号和 contact:export 账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"; ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ROOT=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
db_exec "INSERT INTO dept (tenant_id,parent_id,name,code) VALUES (1,$ROOT,'研发部','dev')"
DEV=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='dev'")
ACME_ROOT=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")
http POST "$URL" "$ADMIN_TOKEN" \
  "{\"emp_no\":\"EMP-EXIST\",\"name\":\"已有员工\",\"dept_id\":$DEV}"
expect_code "创建库内重复工号员工" 200 0

http POST "$ROLES_URL" "$ADMIN_TOKEN" '{"name":"Importer","permission_codes":["contact:export"]}'
IMPORT_ROLE=$(jget 'd.get("data").get("id")')
http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"importer\",\"password\":\"$USER_PW\"}"
IMPORTER_ID=$(jget 'd.get("data").get("id")')
http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$USER_PW\"}"
NOBODY_ID=$(jget 'd.get("data").get("id")')
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$IMPORTER_ID,$IMPORT_ROLE,$ROOT,2,$ADMIN_ID)"
login default importer "$USER_PW"; IMPORTER_TOKEN=$LOGIN_TOKEN
login default nobody "$USER_PW"; NOBODY_TOKEN=$LOGIN_TOKEN
login acme admin "$ACME_PW"; ACME_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 鉴权先于 CSV/UTF-8 解析"
printf 'emp_no,name\n' > "$WORK_DIR/bad-header.csv"
BEFORE=$(db_digest)
http_csv POST "$IMPORT" "" "$WORK_DIR/bad-header.csv"
expect_code "无令牌：1001" 401 1001
http_raw POST "$IMPORT" "" "fffe"
expect_code "无令牌 + 非法 UTF-8 body：仍为统一 1001" 401 1001
http_csv POST "$IMPORT" "$NOBODY_TOKEN" "$WORK_DIR/bad-header.csv"
expect_code "无 contact:export：1003" 403 1003
http_raw POST "$IMPORT" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8 body：仍为统一 1003" 403 1003
expect "鉴权失败不写员工或审计" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] UTF-8 和表头错误：整请求 1000，不写库"
printf '\377\376' > "$WORK_DIR/invalid-utf8.csv"
BEFORE=$(db_digest)
http_csv POST "$IMPORT" "$IMPORTER_TOKEN" "$WORK_DIR/invalid-utf8.csv"
expect_code "非 UTF-8 CSV：1000" 400 1000
http_csv POST "$IMPORT" "$IMPORTER_TOKEN" "$WORK_DIR/bad-header.csv"
expect_code "表头列不完整：1000" 400 1000
printf 'emp_no,name,mobile,email,title,dept_id,extra\n' > "$WORK_DIR/extra-header.csv"
http_csv POST "$IMPORT" "$IMPORTER_TOKEN" "$WORK_DIR/extra-header.csv"
expect_code "表头多一列：1000" 400 1000
printf 'emp_no,name,mobile,email,title,dept_id\r\n' > "$WORK_DIR/only-header.csv"
http_csv POST "$IMPORT" "$IMPORTER_TOKEN" "$WORK_DIR/only-header.csv"
expect_code "只有合法表头：返回 0 行结果" 200 0
expect "空 CSV total/success/failed 均为 0" \
  "$(jget '[d["data"]["total"],d["data"]["success"],d["data"]["failed"],d["data"]["errors"]]')" "[0, 0, 0, []]"
expect "只有表头也写一条汇总审计" "$(db "SELECT count(*) FROM audit_log WHERE action='employee.import'")" "1"

echo
echo "[4/6] 生成并导入 1000 行，其中固定 10 行有问题"
export IMPORT_FILE="$WORK_DIR/import.csv" DEV ACME_ROOT
python3 - <<'PY'
import csv, os
path = os.environ["IMPORT_FILE"]
dev = int(os.environ["DEV"])
acme_root = int(os.environ["ACME_ROOT"])
bad = {2, 3, 4, 5, 6, 7, 8, 9, 11, 12}
with open(path, "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["emp_no", "name", "mobile", "email", "title", "dept_id"])
    for i in range(1, 1001):
        emp_no = f"IMP{i:04d}"
        name = f"员工{i}"
        mobile = f"139{i:08d}"
        email = f"imp{i:04d}@example.com"
        title = "工程师"
        dept = dev
        if i == 2:
            emp_no = "EMP-EXIST"
        elif i == 3:
            emp_no = "   "
        elif i == 4:
            name = ""
        elif i == 5:
            dept = 999999
        elif i == 6:
            dept = acme_root
        elif i == 7:
            dept = "abc"
        elif i == 8:
            w.writerow([emp_no, name, mobile, email, title])
            continue
        elif i == 9:
            emp_no = "IMP0001"
        elif i == 11:
            emp_no = "IMP0010"
        elif i == 12:
            dept = 0
        elif i == 20:
            title = "工程师,高级"
        w.writerow([emp_no, name, mobile, email, title, dept])
assert len(bad) == 10
with open(path, "rb") as f:
    assert f.readline().decode().strip() == "emp_no,name,mobile,email,title,dept_id"
PY

BEFORE_EMP=$(db_count employee)
AUDIT_BEFORE=$(db_count audit_log)
http_csv POST "$IMPORT" "$IMPORTER_TOKEN" "$IMPORT_FILE"
expect_code "1000 行 CSV 导入请求完成（部分行失败仍 code=0）" 200 0
expect "total=1000、success=990、failed=10" \
  "$(jget '[d["data"]["total"],d["data"]["success"],d["data"]["failed"]]')" "[1000, 990, 10]"
expect "恰好返回 10 条错误且行号为 3–10、12、13（含表头）" \
  "$(jget 'json.dumps([e["row"] for e in d["data"]["errors"]])')" "[3, 4, 5, 6, 7, 8, 9, 10, 12, 13]"
expect "每条错误都有非空 reason" \
  "$(jget 'all(isinstance(e.get("reason"),str) and e["reason"] for e in d["data"]["errors"])')" "True"
expect "employee 表恰好增加 990 行" "$(db_count employee)" "$((BEFORE_EMP + 990))"
expect "IMP 前缀员工恰好 990 个，失败行未留下记录" \
  "$(db "SELECT count(*) FROM employee WHERE tenant_id=1 AND emp_no LIKE 'IMP%'")" "990"
expect "库内重复工号仍只有原来的一行，文件内重复没有新增第二行" \
  "$(db "SELECT count(*) FROM employee WHERE tenant_id=1 AND emp_no='EMP-EXIST'")-$(db "SELECT count(*) FROM employee WHERE tenant_id=1 AND emp_no='IMP0001'")-$(db "SELECT count(*) FROM employee WHERE tenant_id=1 AND emp_no='IMP0010'")" "1-1-1"
expect "跨租户/非法部门行没有写入：相关姓名均不存在" \
  "$(db "SELECT count(*) FROM employee WHERE name IN ('员工5','员工6','员工7','员工12')")" "0"
expect "合法行的姓名、手机号、邮箱和部门正确，拼音自动生成" \
  "$(db "SELECT name||'|'||pinyin_full||'|'||pinyin_abbr||'|'||mobile||'|'||email||'|'||dept_id||'|'||status FROM employee WHERE tenant_id=1 AND emp_no='IMP0001'")" \
  "员工1|yuangong1|yg1|13900000001|imp0001@example.com|$DEV|1"
expect "CSV 中带逗号的 title 正确解析并保存" \
  "$(db "SELECT title FROM employee WHERE tenant_id=1 AND emp_no='IMP0020'")" "工程师,高级"

echo
echo "[5/6] 汇总审计不含行内容，acme 可独立使用相同工号"
expect "本次大导入新增恰好一条 employee.import 审计" \
  "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"
expect "审计 detail 只有 total/success/failed 计数" \
  "$(db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='employee.import' ORDER BY id DESC LIMIT 1")" \
  "1|$IMPORTER_ID|employee.import|employee:import|{\"total\":1000,\"success\":990,\"failed\":10}"
expect "导入审计不含任何工号、姓名、手机、邮箱、职务或错误原因" \
  "$(db "SELECT count(*) FROM audit_log WHERE action='employee.import' AND (detail LIKE '%IMP%' OR detail LIKE '%员工%' OR detail LIKE '%139%' OR detail LIKE '%example.com%' OR detail LIKE '%工程师%' OR detail LIKE '%reason%')")" "0"

cat > "$WORK_DIR/acme.csv" <<EOF
emp_no,name,mobile,email,title,dept_id
IMP0001,跨租户同号,,, ,$ACME_ROOT
EOF
http_csv POST "$IMPORT" "$ACME_TOKEN" "$WORK_DIR/acme.csv"
expect_code "acme 导入与 default 相同工号" 200 0
# title 字段中的空格 trim 后为空；上面 CSV 有 6 列。
expect "acme 成功 1 行且归属 tenant_id=2" \
  "$(jget '[d["data"]["success"],d["data"]["failed"]]')-$(db "SELECT tenant_id FROM employee WHERE emp_no='IMP0001' AND tenant_id=2")" "[1, 0]-2"

echo
echo "[6/6] 日志检查并停止自己启动的服务"
expect "服务日志不含密码、令牌或导入员工手机号/邮箱" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$IMPORTER_TOKEN" -e '13900000001' -e 'imp0001@example.com' "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
