#!/usr/bin/env bash
# 节点 28：GET /api/v1/employees?q=&dept_id=&page=&page_size=
# 验证：姓名/全拼/缩写/工号前缀、手机后四位、OR 语义、q trim/小写、
# dept_id 精确过滤且与 q 为 AND、分页、在职/可见范围、租户隔离和非法参数。
PORT=18128
source "$(dirname "$0")/lib.sh"

build_server
report_init 28_list_employees

new_work_dir n28
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/employees
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ROLES_URL=/api/v1/roles
USER_PW="User_123456"
ACME_PW="Acme_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

make_employee() {
  local emp_no=$1 name=$2 mobile=$3 dept=$4
  http POST "$URL" "$ADMIN_TOKEN" \
    "{\"emp_no\":\"$emp_no\",\"name\":\"$name\",\"mobile\":\"$mobile\",\"dept_id\":$dept}"
  expect_code "创建 $emp_no $name" 200 0
  LAST_EMP=$(jget 'd.get("data").get("id")')
}

ids() { jget '",".join(str(x["id"]) for x in d["data"]["items"])'; }
total() { jget 'd["data"]["total"]'; }

echo
echo "[1/7] 准备可区分搜索字段的员工和有限范围账号"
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

make_employee A1001 张三 13800001234 "$DEV"; ZHANG=$LAST_EMP
make_employee A1002 张琪 13800005678 "$BACKEND"; ZHANG_SI=$LAST_EMP
make_employee B2001 李四 13900001234 "$DEV"; LI=$LAST_EMP
make_employee b2002 Alice 13700009999 "$MARKET"; ALICE=$LAST_EMP
make_employee A1003 王老五 13600001234 "$DEV"; WANG=$LAST_EMP
http DELETE "$URL/$WANG" "$ADMIN_TOKEN"
expect_code "王老五离职，不应出现在列表" 200 0

http POST "$ROLES_URL" "$ADMIN_TOKEN" '{"name":"Viewer","permission_codes":["contact:read"]}'
VIEWER_ROLE=$(jget 'd.get("data").get("id")')
http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"limited\",\"password\":\"$USER_PW\"}"
LIMITED_ID=$(jget 'd.get("data").get("id")')
http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$USER_PW\"}"
login default limited "$USER_PW"; LIMITED_TOKEN=$LOGIN_TOKEN
login default nobody "$USER_PW"; NOBODY_TOKEN=$LOGIN_TOKEN
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$LIMITED_ID,$VIEWER_ROLE,$DEV,1,$ADMIN_ID)"
login acme admin "$ACME_PW"; ACME_TOKEN=$LOGIN_TOKEN
http POST "$URL" "$ACME_TOKEN" \
  "{\"emp_no\":\"A1001\",\"name\":\"张三\",\"mobile\":\"13800001234\",\"dept_id\":$ACME_ROOT}"
expect_code "acme 创建同工号同手机号员工" 200 0
ACME_E=$(jget 'd.get("data").get("id")')

echo
echo "[2/7] 未登录、无权限、参数和租户隔离"
BEFORE=$(db_digest)
http GET "$URL" ""
expect_code "无令牌" 401 1001
http GET "$URL?q=%FF" "$NOBODY_TOKEN"
expect_code "无 contact:read 优先于非法 query：1003" 403 1003
http GET "$URL" "$NOBODY_TOKEN"
expect_code "无任何 contact:read 授权：1003" 403 1003
expect "拒绝的查询不写库" "$(db_digest)" "$BEFORE"
for q in "page=0" "page_size=0" "page_size=101" "page=abc" "dept_id=abc" "dept_id=0"; do
  http GET "$URL?$q" "$ADMIN_TOKEN"
  expect_code "非法参数 $q：1000" 400 1000
done
http GET "$URL?dept_id=999999" "$ADMIN_TOKEN"
expect_code "dept_id 不存在：1004" 404 1004
http GET "$URL?dept_id=$ACME_ROOT" "$ADMIN_TOKEN"
expect_code "dept_id 跨租户：1004" 404 1004
http GET "$URL?q=%FF" "$ADMIN_TOKEN"
expect_code "管理员非法 query 编码：统一 1000" 400 1000
http GET "$URL?tenant_id=2" "$ADMIN_TOKEN"
expect_code "伪造 tenant_id 参数被忽略" 200 0
expect "仍只返回 default 的 4 名在职员工，不含 acme" \
  "$(total)-$(jget 'any(x["id"]=='"$ACME_E"' for x in d["data"]["items"])')" "4-False"

echo
echo "[3/7] 姓名前缀：不是任意子串，q trim 后匹配"
http GET "$URL?q=%E5%BC%A0" "$ADMIN_TOKEN"
expect_code "q=张" 200 0
expect "姓名张前缀命中张三、张琪（不含其他字段 OR 干扰）" "$(ids)" "$ZHANG,$ZHANG_SI"
http GET "$URL?q=%E4%B8%89" "$ADMIN_TOKEN"
expect_code "q=三" 200 0
expect "姓名非前缀的“三”不匹配张三" "$(total)" "0"
http GET "$URL?q=%20%E5%BC%A0%20" "$ADMIN_TOKEN"
expect_code "q 首尾空格 trim" 200 0
expect "trim 后结果与 q=张相同" "$(ids)" "$ZHANG,$ZHANG_SI"

echo
echo "[4/7] 拼音全拼、缩写、英文/工号大小写"
http GET "$URL?q=zhang" "$ADMIN_TOKEN"
expect_code "全拼前缀 zhang" 200 0
expect "zhang 命中张三和张琪" "$(ids)" "$ZHANG,$ZHANG_SI"
http GET "$URL?q=zhangsan" "$ADMIN_TOKEN"
expect_code "全拼前缀 zhangsan" 200 0
expect "zhangsan 只命中张三，不命中张琪（zhangqi）" "$(ids)" "$ZHANG"
http GET "$URL?q=zs" "$ADMIN_TOKEN"
expect_code "缩写前缀 zs" 200 0
expect "zs 只命中张三（zs），不命中张琪（zq）" "$(ids)" "$ZHANG"
http GET "$URL?q=LS" "$ADMIN_TOKEN"
expect_code "缩写/工号统一小写" 200 0
expect "LS 命中李四的缩写 lisi；不匹配其他员工" "$(ids)" "$LI"
http GET "$URL?q=ALICE" "$ADMIN_TOKEN"
expect_code "英文名和工号大小写不敏感" 200 0
expect "ALICE 命中 Alice" "$(ids)" "$ALICE"
http GET "$URL?q=b2002" "$ADMIN_TOKEN"
expect_code "工号前缀 b2002" 200 0
expect "b2002 只命中 b2002（B2001 不匹配）" "$(ids)" "$ALICE"
http GET "$URL?q=A100" "$ADMIN_TOKEN"
expect_code "工号前缀 A100" 200 0
expect "A100 命中 A1001、A1002，不含已离职 A1003" "$(ids)" "$ZHANG,$ZHANG_SI"

echo
echo "[5/7] 手机后四位与 OR 语义"
http GET "$URL?q=1234" "$ADMIN_TOKEN"
expect_code "手机后四位 1234" 200 0
expect "1234 命中张三、李四；已离职王老五排除" "$(ids)" "$ZHANG,$LI"
http GET "$URL?q=0001234" "$ADMIN_TOKEN"
expect_code "手机号不是后缀以外的任意包含匹配" 200 0
# 0001234 是张三/李四手机号的后 7 位，但规则只比较后四位，同时也不是姓名/拼音/工号前缀。
expect "超过后四位的手机片段不命中" "$(total)" "0"
http GET "$URL?q=A1001" "$ADMIN_TOKEN"
expect_code "工号完整前缀" 200 0
expect "q=A1001 只命中工号 A1001" "$(ids)" "$ZHANG"

echo
echo "[6/7] dept_id 精确匹配、AND、分页和可见范围"
http GET "$URL?dept_id=$DEV" "$ADMIN_TOKEN"
expect_code "dept_id=研发部" 200 0
expect "只含直接属于研发部的张三、李四，不含后端张琪、离职王五" "$(ids)" "$ZHANG,$LI"
http GET "$URL?dept_id=$DEV&q=1234" "$ADMIN_TOKEN"
expect_code "dept_id 与 q 同时使用" 200 0
expect "dept_id 与 q 为 AND，1234 在研发部命中张三、李四" "$(ids)" "$ZHANG,$LI"
http GET "$URL?dept_id=$DEV&q=lisi" "$ADMIN_TOKEN"
expect_code "部门与 q 过滤后只剩李四" 200 0
expect "AND 后只返回李四" "$(ids)" "$LI"
http GET "$URL?dept_id=$DEV&page=1&page_size=1" "$ADMIN_TOKEN"
expect_code "研发部分页 page_size=1" 200 0
expect "total=2，第一页为张三" "$(total)-$(ids)" "2-$ZHANG"
http GET "$URL?dept_id=$DEV&page=2&page_size=1" "$ADMIN_TOKEN"
expect_code "研发部第二页" 200 0
expect "第二页为李四" "$(ids)" "$LI"

http GET "$URL?q=A100" "$LIMITED_TOKEN"
expect_code "scope1 账号搜索" 200 0
expect "只能看到研发部直接员工，不含后端张琪" "$(ids)" "$ZHANG"
http GET "$URL?dept_id=$BACKEND" "$LIMITED_TOKEN"
expect_code "显式查询范围外但同租户部门：返回空分页" 200 0
expect "可见 CTE 使范围外结果为空，total=0" "$(total)" "0"
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by)
         VALUES (1,$LIMITED_ID,$VIEWER_ROLE,$BACKEND,1,1)"
http GET "$URL?q=A100" "$LIMITED_TOKEN"
expect_code "增加后端 scope1 授权后多授权并集" 200 0
expect "现在可同时看到张三和张琪，仍不含市场部 Alice" "$(ids)" "$ZHANG,$ZHANG_SI"

echo
echo "[7/7] acme 隔离、只读和日志"
http GET "$URL?q=A1001" "$ACME_TOKEN"
expect_code "acme 搜索自己的 A1001" 200 0
expect "acme 只返回自己的员工 id" "$(ids)" "$ACME_E"
http GET "$URL?q=A1001" "$ADMIN_TOKEN"
expect_code "default 再次搜索" 200 0
expect "default 不含 acme 同号员工" "$(ids)" "$ZHANG"
BEFORE=$(db_digest)
http GET "$URL?q=zhang&page=1&page_size=1" "$ADMIN_TOKEN"
expect_code "最终只读搜索成功" 200 0
expect "查询前后数据库完全不变" "$(db_digest)" "$BEFORE"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$USER_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$LIMITED_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
