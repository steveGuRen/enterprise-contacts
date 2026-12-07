#!/usr/bin/env bash
# 节点 19：DELETE /api/v1/depts/{id}
# 验证：根部门、非叶子、在职员工、离职员工历史引用均 1009 且不变；
# 成功物理删除并级联清理 role_grant、写 dept.delete 审计；重复/不存在/跨租户 1004；
# 非法 id 1000；未登录 1001、无 perm:manage 1003；非法 UTF-8 优先级；日志不含敏感信息。
PORT="${PORT:-18119}"
source "$(dirname "$0")/lib.sh"

build_server
report_init 19_delete_dept

new_work_dir n19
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
  # 断言输出走 stderr，命令替换只捕获部门 id。
  expect_code "准备部门 $name" 200 0 >&2
  jget 'd.get("data").get("id")'
}

dept_count() { db "SELECT count(*) FROM dept WHERE id=$1"; }

audit_for() {
  db "SELECT tenant_id||'|'||user_id||'|'||action||'|'||target||'|'||detail FROM audit_log WHERE action='dept.delete' AND target='dept:$1' ORDER BY id"
}

echo
echo "[1/6] 准备：根、非叶子、在职/离职员工部门、可删除部门和 acme 部门"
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

NONLEAF_ID=$(create_dept "$ROOT_ID" 研发中心 dev)
CHILD_ID=$(create_dept "$NONLEAF_ID" 后端组 backend)
ACTIVE_ID=$(create_dept "$ROOT_ID" 销售部 sales)
FORMER_ID=$(create_dept "$ROOT_ID" 旧项目部 legacy)
REMOVABLE_ID=$(create_dept "$ROOT_ID" 临时组 temp)

db_exec "INSERT INTO employee (tenant_id,emp_no,name,dept_id,status) VALUES (1,'E001','在职员工',$ACTIVE_ID,1)"
ACTIVE_EMP=$(db "SELECT id FROM employee WHERE tenant_id=1 AND emp_no='E001'")
db_exec "INSERT INTO employee (tenant_id,emp_no,name,dept_id,status) VALUES (1,'E002','离职员工',$FORMER_ID,0)"
FORMER_EMP=$(db "SELECT id FROM employee WHERE tenant_id=1 AND emp_no='E002'")
SUPER_ROLE=$(db "SELECT id FROM role WHERE tenant_id=1 AND name='super_admin'")
db_exec "INSERT INTO role_grant (tenant_id,user_id,role_id,dept_id,scope,created_by) VALUES (1,$ADMIN_ID,$SUPER_ROLE,$REMOVABLE_ID,1,$ADMIN_ID)"

http POST "$URL" "$ACME_TOKEN" "{\"name\":\"ACME部门\",\"code\":\"acme-dept\",\"parent_id\":$ACME_ROOT_ID}"
expect_code "acme 创建部门" 200 0
ACME_DEPT_ID=$(jget 'd.get("data").get("id")')

http POST "$USERS_URL" "$ADMIN_TOKEN" "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 nobody" 200 0
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

echo
echo "[2/6] 未登录、坏令牌、无权限：鉴权先于路径解析"
BEFORE=$(db_digest)
http DELETE "$URL/$REMOVABLE_ID"
expect_code "无令牌" 401 1001
http_raw DELETE "/api/v1/depts/%FF" "" "fffe"
expect_code "无令牌 + 非法 UTF-8 路径和请求体：仍为 1001" 401 1001
http DELETE "$URL/not-an-id" "no-such-token"
expect_code "坏令牌 + 非法 id：仍为 1001" 401 1001
expect "未登录请求后数据库不变" "$(db_digest)" "$BEFORE"

http DELETE "$URL/not-an-id" "$NOBODY_TOKEN"
expect_code "无权限 + 非法 id：仍为 1003" 403 1003
http_raw DELETE "/api/v1/depts/%FF" "$NOBODY_TOKEN" "fffe"
expect_code "无权限 + 非法 UTF-8：仍为 1003" 403 1003
expect "提示使用 perm:manage 和根部门" \
  "$(jget "'perm:manage' in d.get('msg','') and '部门 $ROOT_ID' in d.get('msg','')")" "True"
expect "无权限请求后数据库不变" "$(db_digest)" "$BEFORE"

echo
echo "[3/6] 非法 id、不存在和跨租户：1000/1004，数据不变"
BEFORE=$(db_digest)
http DELETE "$URL/abc" "$ADMIN_TOKEN"
expect_code "部门 id 不是整数" 400 1000
http_raw DELETE "/api/v1/depts/%FF" "$ADMIN_TOKEN" "fffe"
expect_code "管理员 + 非法 UTF-8 路径和请求体：统一 1000" 400 1000
http DELETE "$URL/999999" "$ADMIN_TOKEN"
expect_code "不存在的部门" 404 1004
http DELETE "$URL/$ACME_DEPT_ID" "$ADMIN_TOKEN"
expect_code "default 删除 acme 部门：1004" 404 1004
http DELETE "$URL/$REMOVABLE_ID" "$ACME_TOKEN"
expect_code "acme 删除 default 部门：1004" 404 1004
expect "以上失败均未改库或写审计" "$(db_digest)" "$BEFORE"

echo
echo "[4/6] 业务阻塞：根、下级、在职员工、离职员工历史引用均 1009"
for item in \
  "根部门|$ROOT_ID|根部门" \
  "有下级的部门|$NONLEAF_ID|下级" \
  "有在职员工的部门|$ACTIVE_ID|在职" \
  "仅有离职员工但仍被外键引用的部门|$FORMER_ID|引用"; do
  label=${item%%|*}
  rest=${item#*|}
  id=${rest%%|*}
  keyword=${rest#*|}
  BEFORE=$(db_digest)
  http DELETE "$URL/$id" "$ADMIN_TOKEN"
  expect_code "$label：1009" 409 1009
  expect "错误说明包含 $keyword" "$(jget "'$keyword' in d.get('msg','')")" "True"
  expect "$label：数据库完全不变" "$(db_digest)" "$BEFORE"
done
expect "在职和离职员工仍分别引用原部门" \
  "$(db "SELECT id||'|'||dept_id||'|'||status FROM employee WHERE id IN ($ACTIVE_EMP,$FORMER_EMP) ORDER BY id")" \
  "$ACTIVE_EMP|$ACTIVE_ID|1
$FORMER_EMP|$FORMER_ID|0"
expect "被尝试删除的部门仍都存在" \
  "$(db "SELECT count(*) FROM dept WHERE id IN ($ROOT_ID,$NONLEAF_ID,$ACTIVE_ID,$FORMER_ID)")" "4"

echo
echo "[5/6] 成功删除：部门消失、授权级联、审计正确；重复删除 1004"
expect "准备删除的部门有 1 条授权" \
  "$(db "SELECT count(*) FROM role_grant WHERE dept_id=$REMOVABLE_ID")" "1"
AUDIT_BEFORE=$(db_count audit_log)
http DELETE "$URL/$REMOVABLE_ID" "$ADMIN_TOKEN"
expect_code "删除无员工的叶子部门成功" 200 0
expect "成功 data=null" "$(jget 'd.get("data") is None')" "True"
expect "部门行已物理删除" "$(dept_count "$REMOVABLE_ID")" "0"
expect "挂在部门上的 role_grant 已级联删除" \
  "$(db "SELECT count(*) FROM role_grant WHERE dept_id=$REMOVABLE_ID")" "0"
expect "角色和角色权限未被删除" \
  "$(db "SELECT count(*) FROM role WHERE id=$SUPER_ROLE")|$(db "SELECT count(*) FROM role_permission WHERE role_id=$SUPER_ROLE")" "1|6"
expect "dept.delete 审计字段正确" \
  "$(audit_for "$REMOVABLE_ID")" \
  "1|$ADMIN_ID|dept.delete|dept:$REMOVABLE_ID|{\"code\":\"temp\",\"name\":\"临时组\",\"parent_id\":$ROOT_ID}"
expect "审计只增加 1 条" "$(db_count audit_log)" "$((AUDIT_BEFORE + 1))"

BEFORE=$(db_digest)
http DELETE "$URL/$REMOVABLE_ID" "$ADMIN_TOKEN"
expect_code "重复删除已不存在的部门" 404 1004
expect "重复删除不再写审计或改库" "$(db_digest)" "$BEFORE"

echo
echo "[6/6] 日志安全与收尾"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
