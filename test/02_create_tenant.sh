#!/usr/bin/env bash
# 节点 2：POST /api/v1/tenants（创建租户）
# 验证：只有默认租户的管理员能创建；新租户的初始数据完整；审计日志记在调用方名下；
# 未登录、无权限、参数非法、编码重复时被拒绝且数据库不变；原有租户的数据不受影响。
# 登录接口是节点 3 才有，本脚本用 new_token 直接往 token 表写测试令牌。
source "$(dirname "$0")/lib.sh"

build_server
report_init 02_create_tenant

new_work_dir n02
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/tenants
ACME_PW="Acme_123456"
GUEST_PW="Guest_123456"

# body <编码> <名称> <管理员密码>：拼出创建租户的请求体
body() {
  printf '{"code": "%s", "name": "%s", "admin_password": "%s"}' "$1" "$2" "$3"
}

# raw_post <Authorization 请求头的值> <请求体>：发送指定 Authorization 头的创建请求
raw_post() {
  HTTP_CODE=$(curl -s -m 15 --noproxy '*' -o "$WORK_DIR/resp.json" -w '%{http_code}' \
    -X POST "$BASE$URL" -H "Authorization: $1" -H 'Content-Type: application/json' -d "$2")
  RESP=$(cat "$WORK_DIR/resp.json" 2>/dev/null)
}

# old_tenant_counts：默认租户（id=1）在各张表里的行数
old_tenant_counts() {
  echo "tenant=$(db "SELECT count(*) FROM tenant WHERE id=1")"
  echo "dept=$(db "SELECT count(*) FROM dept WHERE tenant_id=1")"
  echo "role=$(db "SELECT count(*) FROM role WHERE tenant_id=1")"
  echo "role_permission=$(db "SELECT count(*) FROM role_permission rp JOIN role r ON r.id=rp.role_id WHERE r.tenant_id=1")"
  echo "role_grant=$(db "SELECT count(*) FROM role_grant WHERE tenant_id=1")"
}

# ---------- [1/8] 准备 ----------
echo
echo "[1/8] 准备测试账号和令牌"
expect "管理员 admin 对根部门有一条授权（super_admin，范围 2）" \
  "$(db "SELECT g.tenant_id||'|'||g.user_id||'|'||r.name||'|'||g.dept_id||'|'||g.scope FROM role_grant g JOIN role r ON r.id=g.role_id")" \
  "1|1|super_admin|1|2"
ADMIN_TOKEN=$(new_token 1)
db_exec "INSERT INTO user (tenant_id, username, password_hash) VALUES (1, 'noperm', 'x')"
db_exec "INSERT INTO user (tenant_id, username, password_hash, status) VALUES (1, 'disabled', 'x', 0)"
NOPERM_USER_ID=$(db "SELECT id FROM user WHERE username='noperm'")
DISABLED_USER_ID=$(db "SELECT id FROM user WHERE username='disabled'")
NOPERM_TOKEN=$(new_token "$NOPERM_USER_ID")
DISABLED_TOKEN=$(new_token "$DISABLED_USER_ID")
db_exec "INSERT INTO token (token, user_id, expires_at) VALUES ('expired-token', 1, datetime('now', '-1 day'))"
expect "没有授权的账号 noperm 已建好" "$NOPERM_USER_ID" "2"
expect "已停用的账号 disabled 已建好" "$DISABLED_USER_ID" "3"

# ---------- [2/8] 未登录 ----------
echo
echo "[2/8] 未登录（标准检查 1）"
BEFORE=$(db_digest)
http POST $URL "" "$(body t1 'T1 公司' "$GUEST_PW")"
expect_code "不带令牌" 401 1001
raw_post "Basic abcdef" "$(body t1 'T1 公司' "$GUEST_PW")"
expect_code "Authorization 头不是 Bearer 格式" 401 1001
raw_post "Bearer" "$(body t1 'T1 公司' "$GUEST_PW")"
expect_code "Bearer 后面没有令牌" 401 1001
http POST $URL "not-a-real-token" "$(body t1 'T1 公司' "$GUEST_PW")"
expect_code "令牌不存在" 401 1001
http POST $URL "expired-token" "$(body t1 'T1 公司' "$GUEST_PW")"
expect_code "令牌已过期" 401 1001
http POST $URL "$DISABLED_TOKEN" "$(body t1 'T1 公司' "$GUEST_PW")"
expect_code "账号已被停用" 401 1001
# 先鉴权、后看请求体：未登录时请求体有问题，也返回未登录而不是参数错误
http POST $URL "" "not-json"
expect_code "未登录且请求体不是 JSON：仍返回未登录" 401 1001
http POST $URL "not-a-real-token" "not-json"
expect_code "令牌无效且请求体不是 JSON：仍返回未登录" 401 1001
expect "以上请求都没有改动数据库" "$(db_digest)" "$BEFORE"
expect "库里仍然只有默认租户" "$(db_count tenant)" "1"
expect "没有写入审计日志" "$(db_count audit_log)" "0"

# ---------- [3/8] 正常创建 ----------
echo
echo "[3/8] 管理员创建租户 acme（标准检查 2）"
BEFORE_OLD=$(old_tenant_counts)
TOKENS_BEFORE=$(db_count token)
http POST $URL "$ADMIN_TOKEN" "$(body acme 'ACME 公司' "$ACME_PW")"
expect_code "创建租户 acme" 200 0
expect "data 返回新租户的 id、code、name" \
  "$(jget 'json.dumps(d.get("data"), sort_keys=True, ensure_ascii=False)')" '{"code": "acme", "id": 2, "name": "ACME 公司"}'
NEW_ID=$(jget 'd.get("data").get("id")')
expect "tenant 表多 1 行，编码和名称与请求一致" \
  "$(db "SELECT id||'|'||code||'|'||name||'|'||status FROM tenant WHERE id=$NEW_ID")" "2|acme|ACME 公司|1"
expect "根部门：属于新租户，没有上级部门，名称与租户相同" \
  "$(db "SELECT tenant_id||'|'||ifnull(parent_id,'NULL')||'|'||name||'|'||code FROM dept WHERE tenant_id=$NEW_ID")" \
  "2|NULL|ACME 公司|root"
expect "super_admin 角色：属于新租户，内置，带 6 条权限" \
  "$(db "SELECT r.tenant_id||'|'||r.name||'|'||r.builtin||'|'||(SELECT count(*) FROM role_permission rp WHERE rp.role_id=r.id) FROM role r WHERE r.tenant_id=$NEW_ID")" \
  "2|super_admin|1|6"
expect "admin 账号：属于新租户，已启用，密码是 argon2 哈希" \
  "$(db "SELECT tenant_id||'|'||username||'|'||status||'|'||substr(password_hash,1,10) FROM user WHERE tenant_id=$NEW_ID")" \
  '2|admin|1|$argon2id$'
expect "密码没有以明文存进数据库" \
  "$(db "SELECT count(*) FROM user WHERE password_hash LIKE '%$ACME_PW%'")" "0"
expect "新租户的 admin 对根部门有一条授权（范围 2）" \
  "$(db "SELECT g.tenant_id||'|'||u.username||'|'||r.name||'|'||d.code||'|'||g.scope FROM role_grant g JOIN user u ON u.id=g.user_id JOIN role r ON r.id=g.role_id JOIN dept d ON d.id=g.dept_id WHERE g.tenant_id=$NEW_ID")" \
  "2|admin|super_admin|root|2"
EXPECT_DETAIL='1|1|tenant.create|tenant:2|{"code":"acme","name":"ACME 公司"}'
expect "审计日志多 1 条，记在调用方（默认租户）名下，操作人是管理员" \
  "$(db "SELECT tenant_id||'|'||ifnull(user_id,'NULL')||'|'||action||'|'||target||'|'||detail FROM audit_log")" \
  "$EXPECT_DETAIL"
expect "审计日志里没有密码" "$(db "SELECT count(*) FROM audit_log WHERE detail LIKE '%$ACME_PW%'")" "0"
expect "原有租户的数据行数不变" "$(old_tenant_counts)" "$BEFORE_OLD"
expect "没有新增令牌" "$(db_count token)" "$TOKENS_BEFORE"

# ---------- [4/8] 无权限的账号 ----------
echo
echo "[4/8] 没有 perm:manage 的账号（标准检查 3）"
BEFORE=$(db_digest)
http POST $URL "$NOPERM_TOKEN" "$(body t2 'T2 公司' "$GUEST_PW")"
expect_code "没有 perm:manage 的账号创建租户" 403 1003
expect "提示里带出缺少的权限码" "$(jget '"perm:manage" in d.get("msg", "")')" "True"
# 先鉴权、后看请求体：无权限时请求体有问题，也返回无权限而不是参数错误
http POST $URL "$NOPERM_TOKEN" "not-json"
expect_code "无权限且请求体不是 JSON：仍返回无权限" 403 1003
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [5/8] 其他租户的管理员 ----------
echo
echo "[5/8] 其他租户的管理员（标准检查 4）"
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=$NEW_ID AND username='admin'")
ACME_ADMIN_TOKEN=$(new_token "$ACME_ADMIN_ID")
BEFORE=$(db_digest)
http POST $URL "$ACME_ADMIN_TOKEN" "$(body t3 'T3 公司' "$GUEST_PW")"
expect_code "非默认租户的管理员创建租户" 403 1003
http POST $URL "$ACME_ADMIN_TOKEN" "not-json"
expect_code "非默认租户的管理员且请求体不是 JSON：仍返回无权限" 403 1003
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [6/8] 参数非法 ----------
echo
echo "[6/8] 参数非法（标准检查 5）"
while IFS= read -r case; do
  label=${case%%|*}
  text=${case#*|}
  BEFORE=$(db_digest)
  http POST $URL "$ADMIN_TOKEN" "$text"
  expect_code "$label" 400 1000
  expect "$label：数据库没有变化" "$(db_digest)" "$BEFORE"
done <<'CASES'
编码为空|{"code": "", "name": "空编码公司", "admin_password": "Guest_123456"}
名称为空|{"code": "t-empty-name", "name": "", "admin_password": "Guest_123456"}
管理员密码为空|{"code": "t-empty-pw", "name": "空密码公司", "admin_password": ""}
编码只有空格|{"code": "   ", "name": "空格编码公司", "admin_password": "Guest_123456"}
缺少 name 字段|{"code": "t-no-name", "admin_password": "Guest_123456"}
缺少 admin_password 字段|{"code": "t-no-pw", "name": "没有密码的公司"}
不是 JSON|{code: acme}
字段类型不对（code 是数字）|{"code": 123, "name": "数字编码公司", "admin_password": "Guest_123456"}
CASES
BEFORE=$(db_digest)
http POST $URL "$ADMIN_TOKEN" ""
expect_code "请求体为空" 400 1000
expect "请求体为空：数据库没有变化" "$(db_digest)" "$BEFORE"

# ---------- [7/8] 编码重复 ----------
echo
echo "[7/8] 编码重复"
BEFORE=$(db_digest)
http POST $URL "$ADMIN_TOKEN" "$(body acme '另一个 ACME' "$GUEST_PW")"
expect_code "编码 acme 已被占用" 409 1009
http POST $URL "$ADMIN_TOKEN" "$(body default '冒充默认租户' "$GUEST_PW")"
expect_code "编码 default 已被占用" 409 1009
expect "数据库没有变化" "$(db_digest)" "$BEFORE"

# 密码不写进日志：服务日志里搜不到任何明文密码（默认租户的、acme 的、请求里带的）
password_lines_in_log() {
  grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$GUEST_PW" "$SERVER_LOG"
}
expect "服务日志有内容（否则下面的检查没有意义）" \
  "$([ "$(grep -c 'listening on' "$SERVER_LOG")" -ge 1 ] && echo yes || echo no)" "yes"
expect "服务日志里没有明文密码" "$(password_lines_in_log)" "0"

# ---------- [8/8] 重启后 ----------
echo
echo "[8/8] 重启服务后数据不变"
BEFORE_COUNTS=$(db_snapshot)
BEFORE_DIGEST=$(db_digest)
stop_server
start_server; expect "重启服务" "$?" "0"
expect "重启后各表行数不变" "$(db_snapshot)" "$BEFORE_COUNTS"
expect "重启后数据库内容不变" "$(db_digest)" "$BEFORE_DIGEST"
http GET /healthz
expect_code "重启后 /healthz 正常" 200 0
expect "库里共有 2 个租户：default、acme" "$(db "SELECT code FROM tenant ORDER BY id" | tr '\n' ' ')" "default acme "
stop_server
expect "重启后的服务日志里没有明文密码" "$(password_lines_in_log)" "0"

# ---------- 汇总 ----------
echo
echo "汇总"
report_finish
