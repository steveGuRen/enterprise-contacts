#!/usr/bin/env bash
# 节点 0：基本骨架
# 验证：能启动、生成数据库文件、建出全部表、写入初始数据、重复启动不重复写入。
# 本节点还没有业务接口，只检查未登记路径的统一错误响应。
source "$(dirname "$0")/lib.sh"

build_server
report_init 00_skeleton

# ---------- [1/5] 首次启动 ----------
echo
echo "[1/5] 首次启动，生成数据库"
new_work_dir n00-first
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
stop_server

expect "生成数据库文件" "$([ -f "$DB_FILE" ] && echo yes || echo no)" "yes"
require_db
expect "10 张表与 schema.sql 一致" \
  "$(db "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name" | tr '\n' ' ')" \
  "audit_log dept employee permission role role_grant role_permission tenant token user "
expect "权限码 6 条" "$(db_count permission)" "6"
expect "默认租户 1 行，编码 default，名称取自配置" \
  "$(db "SELECT id||'|'||code||'|'||name||'|'||status FROM tenant")" "1|default|测试企业|1"
expect "根部门 1 行，属于默认租户，parent_id 为空" \
  "$(db "SELECT tenant_id||'|'||ifnull(parent_id,'NULL')||'|'||code FROM dept")" "1|NULL|root"
expect "内置角色 super_admin 带 6 条权限" \
  "$(db "SELECT r.id||'|'||r.tenant_id||'|'||r.name||'|'||r.builtin||'|'||(SELECT count(*) FROM role_permission rp WHERE rp.role_id=r.id) FROM role r")" \
  "1|1|super_admin|1|6"
expect "管理员账号 admin 1 行" \
  "$(db "SELECT tenant_id||'|'||username||'|'||status FROM user")" "1|admin|1"
expect "管理员密码保存为 argon2 哈希" "$(db "SELECT substr(password_hash,1,10) FROM user")" '$argon2id$'
expect "密码哈希里没有明文" \
  "$(db "SELECT count(*) FROM user WHERE password_hash LIKE '%$TEST_ADMIN_PW%'")" "0"
expect "业务表为空：employee / token / audit_log" \
  "$(db_count employee)-$(db_count token)-$(db_count audit_log)" "0-0-0"
expect "管理员 admin 对根部门有一条授权（super_admin，范围 2）" \
  "$(db "SELECT g.tenant_id||'|'||g.user_id||'|'||r.name||'|'||g.dept_id||'|'||g.scope FROM role_grant g JOIN role r ON r.id=g.role_id")" \
  "1|1|super_admin|1|2"

# ---------- [2/5] 重复启动 ----------
echo
echo "[2/5] 用同一个库再次启动"
BEFORE="$(db_snapshot)"
HASH_BEFORE="$(db "SELECT password_hash FROM user WHERE username='admin'")"
CONTACT_ADMIN_PASSWORD="Another_123456"
start_server; expect "再次启动成功" "$?" "0"
stop_server
expect "再次启动后各表行数不变" "$(db_snapshot)" "$BEFORE"
expect "再次启动（换了环境变量里的密码）不改动已有管理员" \
  "$(db "SELECT password_hash FROM user WHERE username='admin'")" "$HASH_BEFORE"

# ---------- [3/5] 未设置环境变量 ----------
echo
echo "[3/5] 未设置 CONTACT_ADMIN_PASSWORD 时启动"
HASH_A="$(db "SELECT password_hash FROM user WHERE username='admin'")"
new_work_dir n00-noenv
unset CONTACT_ADMIN_PASSWORD
start_server; expect "未设置密码时也能启动" "$?" "0"
stop_server
require_db
expect "日志里提示生成了随机密码" "$(grep -c '随机密码' "$SERVER_LOG")" "1"
expect "管理员密码仍是 argon2 哈希" "$(db "SELECT substr(password_hash,1,10) FROM user")" '$argon2id$'
expect "默认租户已创建" "$(db "SELECT code FROM tenant")" "default"

# ---------- [4/5] 未登记的路径 ----------
echo
echo "[4/5] 请求未登记的路径"
new_work_dir n00-route
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动" "$?" "0"
require_db
BEFORE="$(db_snapshot)"
http GET /api/v1/nothing
expect_code "GET 未登记路径" 404 1004
expect "提示信息" "$(jget 'd.get("msg")')" "接口不存在"
expect "响应体只有 code 和 msg 两个字段" "$(jget 'len(d)')" "2"
http POST /api/v1/nothing '{}'
expect_code "POST 未登记路径" 404 1004
stop_server
expect "请求前后各表行数不变" "$(db_snapshot)" "$BEFORE"

# ---------- [5/5] 汇总 ----------
echo
echo "[5/5] 汇总"
report_finish
