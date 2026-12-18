#!/usr/bin/env bash
# 节点 32：命令行在线备份。
# 验证：服务运行中生成整库备份；全部 10 张表逐表比较行数与内容；完整性和外键检查；
# 已存在路径不覆盖；特殊字符路径按参数处理；备份后原库变化不会影响备份；
# 用备份在 18133 启动恢复实例，healthz 和两个租户的登录均正常。
# 主实例只使用本脚本启动的 PID，固定端口 18132，不使用 pkill。
PORT=18132
source "$(dirname "$0")/lib.sh"

RESTORE_PORT=18133
ORIGINAL_PID=""

# 退出时分别清理原实例和恢复实例，再删除本脚本的临时目录。
cleanup_32() {
  if [ -n "${SERVER_PID:-}" ]; then
    stop_server
  fi
  if [ -n "$ORIGINAL_PID" ] && kill -0 "$ORIGINAL_PID" 2>/dev/null; then
    kill "$ORIGINAL_PID" 2>/dev/null || true
    wait "$ORIGINAL_PID" 2>/dev/null || true
  fi
  ORIGINAL_PID=""

  local d
  for d in "${WORK_DIRS[@]}"; do
    case "$d" in
      /tmp/contact-*) rm -rf "$d" ;;
    esac
  done
}
trap cleanup_32 EXIT

db_at() {
  "$DBQUERY" "$1" "$2"
}

db_count_at() {
  db_at "$1" "SELECT count(*) FROM $2"
}

# 对指定数据库文件中的一张表做内容摘要，避免误用全局 DB_FILE。
table_digest_at() {
  local rows
  if ! rows="$(db_at "$1" "SELECT * FROM $2 ORDER BY 1, 2")"; then
    echo "读取表 $2 失败" >&2
    exit 1
  fi
  printf '%s\n' "$rows" | md5sum | cut -d' ' -f1
}

snapshot_at() {
  local t
  for t in $ALL_TABLES; do
    echo "$t=$(db_count_at "$1" "$t")"
  done
}

digest_at() {
  local t
  for t in $ALL_TABLES; do
    echo "== $t"
    table_digest_at "$1" "$t"
  done | md5sum | cut -d' ' -f1
}

expect_process_alive() {
  if kill -0 "$1" 2>/dev/null; then echo yes; else echo no; fi
}

build_server
report_init 32_backup

new_work_dir n32
ORIGINAL_WORK_DIR="$WORK_DIR"
ORIGINAL_DB="$DB_FILE"
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server
expect "原服务启动并监听 $PORT" "$?" "0"
ORIGINAL_PID="$SERVER_PID"
require_db

# ---------- [1/7] 准备两个租户和全部表的数据 ----------
echo
echo "[1/7] 准备两个租户、部门、员工、令牌和审计数据"
SETUP_TOKEN=$(new_token 1)
http POST /api/v1/tenants "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME 公司\",\"admin_password\":\"Acme_123456\"}"
expect_code "创建第二个租户 acme" 200 0

DEFAULT_ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='root'")
ACME_ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=2 AND code='root'")
db_exec "INSERT INTO dept (tenant_id, parent_id, name, code, sort_no) VALUES
  (1, $DEFAULT_ROOT_ID, '研发部', 'rd', 10),
  (2, $ACME_ROOT_ID, '销售部', 'sales', 20)"
DEFAULT_DEPT_ID=$(db "SELECT id FROM dept WHERE tenant_id=1 AND code='rd'")
ACME_DEPT_ID=$(db "SELECT id FROM dept WHERE tenant_id=2 AND code='sales'")
db_exec "INSERT INTO employee
  (tenant_id, emp_no, name, pinyin_full, pinyin_abbr, mobile, email, title, dept_id)
  VALUES
  (1, 'N32-001', '节点甲', 'jiedianjia', 'jdj', '13800000032', 'jia@example.test', '工程师', $DEFAULT_DEPT_ID),
  (2, 'A32-002', 'ACME乙', 'acmeyi', 'acmy', '13900000032', 'yi@example.test', '销售', $ACME_DEPT_ID)"
db_exec "INSERT INTO audit_log (tenant_id, user_id, action, target, detail)
  VALUES (1, 1, 'backup.marker', 'employee:N32-001', '{\"marker\":\"n32-audit-content\"}')"

expect "两个租户各有一条标识性员工数据" \
  "$(db "SELECT count(*) FROM employee WHERE emp_no IN ('N32-001', 'A32-002')")" "2"
expect "两个租户都有管理员、角色授权和根部门" \
  "$(db "SELECT count(*) FROM tenant t WHERE t.code IN ('default','acme')
    AND EXISTS (SELECT 1 FROM user u WHERE u.tenant_id=t.id AND u.username='admin')
    AND EXISTS (SELECT 1 FROM role_grant g WHERE g.tenant_id=t.id)
    AND EXISTS (SELECT 1 FROM dept d WHERE d.tenant_id=t.id AND d.code='root')")" "2"

EXPECTED_TABLES=$(printf '%s\n' $ALL_TABLES | sort | tr '\n' ' ')
ACTUAL_TABLES=$(db "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name" | tr '\n' ' ')
expect "原库表集合正好是全部 10 张业务表" "$ACTUAL_TABLES" "$EXPECTED_TABLES"

BEFORE_COUNTS=$(snapshot_at "$ORIGINAL_DB")
BEFORE_DIGEST=$(digest_at "$ORIGINAL_DB")

# ---------- [2/7] 服务运行中执行备份 ----------
echo
echo "[2/7] 原服务继续运行时执行 backup 命令"
BACKUP_FILE="$ORIGINAL_WORK_DIR/backup.db"
"$BIN" --config "$ORIGINAL_WORK_DIR/config.toml" backup --output "$BACKUP_FILE" \
  >"$ORIGINAL_WORK_DIR/backup.out" 2>"$ORIGINAL_WORK_DIR/backup.err"
BACKUP_RC=$?
expect "备份命令退出码为 0" "$BACKUP_RC" "0"
expect "标准输出报告备份完成" "$(grep -c '备份完成' "$ORIGINAL_WORK_DIR/backup.out")" "1"
expect "备份过程没有输出监听日志" \
  "$(grep -c 'listening on' "$ORIGINAL_WORK_DIR/backup.out" "$ORIGINAL_WORK_DIR/backup.err" | awk -F: '{s+=$2} END {print s+0}')" "0"
expect "备份文件存在且非空" \
  "$([ -s "$BACKUP_FILE" ] && echo yes || echo no)" "yes"
expect "备份后原服务进程仍存活" "$(expect_process_alive "$ORIGINAL_PID")" "yes"
http GET /healthz
expect_code "备份期间及之后原服务 healthz 正常" 200 0
expect "备份命令没有改变原库各表行数" "$(snapshot_at "$ORIGINAL_DB")" "$BEFORE_COUNTS"
expect "备份命令没有改变原库内容" "$(digest_at "$ORIGINAL_DB")" "$BEFORE_DIGEST"

# ---------- [3/7] 逐表比较和完整性检查 ----------
echo
echo "[3/7] 逐表比较原库与备份，并检查完整性、外键"
for t in $ALL_TABLES; do
  expect "表 $t 的行数一致" "$(db_count_at "$BACKUP_FILE" "$t")" "$(db_count_at "$ORIGINAL_DB" "$t")"
  expect "表 $t 的全部内容一致" \
    "$(table_digest_at "$BACKUP_FILE" "$t")" "$(table_digest_at "$ORIGINAL_DB" "$t")"
done
BACKUP_DIGEST=$(digest_at "$BACKUP_FILE")

expect "备份包含 default、acme 两个租户及其名称、状态" \
  "$(db_at "$BACKUP_FILE" "SELECT code || '|' || name || '|' || status FROM tenant ORDER BY id")" \
  $'default|测试企业|1\nacme|ACME 公司|1'
expect "备份保留两个租户的标识性员工" \
  "$(db_at "$BACKUP_FILE" "SELECT count(*) FROM employee WHERE emp_no IN ('N32-001', 'A32-002')")" "2"
expect "备份保留审计明细原文" \
  "$(db_at "$BACKUP_FILE" "SELECT detail FROM audit_log WHERE action='backup.marker'")" \
  '{"marker":"n32-audit-content"}'
expect "备份保留两个管理员的 argon2 密码哈希" \
  "$(db_at "$BACKUP_FILE" "SELECT count(*) FROM user WHERE username='admin' AND substr(password_hash,1,10)='\$argon2id\$'")" "2"
expect "PRAGMA integrity_check 返回 ok" \
  "$(db_at "$BACKUP_FILE" "PRAGMA integrity_check")" "ok"
expect "PRAGMA foreign_key_check 没有违规行" \
  "$(db_at "$BACKUP_FILE" "PRAGMA foreign_key_check")" ""

# ---------- [4/7] 特殊字符路径和防覆盖 ----------
echo
echo "[4/7] 特殊字符路径、已存在输出和缺失参数"
WEIRD_FILE="$ORIGINAL_WORK_DIR/quote'); DROP TABLE tenant; --.db"
"$BIN" --config "$ORIGINAL_WORK_DIR/config.toml" backup --output "$WEIRD_FILE" \
  >"$ORIGINAL_WORK_DIR/weird.out" 2>"$ORIGINAL_WORK_DIR/weird.err"
WEIRD_RC=$?
expect "含单引号和 SQL 片段的输出路径备份成功" "$WEIRD_RC" "0"
expect "特殊路径备份文件已生成" "$([ -s "$WEIRD_FILE" ] && echo yes || echo no)" "yes"
expect "特殊路径备份与主备份内容一致" "$(digest_at "$WEIRD_FILE")" "$BACKUP_DIGEST"
expect "特殊路径中的 SQL 片段没有改变原库租户表" "$(db_count_at "$ORIGINAL_DB" tenant)" "2"

EXISTING_FILE="$ORIGINAL_WORK_DIR/existing.db"
printf 'do-not-overwrite\n' > "$EXISTING_FILE"
"$BIN" --config "$ORIGINAL_WORK_DIR/config.toml" backup --output "$EXISTING_FILE" \
  >"$ORIGINAL_WORK_DIR/existing.out" 2>"$ORIGINAL_WORK_DIR/existing.err"
EXISTING_RC=$?
expect "输出文件已存在时命令失败" "$([ "$EXISTING_RC" -ne 0 ] && echo yes || echo no)" "yes"
expect "错误明确说明输出路径已存在且拒绝覆盖" \
  "$(grep -c '输出路径已存在，拒绝覆盖' "$ORIGINAL_WORK_DIR/existing.err")" "1"
expect "已有文件内容保持不变" "$(cat "$EXISTING_FILE")" "do-not-overwrite"

LINK_TARGET="$ORIGINAL_WORK_DIR/link-target"
LINK_FILE="$ORIGINAL_WORK_DIR/link.db"
printf 'link-target-content\n' > "$LINK_TARGET"
ln -s "$LINK_TARGET" "$LINK_FILE"
"$BIN" --config "$ORIGINAL_WORK_DIR/config.toml" backup --output "$LINK_FILE" \
  >"$ORIGINAL_WORK_DIR/link.out" 2>"$ORIGINAL_WORK_DIR/link.err"
LINK_RC=$?
expect "输出路径是符号链接时也拒绝" "$([ "$LINK_RC" -ne 0 ] && echo yes || echo no)" "yes"
expect "符号链接指向的文件未被覆盖" "$(cat "$LINK_TARGET")" "link-target-content"

"$BIN" --config "$ORIGINAL_WORK_DIR/config.toml" backup \
  >"$ORIGINAL_WORK_DIR/missing.out" 2>"$ORIGINAL_WORK_DIR/missing.err"
MISSING_RC=$?
expect "缺少 --output 时命令失败" "$([ "$MISSING_RC" -ne 0 ] && echo yes || echo no)" "yes"
expect "缺少 --output 时打印用法" "$(grep -c 'backup 缺少 --output' "$ORIGINAL_WORK_DIR/missing.err")" "1"

MISSING_SOURCE_CONFIG="$ORIGINAL_WORK_DIR/missing-source.toml"
MISSING_SOURCE_DB="$ORIGINAL_WORK_DIR/no-such-source.db"
cat > "$MISSING_SOURCE_CONFIG" <<EOF
host = "127.0.0.1"
port = $PORT
db_path = "$MISSING_SOURCE_DB"
EOF
"$BIN" --config "$MISSING_SOURCE_CONFIG" backup --output "$ORIGINAL_WORK_DIR/from-missing.db" \
  >"$ORIGINAL_WORK_DIR/missing-source.out" 2>"$ORIGINAL_WORK_DIR/missing-source.err"
expect "原数据库不存在时备份失败且退出码非 0" "$?" "1"
expect "备份不会静默创建空的原数据库" "$([ -e "$MISSING_SOURCE_DB" ] && echo yes || echo no)" "no"

# ---------- [5/7] 备份是独立的时间点快照 ----------
echo
echo "[5/7] 备份完成后继续写原库，备份内容不随原库变化"
db_exec "INSERT INTO audit_log (tenant_id, user_id, action, detail)
  VALUES (1, 1, 'after.backup', '{\"marker\":\"post-backup-write\"}')"
expect "原库已出现备份后的新审计记录" \
  "$(db_at "$ORIGINAL_DB" "SELECT count(*) FROM audit_log WHERE action='after.backup'")" "1"
expect "备份中没有备份后的新记录" \
  "$(db_at "$BACKUP_FILE" "SELECT count(*) FROM audit_log WHERE action='after.backup'")" "0"
expect "备份的全部表内容仍等于备份时点摘要" "$(digest_at "$BACKUP_FILE")" "$BACKUP_DIGEST"

# ---------- [6/7] 用备份在另一端口启动并登录 ----------
echo
echo "[6/7] 使用备份在 $RESTORE_PORT 启动恢复实例"
new_work_dir n32-restore
PORT="$RESTORE_PORT"
BASE="http://127.0.0.1:$RESTORE_PORT"
cat > "$WORK_DIR/config.toml" <<EOF
host = "127.0.0.1"
port = $RESTORE_PORT
db_path = "$BACKUP_FILE"
pool_size = 4
default_tenant_name = "测试企业"
EOF
DB_FILE="$BACKUP_FILE"
start_server
expect "恢复实例启动并监听 $RESTORE_PORT" "$?" "0"

http GET /healthz
expect_code "恢复实例 healthz 正常" 200 0
expect "恢复启动和 healthz 尚未改变备份的逻辑内容" "$(digest_at "$BACKUP_FILE")" "$BACKUP_DIGEST"
expect "原服务在恢复实例启动后仍存活" "$(expect_process_alive "$ORIGINAL_PID")" "yes"

http POST /api/v1/auth/login "" \
  "{\"tenant\":\"default\",\"username\":\"admin\",\"password\":\"$TEST_ADMIN_PW\"}"
expect_code "default / admin 使用原密码登录恢复实例成功" 200 0
DEFAULT_RESTORE_TOKEN=$(jget 'd.get("data").get("token")')
expect "default 登录返回非空令牌" "$([ -n "$DEFAULT_RESTORE_TOKEN" ] && echo yes || echo no)" "yes"

http POST /api/v1/auth/login "" \
  '{"tenant":"acme","username":"admin","password":"Acme_123456"}'
expect_code "acme / admin 使用原密码登录恢复实例成功" 200 0
ACME_RESTORE_TOKEN=$(jget 'd.get("data").get("token")')
expect "acme 登录返回非空令牌" "$([ -n "$ACME_RESTORE_TOKEN" ] && echo yes || echo no)" "yes"

# ---------- [7/7] 只停止本脚本启动的两个进程 ----------
echo
echo "[7/7] 清理本脚本启动的服务"
stop_server
if [ -n "$ORIGINAL_PID" ]; then
  kill "$ORIGINAL_PID" 2>/dev/null || true
  wait "$ORIGINAL_PID" 2>/dev/null || true
  ORIGINAL_PID=""
fi
expect "恢复实例已停止" "$([ -z "$SERVER_PID" ] && echo yes || echo no)" "yes"
expect "原实例已停止" "$([ -z "$ORIGINAL_PID" ] && echo yes || echo no)" "yes"

echo
echo "汇总"
report_finish
