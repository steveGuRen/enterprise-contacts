#!/usr/bin/env bash
# S1 节点：SQL 日志。验证：
#   1. 每条 SQL 执行完都打进日志（带耗时，target 为 sql）；
#   2. 连接池的多条连接都装了钩子（多次请求日志持续增加）；
#   3. 密码、令牌不出现在日志里（SQL 文本用 ?1 占位符，不展开参数）；
#   4. RUST_LOG=info,sql=off 时不输出 SQL 日志，其余日志不受影响。
# 截断逻辑由单元测试覆盖（cargo test 里的 sql_log::tests）。
source "$(dirname "$0")/lib.sh"

report_init s1_sql_log
build_server
new_work_dir s1
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
unset RUST_LOG
start_server || exit 1
require_db

# 日志里的 ANSI 颜色码会隔断字面匹配，先剥掉再匹配
clean_log() {
  sed 's/\x1b\[[0-9;]*m//g' "$SERVER_LOG"
}

# 日志里 SQL 行的数量
sql_lines() {
  clean_log | grep -c 'INFO sql:' || true
}

# grep_count <grep 参数> <模式>：剥掉 ANSI 后匹配的行数，如 grep_count -F "密码"
grep_count() {
  clean_log | grep -c "$@" || true
}

# ---------- 1. 启动即有 SQL 日志（建表、种子数据走连接池连接） ----------
expect "启动即有 SQL 日志（建表/种子数据）" "$(grep_count 'INFO sql:' | awk '{print ($1>0)?1:0}')" "1"
expect "SQL 行带耗时（含「微秒」）" "$(grep_count 'INFO sql:.*微秒' | awk '{print ($1>0)?1:0}')" "1"

# ---------- 2. 登录：语句逐条出现在日志里 ----------
BEFORE=$(sql_lines)
http POST /api/v1/auth/login '' "{\"tenant\": \"default\", \"username\": \"admin\", \"password\": \"$TEST_ADMIN_PW\"}"
expect_code "登录成功" 200 0
TOKEN=$(jget 'd.get("data").get("token")')
AFTER=$(sql_lines)
expect "登录后 SQL 日志增加（≥4 条语句）" "$([ $((AFTER - BEFORE)) -ge 4 ] && echo 1 || echo 0)" "1"
expect "日志里有查账号的 SELECT" "$(grep_count 'INFO sql:.*SELECT' | awk '{print ($1>0)?1:0}')" "1"
expect "日志里有写令牌的 INSERT INTO token" "$(grep_count 'INFO sql:.*INSERT INTO token' | awk '{print ($1>0)?1:0}')" "1"
expect "日志里有更新账号的 UPDATE user" "$(grep_count 'INFO sql:.*UPDATE user' | awk '{print ($1>0)?1:0}')" "1"

# ---------- 3. 连接池的多条连接都装了钩子 ----------
# 连续 3 次登录，每次至少 4 条语句；r2d2 池默认建满连接，请求会落在不同连接上
BEFORE=$(sql_lines)
for i in 1 2 3; do
  http POST /api/v1/auth/login '' "{\"tenant\": \"default\", \"username\": \"admin\", \"password\": \"$TEST_ADMIN_PW\"}"
  expect_code "第 $i 次登录成功" 200 0
done
AFTER=$(sql_lines)
expect "连续 3 次登录后日志再增加（≥12 条语句）" "$([ $((AFTER - BEFORE)) -ge 12 ] && echo 1 || echo 0)" "1"

# ---------- 4. 参数不泄漏 ----------
expect "管理员密码明文不在日志里" "$(grep_count -F "$TEST_ADMIN_PW" | awk '{print ($1==0)?1:0}')" "1"
TOKEN_LINES=$(clean_log | grep -F "$TOKEN" | head -2)
expect "令牌长度是 64" "$([ ${#TOKEN} -eq 64 ] && echo 1 || echo 0)" "1"
expect "令牌不在日志里" "$([ -z "$TOKEN_LINES" ] && echo 1 || echo 0)" "1"
[ -n "$TOKEN_LINES" ] && echo "令牌出现在日志的行：$TOKEN_LINES" | tee -a "$REPORT"
expect "SQL 文本用 ? 占位符（不展开参数）" "$(grep_count -E 'INFO sql:.*\?[0-9]' | awk '{print ($1>0)?1:0}')" "1"

# ---------- 5. 关闭开关：RUST_LOG=info,sql=off ----------
stop_server
RUST_LOG="info,sql=off" start_server || exit 1
http POST /api/v1/auth/login '' "{\"tenant\": \"default\", \"username\": \"admin\", \"password\": \"$TEST_ADMIN_PW\"}"
expect_code "sql=off 时登录仍正常" 200 0
expect "sql=off 时没有 SQL 日志" "$(grep_count 'INFO sql:' | awk '{print ($1==0)?1:0}')" "1"
expect "sql=off 时其余日志仍在（启动有 INFO 行）" "$(grep_count 'INFO' | awk '{print ($1>0)?1:0}')" "1"

report_finish
