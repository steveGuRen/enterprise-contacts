#!/usr/bin/env bash
# 公共测试函数。各节点脚本用 source "$(dirname "$0")/lib.sh" 引入。
# 依赖：curl、python3（只用来解析 JSON）。
# 读库用仓库自带的 target/debug/dbquery（cargo build 时一起编译），不依赖系统里的 sqlite3 命令。

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 兼容 git worktree 共用 target 时的并发构建：调用方可设置独立 CARGO_TARGET_DIR。
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
case "$TARGET_DIR" in
  /*) ;;
  *) TARGET_DIR="$ROOT/$TARGET_DIR" ;;
esac
BIN="$TARGET_DIR/debug/contact-server"
DBQUERY="$TARGET_DIR/debug/dbquery"
export CARGO_TARGET_DIR="$TARGET_DIR"
PORT="${PORT:-18080}"
BASE="http://127.0.0.1:$PORT"
TEST_ADMIN_PW="Admin_123456"   # 测试用的管理员密码
ALL_TABLES="tenant dept user employee permission role role_permission role_grant token audit_log"

PASS_N=0
FAIL_N=0
SERVER_PID=""
WORK_DIR=""
WORK_DIRS=()
DB_FILE=""
REPORT=""
SERVER_LOG=""

# ---------- 报告 ----------

# report_init <脚本名>：新建报告文件，并让 latest.log 指向它
report_init() {
  local stamp
  stamp="$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$ROOT/test/results"
  REPORT="$ROOT/test/results/$1-$stamp.log"
  ln -sfn "$(basename "$REPORT")" "$ROOT/test/results/latest.log"
  : > "$REPORT"
}

pass() {
  PASS_N=$((PASS_N + 1))
  echo "PASS  $1" | tee -a "$REPORT"
}

fail() {
  FAIL_N=$((FAIL_N + 1))
  echo "FAIL  $1" | tee -a "$REPORT" >&2
}

# expect "说明" "实际值" "期望值"
expect() {
  if [ "$2" = "$3" ]; then
    pass "$1"
  else
    fail "$1：期望 [$3]，实际 [$2]"
  fi
}

report_finish() {
  local summary="合计：PASS=$PASS_N FAIL=$FAIL_N"
  echo "$summary" | tee -a "$REPORT"
  echo "报告：$REPORT"
  [ "$FAIL_N" -eq 0 ]
}

# ---------- 构建与服务 ----------

build_server() {
  echo "[构建] cargo build"
  local out
  out="$(cargo build --manifest-path "$ROOT/Cargo.toml" 2>&1)"
  if [ $? -ne 0 ] || [ ! -x "$BIN" ] || [ ! -x "$DBQUERY" ]; then
    echo "构建失败："
    echo "$out" | tail -30
    exit 1
  fi
}

# new_work_dir <名称>：建临时目录，并写好指向它的配置
new_work_dir() {
  WORK_DIR="$(mktemp -d "/tmp/contact-$1-XXXXXX")"
  WORK_DIRS+=("$WORK_DIR")
  DB_FILE="$WORK_DIR/contact.db"
  cat > "$WORK_DIR/config.toml" <<EOF
host = "127.0.0.1"
port = $PORT
db_path = "$DB_FILE"
pool_size = 4
default_tenant_name = "测试企业"
EOF
}

# start_server：用当前 WORK_DIR 启动服务并等待端口可连。
# 管理员密码来自环境变量 CONTACT_ADMIN_PASSWORD，由调用方设置或取消。
start_server() {
  SERVER_LOG="$WORK_DIR/server.log"
  (exec "$BIN" --config "$WORK_DIR/config.toml" >"$SERVER_LOG" 2>&1) &
  SERVER_PID=$!
  local i
  for i in $(seq 1 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      SERVER_PID=""
      echo "服务启动进程后退出，日志："
      cat "$SERVER_LOG"
      return 1
    fi
    sleep 0.2
  done
  echo "等待服务就绪超时，日志："
  cat "$SERVER_LOG"
  stop_server
  return 1
}

stop_server() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID"
    wait "$SERVER_PID" 2>/dev/null
  fi
  SERVER_PID=""
}

cleanup() {
  stop_server
  local d
  for d in "${WORK_DIRS[@]}"; do
    case "$d" in
      /tmp/contact-*) rm -rf "$d" ;;
    esac
  done
}
trap cleanup EXIT

# ---------- 请求 ----------

# http <方法> <路径> [令牌] [JSON 请求体]
# 结果写入两个全局变量：HTTP_CODE（HTTP 状态码）、RESP（响应体）
http() {
  local method=$1 path=$2 token=${3:-} body=${4:-}
  local args=(-s -m 15 --noproxy '*' -o "$WORK_DIR/resp.json" -w '%{http_code}' -X "$method" "$BASE$path")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' -d "$body")
  HTTP_CODE=$(curl "${args[@]}") || HTTP_CODE=000
  RESP=$(cat "$WORK_DIR/resp.json" 2>/dev/null)
}

# http_raw <方法> <路径> <令牌> <十六进制字节>
# 用项目已依赖的 python3 把十六进制转成原始请求体，不额外要求 xxd。
http_raw() {
  local method=$1 path=$2 token=${3:-} hex=$4
  local args=(-s -m 15 --noproxy '*' -o "$WORK_DIR/resp.json" -w '%{http_code}'
              -X "$method" "$BASE$path" -H 'Content-Type: application/json'
              --data-binary "@-")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  HTTP_CODE=$(python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$hex" \
    | curl "${args[@]}") || HTTP_CODE=000
  RESP=$(cat "$WORK_DIR/resp.json" 2>/dev/null)
}

# http_csv <方法> <路径> <令牌> <CSV 文件>
# 以 text/csv 发送原始文件字节，响应仍写入 resp.json / RESP。
http_csv() {
  local method=$1 path=$2 token=${3:-} file=$4
  local args=(-s -m 120 --noproxy '*' -o "$WORK_DIR/resp.json" -w '%{http_code}'
              -X "$method" "$BASE$path" -H 'Content-Type: text/csv'
              --data-binary "@$file")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  HTTP_CODE=$(curl "${args[@]}") || HTTP_CODE=000
  RESP=$(cat "$WORK_DIR/resp.json" 2>/dev/null)
}

# http_download <路径> <令牌> <输出文件>：保存原始响应体，响应头存入 WORK_DIR/headers。
http_download() {
  local path=$1 token=${2:-} out=$3
  local args=(-s -m 120 --noproxy '*' -D "$WORK_DIR/headers.txt" -o "$out"
              -w '%{http_code}' "$BASE$path")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  HTTP_CODE=$(curl "${args[@]}") || HTTP_CODE=000
  RESP=$(cat "$out" 2>/dev/null)
}

# jget <python 表达式>：从最近一次响应 RESP 里取值，表达式中 d 表示响应 JSON
jget() {
  python3 -c '
import json, sys
try:
    d = json.loads(sys.argv[2])
    print(eval(sys.argv[1]))
except Exception:
    print("")
' "$1" "$RESP"
}

# expect_code "说明" <HTTP 状态码> <业务码>：检查最近一次响应
expect_code() {
  expect "$1（HTTP 状态码）" "$HTTP_CODE" "$2"
  expect "$1（业务码）" "$(jget 'd.get("code")')" "$3"
}

# ---------- 查库 ----------

# db "<SQL>"：对测试库执行查询，每行输出一行，列之间用 | 分隔，空值输出 NULL
db() {
  "$DBQUERY" "$DB_FILE" "$1"
}

# require_db：检查读库工具能读到当前测试库。必须在脚本顶层调用，失败时直接退出脚本，
# 避免读库失败后输出为空、被误判成「前后一致」。
require_db() {
  [ -x "$DBQUERY" ] || { echo "找不到读库工具 $DBQUERY"; exit 1; }
  db "SELECT count(*) FROM sqlite_master WHERE type='table'" > /dev/null || {
    echo "读库工具无法读取 $DB_FILE"
    exit 1
  }
}

# db_count <表名>
db_count() {
  db "SELECT count(*) FROM $1"
}

# db_snapshot：输出全部表的行数，用于比较请求前后数据有没有变化
db_snapshot() {
  local t
  for t in $ALL_TABLES; do
    echo "$t=$(db_count "$t")"
  done
}

# db_digest：全部表全部行的内容摘要。比 db_snapshot 更严格：行内字段被修改（行数不变）也能发现。
# 用法：BEFORE=$(db_digest); ...; expect "数据不变" "$(db_digest)" "$BEFORE"
db_digest() {
  local t
  for t in $ALL_TABLES; do
    echo "== $t"
    db "SELECT * FROM $t ORDER BY 1, 2"
  done | md5sum | cut -d' ' -f1
}

# db_exec "<SQL>"：对测试库执行一条写语句（INSERT、UPDATE、DELETE），用来直接准备测试数据
db_exec() {
  db "$1"
}

# new_token <user_id>：直接往 token 表写入一个测试令牌（有效期 1 天），并输出令牌。
# 登录接口是节点 3 实现的。节点 2 的脚本早于它，所以用这个函数拿令牌；之后的脚本应直接调用登录接口。
new_token() {
  local token
  token="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  db_exec "INSERT INTO token (token, user_id, expires_at) VALUES ('$token', $1, datetime('now', '+1 day'))"
  echo "$token"
}
