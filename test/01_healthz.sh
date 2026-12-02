#!/usr/bin/env bash
# 节点 1：GET /healthz
# 验证：返回 200 和 code=0；公开接口，不带令牌也能访问；请求前后数据库内容完全不变。
# 它是存活检查，不做标准检查里的 1（未登录）、3（无权限）、4（跨租户）、5（参数非法）。
source "$(dirname "$0")/lib.sh"

build_server
report_init 01_healthz

new_work_dir n01
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

# ---------- [1/4] 正常请求 ----------
echo
echo "[1/4] GET /healthz"
BEFORE_COUNTS="$(db_snapshot)"
BEFORE_DIGEST="$(db_digest)"
http GET /healthz
expect_code "GET /healthz" 200 0
expect "msg 为 ok" "$(jget 'd.get("msg")')" "ok"
expect "data 为 {status: healthy}" "$(jget 'json.dumps(d.get("data"), sort_keys=True)')" '{"status": "healthy"}'
expect "响应体只有 code、msg、data 三个字段" "$(jget 'sorted(d.keys())')" "['code', 'data', 'msg']"

# ---------- [2/4] 数据库不变 ----------
echo
echo "[2/4] 请求数据库内容不变"
http GET /healthz
expect_code "再次 GET /healthz" 200 0
expect "请求前后各表行数不变" "$(db_snapshot)" "$BEFORE_COUNTS"
expect "请求前后全部表的内容摘要不变" "$(db_digest)" "$BEFORE_DIGEST"
expect "没有写入审计日志" "$(db_count audit_log)" "0"
expect "没有写入令牌" "$(db_count token)" "0"

# ---------- [3/4] 公开接口 ----------
echo
echo "[3/4] 不带令牌、带无效令牌都能访问"
http GET /healthz ""
expect_code "不带令牌" 200 0
http GET /healthz "not-a-real-token"
expect_code "带无效令牌" 200 0
ok_n=0
for i in $(seq 1 20); do
  http GET /healthz
  [ "$HTTP_CODE" = "200" ] && [ "$(jget 'd.get("code")')" = "0" ] && ok_n=$((ok_n + 1))
done
expect "连续请求 20 次全部成功" "$ok_n" "20"
expect "20 次请求后数据库内容摘要不变" "$(db_digest)" "$BEFORE_DIGEST"

# ---------- [4/4] 边界 ----------
echo
echo "[4/4] 边界情况"
http POST /healthz
expect "POST /healthz 不被支持（HTTP 状态码）" "$HTTP_CODE" "405"
expect "POST 之后数据库内容摘要不变" "$(db_digest)" "$BEFORE_DIGEST"
http GET /api/v1/healthz
expect_code "带 /api/v1 前缀的路径不是本接口" 404 1004
http GET /api/v1/nothing
expect_code "其他未登记路径仍然返回统一格式" 404 1004
stop_server
expect "停止服务后数据库内容摘要不变" "$(db_digest)" "$BEFORE_DIGEST"

# ---------- 汇总 ----------
echo
echo "汇总"
report_finish
