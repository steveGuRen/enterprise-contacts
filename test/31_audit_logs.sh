#!/usr/bin/env bash
# 节点 31：GET /api/v1/audit/logs
# 验证：当前租户隔离、user_id/action/时间组合筛选、闭区间边界、分页 total、
# 响应字段和顺序与 dbquery 完全一致；根部门 perm:manage、1001/1003/1004/1000；
# 非法 query 在鉴权后解析；GET 只读且日志不含密码或令牌。
export PORT=18131
source "$(dirname "$0")/lib.sh"

build_server
report_init 31_audit_logs

new_work_dir n31
export CONTACT_ADMIN_PASSWORD="$TEST_ADMIN_PW"
start_server; expect "服务启动并监听 $PORT" "$?" "0"
require_db

URL=/api/v1/audit/logs
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ROLES_URL=/api/v1/roles
ACME_PW="Acme_123456"
NOBODY_PW="Nobody_123456"
PLAIN_PW="Plain_123456"

login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# add_log <id> <tenant> <user_id|NULL> <action> <target|NULL> <detail|NULL> <created_at>
add_log() {
  local target_sql detail_sql
  if [ "$5" = NULL ]; then
    target_sql=NULL
  else
    target_sql="'${5//\'/\'\'}'"
  fi
  if [ "$6" = NULL ]; then
    detail_sql=NULL
  else
    detail_sql="'${6//\'/\'\'}'"
  fi
  db_exec "INSERT INTO audit_log
    (id, tenant_id, user_id, action, target, detail, created_at)
    VALUES ($1, $2, $3, '$4', $target_sql, $detail_sql, '$7')"
}

# expected_items：把 dbquery 的竖线输出转换成与接口相同的 JSON 数组。
expected_items() {
  LOG_DUMP="$1" python3 - <<'PY'
import json, os
items = []
for line in os.environ["LOG_DUMP"].splitlines():
    if not line:
        continue
    prefix, created_at = line.rsplit("|", 1)
    log_id, user_id, action, target, detail = prefix.split("|", 4)
    items.append({
        "id": int(log_id),
        "user_id": None if user_id == "NULL" else int(user_id),
        "action": action,
        "target": None if target == "NULL" else target,
        "detail": None if detail == "NULL" else detail,
        "created_at": created_at,
    })
print(json.dumps(items, sort_keys=True, ensure_ascii=False))
PY
}

# check_db <说明> <query（不含 ?）> <SQL WHERE> [page] [page_size] [token]
check_db() {
  local label=$1 query=$2 where=$3 page=${4:-1} size=${5:-20} token=${6:-$ADMIN_TOKEN}
  local offset=$(( (page - 1) * size ))
  http GET "$URL?$query" "$token"
  expect_code "$label" 200 0

  local total dump expected actual
  total=$(db "SELECT count(*) FROM audit_log WHERE $where")
  dump=$(db "SELECT id,user_id,action,target,detail,created_at
             FROM audit_log WHERE $where
             ORDER BY id DESC LIMIT $size OFFSET $offset")
  expected=$(expected_items "$dump")
  actual=$(jget 'json.dumps(d.get("data",{}).get("items"), sort_keys=True, ensure_ascii=False)')
  expect "$label：items 与查库结果逐字段一致（id 倒序、分页正确）" "$actual" "$expected"
  expect "$label：total 为筛选后、分页前总数" "$(jget 'd["data"]["total"]')" "$total"
  expect "$label：返回请求的 page/page_size" \
    "$(jget 'str(d["data"]["page"])+"|"+str(d["data"]["page_size"])')" "$page|$size"
}

echo
echo "[1/8] 准备两个租户、无权限账号和仅 audit:read 账号"
SETUP_TOKEN=$(new_token 1)
http POST "$TENANTS_URL" "$SETUP_TOKEN" \
  "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
expect_code "创建 acme" 200 0
login default admin "$TEST_ADMIN_PW"
ADMIN_TOKEN=$LOGIN_TOKEN
ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
login acme admin "$ACME_PW"
ACME_TOKEN=$LOGIN_TOKEN
ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")

http POST "$USERS_URL" "$ADMIN_TOKEN" \
  "{\"username\":\"nobody\",\"password\":\"$NOBODY_PW\"}"
expect_code "创建 audit:read 账号 nobody" 200 0
NOBODY_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='nobody'")
login default nobody "$NOBODY_PW"
NOBODY_TOKEN=$LOGIN_TOKEN

http POST "$USERS_URL" "$ADMIN_TOKEN" \
  "{\"username\":\"plain\",\"password\":\"$PLAIN_PW\"}"
expect_code "创建完全无授权账号 plain" 200 0
PLAIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='plain'")
login default plain "$PLAIN_PW"
PLAIN_TOKEN=$LOGIN_TOKEN

http POST "$ROLES_URL" "$ADMIN_TOKEN" \
  '{"name":"Auditor","permission_codes":["audit:read"]}'
expect_code "创建只有 audit:read 的角色" 200 0
AUDITOR_ROLE_ID=$(jget 'd["data"]["id"]')
db_exec "INSERT INTO role_grant
  (tenant_id,user_id,role_id,dept_id,scope,created_by)
  VALUES (1,$NOBODY_ID,$AUDITOR_ROLE_ID,$ROOT_ID,2,$ADMIN_ID)"

echo
echo "[2/8] 清空准备期审计并插入固定时间数据"
db_exec "DELETE FROM audit_log"
T1=1
T2=2
# default：24 条，含跨日边界、空操作人、空 target/detail 和 JSON 文本。
add_log 101 $T1 "$ADMIN_ID" auth.login "user:$ADMIN_ID" '{"name":"admin"}' "2025-12-31 23:59:59"
add_log 102 $T1 "$ADMIN_ID" user.create "user:10" '{"username":"u10"}' "2026-01-01 00:00:00"
add_log 103 $T1 "$NOBODY_ID" user.update "user:10" '{"changes":["disabled"],"note":"a|b"}' "2026-01-01 09:15:00"
add_log 104 $T1 "$ADMIN_ID" role.create "role:8" '{"name":"R8"}' "2026-01-01 23:59:59"
add_log 105 $T1 NULL system.task NULL NULL "2026-01-02 00:00:00"
add_log 106 $T1 "$ADMIN_ID" user.create "user:11" '{"username":"u11"}' "2026-01-02 10:00:00"
add_log 107 $T1 "$NOBODY_ID" role.update "role:8" '{"name":"R8"}' "2026-01-02 12:30:00"
add_log 108 $T1 "$ADMIN_ID" user.update "user:11" '{"changes":["enabled"]}' "2026-01-02 23:59:59"
add_log 109 $T1 "$ADMIN_ID" auth.logout "user:$ADMIN_ID" '{}' "2026-01-03 00:00:00"
for n in $(seq 110 124); do
  if [ $((n % 2)) -eq 0 ]; then action=role.create; else action=user.update; fi
  second=$(printf '%02d' $((n - 109)))
  add_log "$n" $T1 "$PLAIN_ID" "$action" "object:$n" "{\"n\":$n}" "2026-01-04 12:00:$second"
done
# acme：4 条，故意使用与 default 相同的 action 和时间，验证不会串租户。
add_log 201 $T2 "$ACME_ADMIN_ID" auth.login "user:$ACME_ADMIN_ID" '{"name":"admin"}' "2026-01-01 00:00:00"
add_log 202 $T2 "$ACME_ADMIN_ID" user.create "user:20" '{"username":"a20"}' "2026-01-01 09:00:00"
add_log 203 $T2 "$ACME_ADMIN_ID" user.update "user:20" '{"changes":["disabled"]}' "2026-01-02 00:00:00"
add_log 204 $T2 "$ACME_ADMIN_ID" role.create "role:20" '{"name":"AcmeR"}' "2026-01-03 00:00:00"
expect "default 固定审计 24 条" "$(db "SELECT count(*) FROM audit_log WHERE tenant_id=1")" "24"
expect "acme 固定审计 4 条" "$(db "SELECT count(*) FROM audit_log WHERE tenant_id=2")" "4"

echo
echo "[3/8] 未登录、无权限及鉴权先于 query 解析"
READ_BEFORE=$(db_digest)
http GET "$URL?page=%FF"
expect_code "无令牌 + 非法 UTF-8 query：仍为 1001" 401 1001
http GET "$URL?page=0" "no-such-token"
expect_code "坏令牌 + 非法分页：仍为 1001" 401 1001
http GET "$URL?page=%FF" "$PLAIN_TOKEN"
expect_code "完全无权限 + 非法 UTF-8 query：仍为 1003" 403 1003
http GET "$URL?page=0" "$NOBODY_TOKEN"
expect_code "只有 audit:read、没有 perm:manage：1003" 403 1003

echo
echo "[4/8] 默认排序、字段和分页"
check_db "default 无筛选默认第一页" "" "tenant_id=$T1" 1 20
expect "data 只有 items/total/page/page_size" \
  "$(jget 'sorted(d["data"].keys())')" "['items', 'page', 'page_size', 'total']"
expect "每条只有约定字段，不返回 tenant_id 等内部字段" \
  "$(jget 'sorted(d["data"]["items"][0].keys())')" \
  "['action', 'created_at', 'detail', 'id', 'target', 'user_id']"
expect "detail 保持 JSON 文本（字符串），不是解析后的对象" \
  "$(jget 'isinstance(d["data"]["items"][0]["detail"], str)')" "True"
expect "空 user_id/target/detail 返回 null 而不是字符串 NULL" \
  "$(jget '[x for x in d["data"]["items"] if x["id"]==105][0]')" \
  "{'action': 'system.task', 'created_at': '2026-01-02 00:00:00', 'detail': None, 'id': 105, 'target': None, 'user_id': None}"

check_db "默认第二页" "page=2" "tenant_id=$T1" 2 20
check_db "page_size=100 返回全部" "page=1&page_size=100" "tenant_id=$T1" 1 100
check_db "第三页每页 10 条" "page=3&page_size=10" "tenant_id=$T1" 3 10
check_db "超过最后一页 items 为空但 total 不变" "page=4&page_size=10" "tenant_id=$T1" 4 10

echo
echo "[5/8] 操作人、动作与组合筛选"
check_db "按操作人筛选" "user_id=$ADMIN_ID" "tenant_id=$T1 AND user_id=$ADMIN_ID"
check_db "按动作精确筛选" "action=user.create" "tenant_id=$T1 AND action='user.create'"
check_db "action 首尾空格 trim 后精确匹配" "action=%20user.create%20" \
  "tenant_id=$T1 AND action='user.create'"
check_db "user_id+action+时间组合 AND" \
  "user_id=$ADMIN_ID&action=user.update&start_time=2026-01-01&end_time=2026-01-02" \
  "tenant_id=$T1 AND user_id=$ADMIN_ID AND action='user.update' AND created_at>='2026-01-01 00:00:00' AND created_at<='2026-01-02 23:59:59'"
check_db "nobody 的 role.update" "user_id=$NOBODY_ID&action=role.update" \
  "tenant_id=$T1 AND user_id=$NOBODY_ID AND action='role.update'" 1 20
check_db "组合筛选后分页 total 正确" \
  "action=user.update&page=1&page_size=3" \
  "tenant_id=$T1 AND action='user.update'" 1 3
check_db "组合筛选第二页" \
  "action=user.update&page=2&page_size=3" \
  "tenant_id=$T1 AND action='user.update'" 2 3

echo
echo "[6/8] 时间边界、别名和租户隔离"
check_db "start_time 日期展开为当天 00:00:00" "start_time=2026-01-01" \
  "tenant_id=$T1 AND created_at>='2026-01-01 00:00:00'"
check_db "end_time 日期展开为当天 23:59:59" "end_time=2026-01-01" \
  "tenant_id=$T1 AND created_at<='2026-01-01 23:59:59'"
check_db "显式时间闭区间包含两端" \
  "start_time=2026-01-02%2000:00:00&end_time=2026-01-02%2023:59:59" \
  "tenant_id=$T1 AND created_at>='2026-01-02 00:00:00' AND created_at<='2026-01-02 23:59:59'"
check_db "起止为同一秒时仍包含该记录" \
  "start_time=2026-01-02%2000:00:00&end_time=2026-01-02%2000:00:00" \
  "tenant_id=$T1 AND created_at>='2026-01-02 00:00:00' AND created_at<='2026-01-02 00:00:00'"
check_db "T 分隔符与空格等价，+ 解码为空格" \
  "start_time=2026-01-02T00:00:00&end_time=2026-01-02+12:30:00" \
  "tenant_id=$T1 AND created_at>='2026-01-02 00:00:00' AND created_at<='2026-01-02 12:30:00'"
check_db "兼容文档 from/to 日期别名" "from=2026-01-01&to=2026-01-01" \
  "tenant_id=$T1 AND created_at>='2026-01-01 00:00:00' AND created_at<='2026-01-01 23:59:59'"
check_db "伪造 tenant_id=2 被忽略，仍查 default" "tenant_id=2" "tenant_id=$T1"
check_db "acme 管理员只能查 acme" "page_size=100" "tenant_id=$T2" 1 100 "$ACME_TOKEN"
http GET "$URL?user_id=$ACME_ADMIN_ID" "$ADMIN_TOKEN"
expect_code "default 按 acme 用户筛选：1004，不泄露其存在性" 404 1004
http GET "$URL?user_id=999999" "$ADMIN_TOKEN"
expect_code "不存在的 user_id：1004" 404 1004

echo
echo "[7/8] 非法时间、分页和编码：统一 1000"
BAD_CASES=(
  "page=0|page=0"
  "page 为负数|page=-1"
  "page 非整数|page=abc"
  "page 溢出|page=9223372036854775808"
  "page 乘法溢出|page=9223372036854775807&page_size=100"
  "page_size=0|page_size=0"
  "page_size 超过 100|page_size=101"
  "page_size 非整数|page_size=abc"
  "user_id=0|user_id=0"
  "user_id 非整数|user_id=abc"
  "user_id 为空|user_id="
  "action 为空|action="
  "action 只有空格|action=%20%20"
  "start_time 为空|start_time="
  "语法错误优先于 user_id 归属检查|user_id=$ACME_ADMIN_ID&start_time=bad"
  "start_time 格式错误|start_time=yesterday"
  "start_time 日期不存在|start_time=2026-02-30"
  "end_time 月份非法|end_time=2026-13-01"
  "end_time 时分秒非法|end_time=2026-01-01%2024:00:00"
  "拒绝时区后缀|start_time=2026-01-01T00:00:00Z"
  "start 晚于 end|start_time=2026-01-03&end_time=2026-01-01"
  "start_time 与 from 重复|start_time=2026-01-01&from=2026-01-02"
  "end_time 与 to 重复|end_time=2026-01-01&to=2026-01-02"
  "非法 UTF-8 百分号编码|x=%FF"
  "非法百分号转义|x=%ZZ"
)
for item in "${BAD_CASES[@]}"; do
  label=${item%%|*}
  query=${item#*|}
  http GET "$URL?$query" "$ADMIN_TOKEN"
  expect_code "$label" 400 1000
done

echo
echo "[8/8] 只读性与敏感日志"
expect "全部查询和拒绝请求前后数据库摘要不变" "$(db_digest)" "$READ_BEFORE"
expect "GET 没有新增审计（仍为 default 24、acme 4）" \
  "$(db "SELECT count(*) FROM audit_log")" "28"
expect "日志不含密码或令牌" \
  "$(grep -c -F -e "$TEST_ADMIN_PW" -e "$ACME_PW" -e "$NOBODY_PW" -e "$PLAIN_PW" \
    -e "$ADMIN_TOKEN" -e "$ACME_TOKEN" -e "$NOBODY_TOKEN" -e "$PLAIN_TOKEN" \
    -e "$SETUP_TOKEN" "$SERVER_LOG")" "0"
stop_server

echo
echo "汇总"
report_finish
