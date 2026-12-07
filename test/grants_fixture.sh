#!/usr/bin/env bash
# 节点 12–16 共用的准备函数。必须先 source test/lib.sh。
# 每个节点仍使用自己的全新临时数据库，不依赖其他脚本留下的数据。

GRANTS_URL=/api/v1/grants
ME_PERMISSIONS_URL=/api/v1/me/permissions
LOGIN_URL=/api/v1/auth/login
TENANTS_URL=/api/v1/tenants
USERS_URL=/api/v1/users
ROLES_URL=/api/v1/roles
ACME_PW="Acme_123456"

# grant_login <租户编码> <用户名> <密码>：结果放在 LOGIN_TOKEN，最近响应仍是登录响应。
grant_login() {
  local body
  body=$(printf '{"tenant":"%s","username":"%s","password":"%s"}' "$1" "$2" "$3")
  http POST "$LOGIN_URL" "" "$body"
  LOGIN_TOKEN=$(jget 'd.get("data").get("token")')
}

# grant_setup：创建 acme 租户，并登录 default/acme 的 admin。
# 调用后 ADMIN_TOKEN、ACME_TOKEN、ADMIN_ID、ACME_ADMIN_ID、ROOT_ID、ACME_ROOT_ID 可用。
grant_setup() {
  SETUP_TOKEN=$(new_token 1)
  http POST "$TENANTS_URL" "$SETUP_TOKEN" \
    "{\"code\":\"acme\",\"name\":\"ACME\",\"admin_password\":\"$ACME_PW\"}"
  expect_code "创建 acme 租户" 200 0

  grant_login default admin "$TEST_ADMIN_PW"
  ADMIN_TOKEN=$LOGIN_TOKEN
  expect_code "default admin 登录" 200 0
  grant_login acme admin "$ACME_PW"
  ACME_TOKEN=$LOGIN_TOKEN
  expect_code "acme admin 登录" 200 0

  ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=1 AND username='admin'")
  ACME_ADMIN_ID=$(db "SELECT id FROM user WHERE tenant_id=2 AND username='admin'")
  ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=1 AND parent_id IS NULL")
  ACME_ROOT_ID=$(db "SELECT id FROM dept WHERE tenant_id=2 AND parent_id IS NULL")
}

# grant_create_user <token> <用户名> <密码>：结果放在 NEW_USER_ID。
grant_create_user() {
  http POST "$USERS_URL" "$1" \
    "{\"username\":\"$2\",\"password\":\"$3\"}"
  NEW_USER_ID=$(jget 'd.get("data").get("id")')
}

# grant_create_role <token> <角色名> <权限码 JSON 数组>：结果放在 NEW_ROLE_ID。
grant_create_role() {
  http POST "$ROLES_URL" "$1" \
    "{\"name\":\"$2\",\"permission_codes\":$3}"
  NEW_ROLE_ID=$(jget 'd.get("data").get("id")')
}

# grant_add_dept <tenant_id> <parent_id 或 NULL> <名称> <编码>：输出新部门 id。
# 使用 INSERT ... RETURNING，避免另开数据库连接后 last_insert_rowid 丢失。
grant_add_dept() {
  db "INSERT INTO dept (tenant_id,parent_id,name,code)
      VALUES ($1,$2,'$3','$4') RETURNING id"
}

# grant_user_id <tenant_id> <username>；grant_role_id 同理。
grant_user_id() { db "SELECT id FROM user WHERE tenant_id=$1 AND username='$2'"; }
grant_role_id() { db "SELECT id FROM role WHERE tenant_id=$1 AND name='$2'"; }

# grant_audit <action> <target>：返回租户、操作人、动作、对象和 detail。
grant_audit() {
  db "SELECT tenant_id||'|'||ifnull(user_id,'NULL')||'|'||action||'|'||target||'|'||detail
      FROM audit_log WHERE action='$1' AND target='$2' ORDER BY id DESC LIMIT 1"
}
