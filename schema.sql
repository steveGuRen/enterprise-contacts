-- 企业通讯录服务建表语句
-- 约定：主键用 INTEGER PRIMARY KEY；时间用 ISO 文本；状态用整数
-- 除了 tenant、permission、token、role_permission，每张表都有 tenant_id

-- 租户（企业）
CREATE TABLE IF NOT EXISTS tenant (
  id         INTEGER PRIMARY KEY,
  code       TEXT NOT NULL UNIQUE,            -- 登录时用它指定企业
  name       TEXT NOT NULL,
  status     INTEGER NOT NULL DEFAULT 1,      -- 1 启用，0 停用
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 部门
CREATE TABLE IF NOT EXISTS dept (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenant(id),
  parent_id  INTEGER REFERENCES dept(id),     -- 为空表示租户的根部门
  name       TEXT NOT NULL,
  code       TEXT NOT NULL,
  sort_no    INTEGER NOT NULL DEFAULT 0,
  leader_id  INTEGER,                         -- employee.id，可空
  status     INTEGER NOT NULL DEFAULT 1,      -- 1 启用，0 停用
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (tenant_id, code),
  UNIQUE (tenant_id, parent_id, name)
);
CREATE INDEX IF NOT EXISTS idx_dept_parent ON dept(parent_id);

-- 登录账号
CREATE TABLE IF NOT EXISTS user (
  id            INTEGER PRIMARY KEY,
  tenant_id     INTEGER NOT NULL REFERENCES tenant(id),
  username      TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  employee_id   INTEGER,                      -- 可关联到员工
  status        INTEGER NOT NULL DEFAULT 1,   -- 1 启用，0 停用
  failed_count  INTEGER NOT NULL DEFAULT 0,   -- 连续登录失败次数
  locked_until  TEXT,
  last_login_at TEXT,
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (tenant_id, username)
);

-- 员工
CREATE TABLE IF NOT EXISTS employee (
  id           INTEGER PRIMARY KEY,
  tenant_id    INTEGER NOT NULL REFERENCES tenant(id),
  emp_no       TEXT NOT NULL,
  name         TEXT NOT NULL,
  pinyin_full  TEXT NOT NULL DEFAULT '',
  pinyin_abbr  TEXT NOT NULL DEFAULT '',
  mobile       TEXT NOT NULL DEFAULT '',
  email        TEXT NOT NULL DEFAULT '',
  title        TEXT NOT NULL DEFAULT '',
  dept_id      INTEGER NOT NULL REFERENCES dept(id),
  status       INTEGER NOT NULL DEFAULT 1,    -- 1 在职，0 离职
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at   TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (tenant_id, emp_no)
);
CREATE INDEX IF NOT EXISTS idx_employee_dept ON employee(dept_id);
CREATE INDEX IF NOT EXISTS idx_employee_name ON employee(name);
CREATE INDEX IF NOT EXISTS idx_employee_pinyin ON employee(pinyin_full);

-- 权限码（所有租户共用，由程序启动时写入，不提供增删接口）
CREATE TABLE IF NOT EXISTS permission (
  code        TEXT PRIMARY KEY,               -- 如 contact:read
  name        TEXT NOT NULL
);

-- 角色（每个租户各有一个内置的 super_admin）
CREATE TABLE IF NOT EXISTS role (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenant(id),
  name       TEXT NOT NULL,
  builtin    INTEGER NOT NULL DEFAULT 0,      -- 1 内置，不可删、不可改权限
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS role_permission (
  role_id INTEGER NOT NULL REFERENCES role(id) ON DELETE CASCADE,
  code    TEXT NOT NULL REFERENCES permission(code),
  PRIMARY KEY (role_id, code)
);

-- 授权：把角色授予用户，并限定生效的组织范围
CREATE TABLE IF NOT EXISTS role_grant (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenant(id),
  user_id    INTEGER NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  role_id    INTEGER NOT NULL REFERENCES role(id) ON DELETE CASCADE,
  dept_id    INTEGER NOT NULL REFERENCES dept(id) ON DELETE CASCADE,
  scope      INTEGER NOT NULL,                -- 1 仅本部门，2 含子树
  created_by INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_grant_user ON role_grant(tenant_id, user_id);

-- 登录令牌（租户通过 user.tenant_id 得到）
CREATE TABLE IF NOT EXISTS token (
  token      TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_token_user ON token(user_id);

-- 审计日志（只追加）
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL,
  user_id    INTEGER,
  action     TEXT NOT NULL,                   -- 如 dept.create
  target     TEXT,                            -- 对象类型与 ID
  detail     TEXT,                            -- JSON
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(tenant_id, created_at);
