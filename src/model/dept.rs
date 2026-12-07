use crate::error::AppError;
use rusqlite::{Connection, OptionalExtension, params};

/// 部门基本信息。树查询和部门写接口共用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dept {
    pub id: i64,
    pub tenant_id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub code: String,
    pub sort_no: i64,
    pub leader_id: Option<i64>,
    pub status: i64,
}

const SELECT_DEPT: &str =
    "SELECT id, tenant_id, parent_id, name, code, sort_no, leader_id, status FROM dept";

fn map_dept(row: &rusqlite::Row<'_>) -> rusqlite::Result<Dept> {
    Ok(Dept {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        parent_id: row.get(2)?,
        name: row.get(3)?,
        code: row.get(4)?,
        sort_no: row.get(5)?,
        leader_id: row.get(6)?,
        status: row.get(7)?,
    })
}

/// 按 id + 租户查找部门。不存在和跨租户统一按 1004 处理。
pub fn find(conn: &Connection, tenant_id: i64, dept_id: i64) -> Result<Option<Dept>, AppError> {
    let dept = conn
        .query_row(
            &format!("{SELECT_DEPT} WHERE id = ?1 AND tenant_id = ?2"),
            params![dept_id, tenant_id],
            map_dept,
        )
        .optional()?;
    Ok(dept)
}

/// 同一租户内部门编码唯一，修改时排除自己。
pub fn code_exists(
    conn: &Connection,
    tenant_id: i64,
    code: &str,
    exclude_id: i64,
) -> Result<bool, AppError> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM dept WHERE tenant_id = ?1 AND code = ?2 AND id <> ?3",
        params![tenant_id, code, exclude_id],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// 同一父部门下名称唯一，修改时排除自己。
pub fn sibling_name_exists(
    conn: &Connection,
    tenant_id: i64,
    parent_id: Option<i64>,
    name: &str,
    exclude_id: i64,
) -> Result<bool, AppError> {
    let count: i64 = match parent_id {
        Some(parent_id) => conn.query_row(
            "SELECT count(*) FROM dept
             WHERE tenant_id = ?1 AND parent_id = ?2 AND name = ?3 AND id <> ?4",
            params![tenant_id, parent_id, name, exclude_id],
            |r| r.get(0),
        )?,
        // 当前实现只允许一个 parent_id 为空的根部门；保留空父级分支供模型层复用。
        None => conn.query_row(
            "SELECT count(*) FROM dept
             WHERE tenant_id = ?1 AND parent_id IS NULL AND name = ?2 AND id <> ?3",
            params![tenant_id, name, exclude_id],
            |r| r.get(0),
        )?,
    };
    Ok(count > 0)
}

/// 在指定父部门下创建部门。调用方负责事务、权限检查和审计。
pub fn create(
    conn: &Connection,
    tenant_id: i64,
    parent_id: i64,
    name: &str,
    code: &str,
) -> Result<i64, AppError> {
    if code_exists(conn, tenant_id, code, 0)? {
        return Err(AppError::conflict(&format!("部门编码 {code} 已存在")));
    }
    if sibling_name_exists(conn, tenant_id, Some(parent_id), name, 0)? {
        return Err(AppError::conflict(&format!("同级部门名称 {name} 已存在")));
    }

    conn.execute(
        "INSERT INTO dept (tenant_id, parent_id, name, code) VALUES (?1, ?2, ?3, ?4)",
        params![tenant_id, parent_id, name, code],
    )?;
    Ok(conn.last_insert_rowid())
}

/// 负责人必须是本租户员工；是否离职不影响其作为负责人。
pub fn employee_exists(
    conn: &Connection,
    tenant_id: i64,
    employee_id: i64,
) -> Result<bool, AppError> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM employee WHERE id = ?1 AND tenant_id = ?2",
        params![employee_id, tenant_id],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// 查询用户通过 contact:read 授权可见的全部部门。
/// scope=2 的授权递归包含整棵子树，scope=1 只包含授权部门；多条授权取并集。
/// 不把不可见的祖先加入结果，租户、用户、角色归属和权限码都在 SQL 中严格限定。
pub fn visible_for_permission(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    permission_code: &str,
) -> Result<Vec<Dept>, AppError> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id) AS (
             SELECT g.dept_id
             FROM role_grant g
             JOIN role r ON r.id = g.role_id AND r.tenant_id = g.tenant_id
             JOIN role_permission rp ON rp.role_id = r.id
             JOIN dept root ON root.id = g.dept_id AND root.tenant_id = g.tenant_id
             WHERE g.tenant_id = ?1 AND g.user_id = ?2 AND rp.code = ?3 AND g.scope = 2
             UNION
             SELECT d.id
             FROM dept d JOIN subtree s ON d.parent_id = s.id
             WHERE d.tenant_id = ?1
         ), scope_one(id) AS (
             SELECT g.dept_id
             FROM role_grant g
             JOIN role r ON r.id = g.role_id AND r.tenant_id = g.tenant_id
             JOIN role_permission rp ON rp.role_id = r.id
             JOIN dept root ON root.id = g.dept_id AND root.tenant_id = g.tenant_id
             WHERE g.tenant_id = ?1 AND g.user_id = ?2 AND rp.code = ?3 AND g.scope = 1
         ), allowed(id) AS (
             SELECT id FROM subtree
             UNION
             SELECT id FROM scope_one
         )
         SELECT d.id, d.tenant_id, d.parent_id, d.name, d.code, d.sort_no,
                d.leader_id, d.status
         FROM dept d JOIN allowed a ON a.id = d.id
         WHERE d.tenant_id = ?1
         ORDER BY d.sort_no ASC, d.id ASC",
    )?;
    let rows = stmt.query_map(params![tenant_id, user_id, permission_code], map_dept)?;
    let mut departments = Vec::new();
    for row in rows {
        departments.push(row?);
    }
    Ok(departments)
}

/// 返回指定根实际子树中每个部门相对根的深度（根为 0）。
/// 仅供根查询计算深度；调用方仍需与可见集合取交集，不能据此输出不可见部门。
pub fn subtree_depths(
    conn: &Connection,
    tenant_id: i64,
    root_id: i64,
) -> Result<std::collections::HashMap<i64, i64>, AppError> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id, depth) AS (
             SELECT id, 0 FROM dept WHERE id = ?1 AND tenant_id = ?2
             UNION ALL
             SELECT d.id, s.depth + 1
             FROM dept d JOIN subtree s ON d.parent_id = s.id
             WHERE d.tenant_id = ?2
         )
         SELECT id, depth FROM subtree",
    )?;
    let rows = stmt.query_map(params![root_id, tenant_id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })?;
    let mut depths = std::collections::HashMap::new();
    for row in rows {
        let (id, depth) = row?;
        depths.insert(id, depth);
    }
    Ok(depths)
}

/// 是否还有直接下级部门。
pub fn has_children(conn: &Connection, tenant_id: i64, dept_id: i64) -> Result<bool, AppError> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM dept WHERE tenant_id = ?1 AND parent_id = ?2",
        params![tenant_id, dept_id],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// 是否有员工引用该部门。active_only=true 时只统计在职员工。
pub fn has_employees(
    conn: &Connection,
    tenant_id: i64,
    dept_id: i64,
    active_only: bool,
) -> Result<bool, AppError> {
    let active_flag = i64::from(active_only);
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM employee
         WHERE tenant_id = ?1 AND dept_id = ?2 AND (?3 = 0 OR status = 1)",
        params![tenant_id, dept_id, active_flag],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// 物理删除部门；role_grant 由外键级联清理。
/// 若仍有其他外键引用（例如历史员工），把 SQLite 外键约束冲突明确转为 1009。
pub fn delete(conn: &Connection, tenant_id: i64, dept_id: i64) -> Result<usize, AppError> {
    conn.execute(
        "DELETE FROM dept WHERE id = ?1 AND tenant_id = ?2",
        params![dept_id, tenant_id],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ref err, _)
            if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
        {
            AppError::conflict("部门仍被其他数据引用，不能删除")
        }
        other => AppError::from(other),
    })
}

/// 判断 candidate_id 是否位于 ancestor_id 的子树中（包含 ancestor_id 自身）。
/// 递归只沿当前租户的父子边向下，用于阻止把部门移动到自身或后代下面。
pub fn is_in_subtree(
    conn: &Connection,
    tenant_id: i64,
    ancestor_id: i64,
    candidate_id: i64,
) -> Result<bool, AppError> {
    let found: Option<i64> = conn
        .query_row(
            "WITH RECURSIVE subtree(id) AS (
                 SELECT id FROM dept WHERE id = ?1 AND tenant_id = ?2
                 UNION ALL
                 SELECT d.id FROM dept d JOIN subtree s ON d.parent_id = s.id
                 WHERE d.tenant_id = ?2
             )
             SELECT 1 FROM subtree WHERE id = ?3 LIMIT 1",
            params![ancestor_id, tenant_id, candidate_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// 只修改部门的直接父级和 updated_at，不级联修改后代。
pub fn update_parent(
    conn: &Connection,
    tenant_id: i64,
    dept_id: i64,
    new_parent_id: i64,
) -> Result<usize, AppError> {
    let changed = conn.execute(
        "UPDATE dept SET parent_id = ?1, updated_at = datetime('now')
         WHERE id = ?2 AND tenant_id = ?3",
        params![new_parent_id, dept_id, tenant_id],
    )?;
    Ok(changed)
}

/// 按部门对象更新基本资料，不修改 parent_id；调用方负责唯一性、负责人和权限检查。
pub fn update(conn: &Connection, dept: &Dept) -> Result<usize, AppError> {
    let changed = conn.execute(
        "UPDATE dept
         SET name = ?1, code = ?2, sort_no = ?3, leader_id = ?4, status = ?5,
             updated_at = datetime('now')
         WHERE id = ?6 AND tenant_id = ?7",
        params![
            dept.name,
            dept.code,
            dept.sort_no,
            dept.leader_id,
            dept.status,
            dept.id,
            dept.tenant_id
        ],
    )?;
    Ok(changed)
}
