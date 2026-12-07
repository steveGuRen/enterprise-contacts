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
