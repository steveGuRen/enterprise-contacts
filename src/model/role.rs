use crate::error::AppError;
use rusqlite::{Connection, OptionalExtension, params};

/// 校验权限码：不能为空、不能重复，并且必须已经存在于 permission 表。
/// 返回按字典序排序后的权限码，数据库和响应中的顺序因此保持稳定。
pub fn normalize_permission_codes(
    conn: &Connection,
    codes: &[String],
) -> Result<Vec<String>, AppError> {
    let mut normalized = Vec::with_capacity(codes.len());
    for code in codes {
        let code = code.trim();
        if code.is_empty() {
            return Err(AppError::bad_request("权限码不能为空"));
        }
        if normalized.iter().any(|existing| existing == code) {
            return Err(AppError::bad_request(&format!("权限码 {code} 重复")));
        }
        let exists: i64 = conn.query_row(
            "SELECT count(*) FROM permission WHERE code = ?1",
            params![code],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(AppError::bad_request(&format!("权限码不存在：{code}")));
        }
        normalized.push(code.to_string());
    }
    normalized.sort();
    Ok(normalized)
}

/// 在当前租户内创建角色并写入权限码，返回角色 id。调用方负责事务和审计。
pub fn create(
    conn: &Connection,
    tenant_id: i64,
    name: &str,
    permission_codes: &[String],
) -> Result<i64, AppError> {
    let exists: i64 = conn.query_row(
        "SELECT count(*) FROM role WHERE tenant_id = ?1 AND name = ?2",
        params![tenant_id, name],
        |r| r.get(0),
    )?;
    if exists > 0 {
        return Err(AppError::conflict(&format!("角色名 {name} 已存在")));
    }

    conn.execute(
        "INSERT INTO role (tenant_id, name, builtin) VALUES (?1, ?2, 0)",
        params![tenant_id, name],
    )?;
    let role_id = conn.last_insert_rowid();
    replace_permissions(conn, role_id, permission_codes)?;
    Ok(role_id)
}

/// 用给定集合替换角色的全部权限行。创建和修改角色共用。
pub fn replace_permissions(
    conn: &Connection,
    role_id: i64,
    permission_codes: &[String],
) -> Result<(), AppError> {
    conn.execute(
        "DELETE FROM role_permission WHERE role_id = ?1",
        params![role_id],
    )?;
    for code in permission_codes {
        conn.execute(
            "INSERT INTO role_permission (role_id, code) VALUES (?1, ?2)",
            params![role_id, code],
        )?;
    }
    Ok(())
}

/// 角色基本信息。权限码由单独查询取得。
#[derive(Debug, PartialEq, Eq)]
pub struct Role {
    pub id: i64,
    pub tenant_id: i64,
    pub name: String,
    pub builtin: bool,
}

/// 按 id + 租户查找角色。其他租户的角色按不存在处理。
pub fn find(conn: &Connection, tenant_id: i64, role_id: i64) -> Result<Option<Role>, AppError> {
    let role = conn
        .query_row(
            "SELECT id, tenant_id, name, builtin FROM role WHERE id = ?1 AND tenant_id = ?2",
            params![role_id, tenant_id],
            |r| {
                Ok(Role {
                    id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    name: r.get(2)?,
                    builtin: r.get::<_, i64>(3)? == 1,
                })
            },
        )
        .optional()?;
    Ok(role)
}

/// 同租户内是否已有同名角色，exclude_id 用于修改时排除自己。
pub fn name_exists(
    conn: &Connection,
    tenant_id: i64,
    name: &str,
    exclude_id: i64,
) -> Result<bool, AppError> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM role WHERE tenant_id = ?1 AND name = ?2 AND id <> ?3",
        params![tenant_id, name, exclude_id],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// 修改角色名称。调用方负责内置角色、重名和事务检查。
pub fn update_name(
    conn: &Connection,
    tenant_id: i64,
    role_id: i64,
    name: &str,
) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE role SET name = ?3 WHERE id = ?1 AND tenant_id = ?2",
        params![role_id, tenant_id, name],
    )?;
    Ok(updated)
}

/// 删除本租户的角色。role_permission、role_grant 由外键 ON DELETE CASCADE 清理。
pub fn delete(conn: &Connection, tenant_id: i64, role_id: i64) -> Result<usize, AppError> {
    let deleted = conn.execute(
        "DELETE FROM role WHERE id = ?1 AND tenant_id = ?2",
        params![role_id, tenant_id],
    )?;
    Ok(deleted)
}

/// 列出本租户全部角色，按 id 升序，保证列表顺序稳定。
pub fn list(conn: &Connection, tenant_id: i64) -> Result<Vec<Role>, AppError> {
    let mut stmt = conn.prepare(
        "SELECT id, tenant_id, name, builtin FROM role WHERE tenant_id = ?1 ORDER BY id",
    )?;
    let roles = stmt
        .query_map(params![tenant_id], |r| {
            Ok(Role {
                id: r.get(0)?,
                tenant_id: r.get(1)?,
                name: r.get(2)?,
                builtin: r.get::<_, i64>(3)? == 1,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(roles)
}

/// 查询一个角色的权限码，按字典序排序。
pub fn permission_codes(conn: &Connection, role_id: i64) -> Result<Vec<String>, AppError> {
    let mut stmt =
        conn.prepare("SELECT code FROM role_permission WHERE role_id = ?1 ORDER BY code")?;
    let codes = stmt
        .query_map(params![role_id], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(codes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_support as ts;

    #[test]
    fn validates_sorts_and_rejects_bad_codes() {
        let mut conn = ts::fresh_db();
        ts::create_tenant(&mut conn, "acme", "ACME");
        let codes = vec!["perm:manage".to_string(), "contact:read".to_string()];
        let normalized = normalize_permission_codes(&conn, &codes).unwrap();
        assert_eq!(normalized, vec!["contact:read", "perm:manage"]);

        let err = normalize_permission_codes(&conn, &["no:such".to_string()]).unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
        let err = normalize_permission_codes(
            &conn,
            &["contact:read".to_string(), " contact:read ".to_string()],
        )
        .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[test]
    fn creates_role_with_permissions_and_allows_same_name_other_tenant() {
        let mut conn = ts::fresh_db();
        let a = ts::create_tenant(&mut conn, "a", "甲");
        let b = ts::create_tenant(&mut conn, "b", "乙");
        let codes = vec!["contact:read".to_string()];

        let role_a = create(&conn, a, "HR", &codes).unwrap();
        let role_b = create(&conn, b, "HR", &codes).unwrap();
        assert_ne!(role_a, role_b);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM role_permission WHERE role_id = ?1",
                params![role_a],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );

        let err = create(&conn, a, "HR", &codes).unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)));
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM role WHERE tenant_id = ?1",
                params![a],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            2 // super_admin + HR，重复插入没有新增
        );
    }
}
