use crate::error::AppError;
use crate::model::PERMISSIONS;
use rusqlite::{Connection, TransactionBehavior, params};

/// 创建一个完整的租户：租户行、根部门、super_admin 角色（含全部权限码）、管理员账号 admin。
/// 四步在同一个事务里完成，任何一步失败都不会留下部分数据。
///
/// 返回新租户的 id。admin_password_hash 是已经算好的密码哈希。
pub fn create_tenant(
    conn: &mut Connection,
    code: &str,
    name: &str,
    admin_password_hash: &str,
) -> Result<i64, AppError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let exists: i64 = tx.query_row(
        "SELECT count(*) FROM tenant WHERE code = ?1",
        params![code],
        |r| r.get(0),
    )?;
    if exists > 0 {
        return Err(AppError::conflict(&format!("租户编码 {code} 已存在")));
    }

    tx.execute(
        "INSERT INTO tenant (code, name) VALUES (?1, ?2)",
        params![code, name],
    )?;
    let tenant_id = tx.last_insert_rowid();

    tx.execute(
        "INSERT INTO dept (tenant_id, parent_id, name, code) VALUES (?1, NULL, ?2, 'root')",
        params![tenant_id, name],
    )?;

    tx.execute(
        "INSERT INTO role (tenant_id, name, builtin) VALUES (?1, 'super_admin', 1)",
        params![tenant_id],
    )?;
    let role_id = tx.last_insert_rowid();
    for (perm_code, _) in PERMISSIONS.iter() {
        tx.execute(
            "INSERT INTO role_permission (role_id, code) VALUES (?1, ?2)",
            params![role_id, perm_code],
        )?;
    }

    tx.execute(
        "INSERT INTO user (tenant_id, username, password_hash) VALUES (?1, 'admin', ?2)",
        params![tenant_id, admin_password_hash],
    )?;

    tx.commit()?;
    Ok(tenant_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SCHEMA;

    /// 建一个带好权限码的内存库
    fn fresh_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        for (code, name) in PERMISSIONS.iter() {
            conn.execute(
                "INSERT INTO permission (code, name) VALUES (?1, ?2)",
                params![code, name],
            )
            .unwrap();
        }
        conn
    }

    fn count(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn creates_tenant_with_root_role_and_admin() {
        let mut conn = fresh_db();
        let id = create_tenant(&mut conn, "acme", "ACME 公司", "$argon2$hash").unwrap();

        assert_eq!(id, 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 1);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM dept WHERE tenant_id = 1 AND parent_id IS NULL AND name = 'ACME 公司'"
            ),
            1
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM role WHERE tenant_id = 1 AND name = 'super_admin' AND builtin = 1"
            ),
            1
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM role_permission"), 6);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM user WHERE tenant_id = 1 AND username = 'admin' AND password_hash = '$argon2$hash'"
            ),
            1
        );
    }

    #[test]
    fn two_tenants_are_independent() {
        let mut conn = fresh_db();
        create_tenant(&mut conn, "a", "甲公司", "h1").unwrap();
        create_tenant(&mut conn, "b", "乙公司", "h2").unwrap();

        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM dept"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM role"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM role_permission"), 12);
        assert_eq!(count(&conn, "SELECT count(*) FROM user"), 2);
    }

    #[test]
    fn duplicate_code_is_rejected_and_writes_nothing() {
        let mut conn = fresh_db();
        create_tenant(&mut conn, "a", "甲公司", "h1").unwrap();

        let err = create_tenant(&mut conn, "a", "另一个甲", "h2").unwrap_err();
        assert!(
            matches!(err, AppError::Conflict(_)),
            "应返回冲突错误：{err:?}"
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM user"), 1);
    }
}
