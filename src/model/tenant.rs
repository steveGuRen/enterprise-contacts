use crate::error::AppError;
use crate::model::PERMISSIONS;
use rusqlite::{Connection, OptionalExtension, params};

/// 创建一个完整的租户：租户行、根部门、super_admin 角色（含全部权限码）、管理员账号 admin，
/// 以及 admin 对根部门的一条授权（范围 2）。有了这条授权，admin 才能通过权限检查。
///
/// 必须在调用方开启的事务里调用，这样创建租户的几步和调用方要一起完成的操作
/// （如写审计日志）要么全部生效，要么全部不生效。
///
/// 返回新租户的 id。admin_password_hash 是已经算好的密码哈希。
pub fn create_tenant(
    tx: &Connection,
    code: &str,
    name: &str,
    admin_password_hash: &str,
) -> Result<i64, AppError> {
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
    let root_dept_id = tx.last_insert_rowid();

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
    let admin_id = tx.last_insert_rowid();

    // 租户由系统创建，没有其他操作人，created_by 记 admin 自己
    tx.execute(
        "INSERT INTO role_grant (tenant_id, user_id, role_id, dept_id, scope, created_by)
         VALUES (?1, ?2, ?3, ?4, 2, ?2)",
        params![tenant_id, admin_id, role_id, root_dept_id],
    )?;

    Ok(tenant_id)
}

/// 租户编码。租户不存在时返回 None。
pub fn get_code(tx: &Connection, tenant_id: i64) -> Result<Option<String>, AppError> {
    let code: Option<String> = tx
        .query_row(
            "SELECT code FROM tenant WHERE id = ?1",
            params![tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(code)
}

/// 租户的根部门 id。每个租户创建时都会带一个根部门。
pub fn root_dept_id(tx: &Connection, tenant_id: i64) -> Result<i64, AppError> {
    let id: Option<i64> = tx
        .query_row(
            "SELECT id FROM dept WHERE tenant_id = ?1 AND parent_id IS NULL",
            params![tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    id.ok_or_else(|| AppError::internal(format!("租户 {tenant_id} 没有根部门，数据可能已损坏")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_support as ts;

    fn count(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn creates_tenant_with_root_role_admin_and_grant() {
        let mut conn = ts::fresh_db();
        let id = ts::create_tenant(&mut conn, "acme", "ACME 公司");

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
        // admin 的授权：super_admin 角色，根部门，范围 2
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM role_grant g
                 JOIN user u ON u.id = g.user_id
                 JOIN role r ON r.id = g.role_id
                 JOIN dept d ON d.id = g.dept_id
                 WHERE g.tenant_id = 1 AND u.username = 'admin' AND r.name = 'super_admin'
                   AND d.parent_id IS NULL AND g.scope = 2"
            ),
            1
        );
    }

    #[test]
    fn gets_code_and_root_dept() {
        let mut conn = ts::fresh_db();
        let id = ts::create_tenant(&mut conn, "acme", "ACME 公司");
        let root = root_dept_id(&conn, id).unwrap();

        assert_eq!(get_code(&conn, id).unwrap().as_deref(), Some("acme"));
        assert_eq!(
            count(
                &conn,
                &format!("SELECT count(*) FROM dept WHERE id = {root} AND name = 'ACME 公司'")
            ),
            1
        );
        assert_eq!(get_code(&conn, 999).unwrap(), None);
    }

    #[test]
    fn two_tenants_are_independent() {
        let mut conn = ts::fresh_db();
        let a = ts::create_tenant(&mut conn, "a", "甲公司");
        let b = ts::create_tenant(&mut conn, "b", "乙公司");

        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM dept"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM role"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM role_permission"), 12);
        assert_eq!(count(&conn, "SELECT count(*) FROM user"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM role_grant"), 2);
        // 每个租户的授权都指向自己的根部门
        for tenant_id in [a, b] {
            let root = root_dept_id(&conn, tenant_id).unwrap();
            assert_eq!(
                count(
                    &conn,
                    &format!(
                        "SELECT count(*) FROM role_grant WHERE tenant_id = {tenant_id} AND dept_id = {root}"
                    )
                ),
                1
            );
        }
    }

    #[test]
    fn duplicate_code_is_rejected_and_writes_nothing() {
        let mut conn = ts::fresh_db();
        ts::create_tenant(&mut conn, "a", "甲公司");

        let tx = conn.transaction().unwrap();
        let err = create_tenant(&tx, "a", "另一个甲", "h2").unwrap_err();
        // 调用方拿到错误后不会提交事务；事务被丢弃时回滚
        drop(tx);

        assert!(
            matches!(err, AppError::Conflict(_)),
            "应返回冲突错误：{err:?}"
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM user"), 1);
    }

    #[test]
    fn tenant_and_audit_log_succeed_or_fail_together() {
        // 创建租户和写审计日志在同一个事务里：事务没有提交时，两者都不落库
        let mut conn = ts::fresh_db();
        let tx = conn.transaction().unwrap();
        create_tenant(&tx, "acme", "ACME 公司", "h1").unwrap();
        crate::model::audit::insert(&tx, 1, Some(1), "tenant.create", "tenant:1", "{}").unwrap();
        drop(tx);

        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 0);
        assert_eq!(count(&conn, "SELECT count(*) FROM role_grant"), 0);
        assert_eq!(count(&conn, "SELECT count(*) FROM audit_log"), 0);

        // 提交之后两者都在
        let tx = conn.transaction().unwrap();
        create_tenant(&tx, "acme", "ACME 公司", "h1").unwrap();
        crate::model::audit::insert(&tx, 1, Some(1), "tenant.create", "tenant:1", "{}").unwrap();
        tx.commit().unwrap();

        assert_eq!(count(&conn, "SELECT count(*) FROM tenant"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM audit_log"), 1);
    }
}
