use crate::error::AppError;
use rusqlite::{Connection, OptionalExtension, params};

/// 判断账号在某个部门上是否拥有某个权限。
///
/// 对某个部门授权后：
/// - 范围为「含子树」（2）时，在它的所有下级部门上同样有效；
/// - 范围为「仅本部门」（1）时，只对这个部门本身有效。
///
/// 账号可以有多条授权，任何一条满足即视为拥有权限。
pub fn has_permission(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    dept_id: i64,
) -> Result<bool, AppError> {
    // 参数：?1 dept_id，?2 tenant_id，?3 user_id，?4 权限码
    // up：dept_id 和它的全部上级部门
    let sql = "
        WITH RECURSIVE up(id) AS (
            SELECT ?1
            UNION ALL
            SELECT d.parent_id FROM dept d JOIN up ON d.id = up.id
            WHERE d.parent_id IS NOT NULL AND d.tenant_id = ?2
        )
        SELECT 1
        FROM role_grant g
        JOIN role_permission rp ON rp.role_id = g.role_id
        JOIN up ON up.id = g.dept_id
        WHERE g.tenant_id = ?2 AND g.user_id = ?3 AND rp.code = ?4
          AND (g.dept_id = ?1 OR g.scope = 2)
        LIMIT 1";
    let found: Option<i64> = conn
        .query_row(sql, params![dept_id, tenant_id, user_id, code], |_| Ok(1))
        .optional()?;
    Ok(found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tenant;
    use crate::model::test_support as ts;
    use rusqlite::params;

    /// 两个租户 a（甲公司）、b（乙公司）。
    /// a 的组织结构：根部门下有「研发部」「市场部」，研发部下有「后端组」。
    /// a 里另有角色 viewer（只有 contact:read）和两个没有任何授权的账号 u1、u2。
    struct Fixture {
        conn: Connection,
        a: i64,
        b: i64,
        root_a: i64,
        root_b: i64,
        dev: i64,
        backend: i64,
        marketing: i64,
        viewer_role: i64,
        admin_a: i64,
        u1: i64,
        u2: i64,
    }

    fn scalar(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn add_dept(conn: &Connection, tenant_id: i64, parent_id: i64, name: &str, code: &str) -> i64 {
        conn.execute(
            "INSERT INTO dept (tenant_id, parent_id, name, code) VALUES (?1, ?2, ?3, ?4)",
            params![tenant_id, parent_id, name, code],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn add_user(conn: &Connection, tenant_id: i64, username: &str) -> i64 {
        conn.execute(
            "INSERT INTO user (tenant_id, username, password_hash) VALUES (?1, ?2, 'x')",
            params![tenant_id, username],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn setup() -> Fixture {
        let mut conn = ts::fresh_db();
        ts::create_tenant(&mut conn, "a", "甲公司");
        ts::create_tenant(&mut conn, "b", "乙公司");

        let a = scalar(&conn, "SELECT id FROM tenant WHERE code = 'a'");
        let b = scalar(&conn, "SELECT id FROM tenant WHERE code = 'b'");
        let root_a = tenant::root_dept_id(&conn, a).unwrap();
        let root_b = tenant::root_dept_id(&conn, b).unwrap();

        let dev = add_dept(&conn, a, root_a, "研发部", "dev");
        let backend = add_dept(&conn, a, dev, "后端组", "backend");
        let marketing = add_dept(&conn, a, root_a, "市场部", "marketing");

        conn.execute(
            "INSERT INTO role (tenant_id, name) VALUES (?1, 'viewer')",
            params![a],
        )
        .unwrap();
        let viewer_role = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO role_permission (role_id, code) VALUES (?1, 'contact:read')",
            params![viewer_role],
        )
        .unwrap();

        let admin_a = scalar(
            &conn,
            &format!("SELECT id FROM user WHERE tenant_id = {a} AND username = 'admin'"),
        );
        let u1 = add_user(&conn, a, "u1");
        let u2 = add_user(&conn, a, "u2");

        Fixture {
            conn,
            a,
            b,
            root_a,
            root_b,
            dev,
            backend,
            marketing,
            viewer_role,
            admin_a,
            u1,
            u2,
        }
    }

    fn grant(
        conn: &Connection,
        tenant_id: i64,
        user_id: i64,
        role_id: i64,
        dept_id: i64,
        scope: i64,
    ) {
        conn.execute(
            "INSERT INTO role_grant (tenant_id, user_id, role_id, dept_id, scope, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            params![tenant_id, user_id, role_id, dept_id, scope],
        )
        .unwrap();
    }

    fn can(f: &Fixture, tenant_id: i64, user_id: i64, code: &str, dept_id: i64) -> bool {
        has_permission(&f.conn, tenant_id, user_id, code, dept_id).unwrap()
    }

    #[test]
    fn admin_can_act_on_every_dept_of_its_tenant() {
        // admin 创建时自带对根部门的授权（范围 2），所以在根部门和任意深度的下级部门都有效
        let f = setup();
        for dept in [f.root_a, f.dev, f.backend, f.marketing] {
            assert!(
                can(&f, f.a, f.admin_a, "perm:manage", dept),
                "部门 {dept} 应有权限"
            );
        }
        // 角色里没有的权限码
        assert!(!can(&f, f.a, f.admin_a, "not:a:permission", f.root_a));
    }

    #[test]
    fn scope_one_covers_only_that_dept() {
        let f = setup();
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.dev, 1);

        assert!(can(&f, f.a, f.u1, "contact:read", f.dev));
        assert!(
            !can(&f, f.a, f.u1, "contact:read", f.root_a),
            "不能向上级部门生效"
        );
        assert!(
            !can(&f, f.a, f.u1, "contact:read", f.backend),
            "不能向下级部门生效"
        );
        assert!(
            !can(&f, f.a, f.u1, "contact:read", f.marketing),
            "不能向同级部门生效"
        );
    }

    #[test]
    fn scope_two_covers_descendants_but_not_ancestors_or_siblings() {
        let f = setup();
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.dev, 2);

        assert!(can(&f, f.a, f.u1, "contact:read", f.dev));
        assert!(
            can(&f, f.a, f.u1, "contact:read", f.backend),
            "范围 2 应覆盖下级部门"
        );
        assert!(
            !can(&f, f.a, f.u1, "contact:read", f.root_a),
            "不能向上级部门生效"
        );
        assert!(
            !can(&f, f.a, f.u1, "contact:read", f.marketing),
            "不能向同级部门生效"
        );
    }

    #[test]
    fn multiple_grants_are_merged() {
        // 两条授权各管一部分，合起来是并集
        let f = setup();
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.dev, 1);
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.marketing, 1);

        assert!(can(&f, f.a, f.u1, "contact:read", f.dev));
        assert!(can(&f, f.a, f.u1, "contact:read", f.marketing));
        assert!(!can(&f, f.a, f.u1, "contact:read", f.root_a));
    }

    #[test]
    fn permission_is_limited_to_the_user_the_role_and_the_tenant() {
        let f = setup();
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.dev, 2);

        // 没有授权的账号
        assert!(!can(&f, f.a, f.u2, "contact:read", f.dev));
        // 角色里没有的权限码
        assert!(!can(&f, f.a, f.u1, "perm:manage", f.dev));
        // 甲的管理员对乙的部门没有权限
        assert!(!can(&f, f.a, f.admin_a, "perm:manage", f.root_b));
        // 乙的管理员对甲的部门没有权限
        let admin_b = scalar(
            &f.conn,
            &format!(
                "SELECT id FROM user WHERE tenant_id = {} AND username = 'admin'",
                f.b
            ),
        );
        assert!(!can(&f, f.b, admin_b, "perm:manage", f.root_a));
        // 用别的租户的身份来查，查不到授权
        assert!(!can(&f, f.b, f.u1, "contact:read", f.dev));
    }
}
