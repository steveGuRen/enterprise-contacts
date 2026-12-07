use crate::error::AppError;
use rusqlite::{Connection, OptionalExtension, params};

/// 授权列表中的一行，附带用户名、角色名和部门名。
#[derive(Debug)]
pub struct GrantView {
    pub id: i64,
    pub user_id: i64,
    pub username: String,
    pub role_id: i64,
    pub role_name: String,
    pub dept_id: i64,
    pub dept_name: String,
    pub scope: i64,
    pub created_by: i64,
    pub created_at: String,
}

/// 校验用户、角色、部门都属于当前租户。返回具体的不存在错误，避免跨租户探测。
pub fn validate_targets(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    role_id: i64,
    dept_id: i64,
) -> Result<(), AppError> {
    let user_count: i64 = conn.query_row(
        "SELECT count(*) FROM user WHERE id = ?1 AND tenant_id = ?2",
        params![user_id, tenant_id],
        |r| r.get(0),
    )?;
    if user_count == 0 {
        return Err(AppError::not_found("用户不存在"));
    }
    let role_count: i64 = conn.query_row(
        "SELECT count(*) FROM role WHERE id = ?1 AND tenant_id = ?2",
        params![role_id, tenant_id],
        |r| r.get(0),
    )?;
    if role_count == 0 {
        return Err(AppError::not_found("角色不存在"));
    }
    let dept_count: i64 = conn.query_row(
        "SELECT count(*) FROM dept WHERE id = ?1 AND tenant_id = ?2",
        params![dept_id, tenant_id],
        |r| r.get(0),
    )?;
    if dept_count == 0 {
        return Err(AppError::not_found("部门不存在"));
    }
    Ok(())
}

/// 相同用户、角色、部门、范围的授权是否已存在。
pub fn duplicate_exists(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    role_id: i64,
    dept_id: i64,
    scope: i64,
) -> Result<bool, AppError> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM role_grant
         WHERE tenant_id = ?1 AND user_id = ?2 AND role_id = ?3 AND dept_id = ?4 AND scope = ?5",
        params![tenant_id, user_id, role_id, dept_id, scope],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// 新增授权，返回授权 id。调用方负责事务和审计。
pub fn insert(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    role_id: i64,
    dept_id: i64,
    scope: i64,
    created_by: i64,
) -> Result<i64, AppError> {
    conn.execute(
        "INSERT INTO role_grant
         (tenant_id, user_id, role_id, dept_id, scope, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![tenant_id, user_id, role_id, dept_id, scope, created_by],
    )?;
    Ok(conn.last_insert_rowid())
}

/// 按 id + 租户删除授权，返回删除行数。
pub fn delete(conn: &Connection, tenant_id: i64, grant_id: i64) -> Result<usize, AppError> {
    let deleted = conn.execute(
        "DELETE FROM role_grant WHERE id = ?1 AND tenant_id = ?2",
        params![grant_id, tenant_id],
    )?;
    Ok(deleted)
}

/// 查询一条授权的简短信息，供删除审计使用。
pub fn find_target(
    conn: &Connection,
    tenant_id: i64,
    grant_id: i64,
) -> Result<Option<(i64, i64, i64, i64)>, AppError> {
    let row = conn
        .query_row(
            "SELECT user_id, role_id, dept_id, scope FROM role_grant
             WHERE id = ?1 AND tenant_id = ?2",
            params![grant_id, tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row)
}

const GRANT_SELECT: &str = "
    SELECT g.id, g.user_id, u.username, g.role_id, r.name,
           g.dept_id, d.name, g.scope, g.created_by, g.created_at
    FROM role_grant g
    JOIN user u ON u.id = g.user_id AND u.tenant_id = g.tenant_id
    JOIN role r ON r.id = g.role_id AND r.tenant_id = g.tenant_id
    JOIN dept d ON d.id = g.dept_id AND d.tenant_id = g.tenant_id";

fn map_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<GrantView> {
    Ok(GrantView {
        id: row.get(0)?,
        user_id: row.get(1)?,
        username: row.get(2)?,
        role_id: row.get(3)?,
        role_name: row.get(4)?,
        dept_id: row.get(5)?,
        dept_name: row.get(6)?,
        scope: row.get(7)?,
        created_by: row.get(8)?,
        created_at: row.get(9)?,
    })
}

/// 列出本租户授权；user_id 为 Some 时只看该用户。按 id 倒序。
pub fn list(
    conn: &Connection,
    tenant_id: i64,
    user_id: Option<i64>,
) -> Result<Vec<GrantView>, AppError> {
    let mut sql = format!("{GRANT_SELECT} WHERE g.tenant_id = ?1");
    if user_id.is_some() {
        sql.push_str(" AND g.user_id = ?2");
    }
    sql.push_str(" ORDER BY g.id DESC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = if let Some(user_id) = user_id {
        stmt.query_map(params![tenant_id, user_id], map_grant)?
    } else {
        stmt.query_map(params![tenant_id], map_grant)?
    };
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// 某部门上拥有指定权限的用户。向上查找授权部门；scope=1 只在本部门生效。
pub fn who_can(
    conn: &Connection,
    tenant_id: i64,
    dept_id: i64,
    code: &str,
) -> Result<Vec<(i64, String, Option<i64>)>, AppError> {
    let sql = "
        WITH RECURSIVE up(id) AS (
            SELECT d.id FROM dept d WHERE d.id = ?1 AND d.tenant_id = ?2
            UNION ALL
            SELECT d.parent_id FROM dept d JOIN up ON d.id = up.id
            WHERE d.parent_id IS NOT NULL AND d.tenant_id = ?2
        )
        SELECT DISTINCT u.id, u.username, u.employee_id
        FROM role_grant g
        JOIN role_permission rp ON rp.role_id = g.role_id
        JOIN up ON up.id = g.dept_id
        JOIN user u ON u.id = g.user_id
        WHERE g.tenant_id = ?2 AND rp.code = ?3
          AND (g.dept_id = ?1 OR g.scope = 2)
        ORDER BY u.id";
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![dept_id, tenant_id, code], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// 当前用户的有效权限按部门展开。返回 (权限码, 生效部门 id)，已去重。
pub fn effective_permissions(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
) -> Result<Vec<(String, i64)>, AppError> {
    let sql = "
        WITH RECURSIVE reach(grant_id, dept_id) AS (
            SELECT g.id, g.dept_id
            FROM role_grant g
            WHERE g.tenant_id = ?1 AND g.user_id = ?2
            UNION
            SELECT r.grant_id, d.id
            FROM dept d
            JOIN reach r ON d.parent_id = r.dept_id
            JOIN role_grant g ON g.id = r.grant_id
            WHERE g.scope = 2 AND d.tenant_id = ?1
        )
        SELECT DISTINCT rp.code, r.dept_id
        FROM reach r
        JOIN role_grant g ON g.id = r.grant_id
        JOIN role_permission rp ON rp.role_id = g.role_id
        ORDER BY rp.code, r.dept_id";
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![tenant_id, user_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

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
            SELECT d.id FROM dept d WHERE d.id = ?1 AND d.tenant_id = ?2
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
    fn effective_permissions_expand_scope_and_merge_without_duplicates() {
        let f = setup();
        f.conn
            .execute(
                "INSERT INTO role_permission (role_id, code) VALUES (?1, 'audit:read')",
                params![f.viewer_role],
            )
            .unwrap();

        // u1：D 的 scope=2 与 backend 的 scope=1 重叠，再对 marketing 单独授权。
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.dev, 2);
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.backend, 1);
        grant(&f.conn, f.a, f.u1, f.viewer_role, f.marketing, 1);
        let expected = vec![
            ("audit:read".to_string(), f.dev),
            ("audit:read".to_string(), f.backend),
            ("audit:read".to_string(), f.marketing),
            ("contact:read".to_string(), f.dev),
            ("contact:read".to_string(), f.backend),
            ("contact:read".to_string(), f.marketing),
        ];
        assert_eq!(
            effective_permissions(&f.conn, f.a, f.u1).unwrap(),
            expected,
            "重叠授权和多权限码只展开一次，不包含 root"
        );
        assert!(
            effective_permissions(&f.conn, f.b, f.u1)
                .unwrap()
                .is_empty(),
            "租户条件不能忽略"
        );

        // u2 尚无授权；root 的 scope=2 应展开到组织树中的每个部门。
        assert!(
            effective_permissions(&f.conn, f.a, f.u2)
                .unwrap()
                .is_empty()
        );
        grant(&f.conn, f.a, f.u2, f.viewer_role, f.root_a, 2);
        let all_depts = vec![f.root_a, f.dev, f.backend, f.marketing];
        let actual = effective_permissions(&f.conn, f.a, f.u2).unwrap();
        for code in ["audit:read", "contact:read"] {
            let depts = actual
                .iter()
                .filter(|(c, _)| c == code)
                .map(|(_, d)| *d)
                .collect::<Vec<_>>();
            assert_eq!(depts, all_depts, "{code} 应覆盖根部门的整棵树");
        }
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
