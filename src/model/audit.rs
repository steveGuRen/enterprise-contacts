use crate::error::AppError;
use rusqlite::{Connection, params};

/// 审计查询的过滤条件。时间参数已在 controller 规范化为 UTC 的
/// `YYYY-MM-DD HH:MM:SS`，与 audit_log.created_at 的默认格式一致。
#[derive(Debug, Default, Clone)]
pub struct AuditFilter<'a> {
    pub user_id: Option<i64>,
    pub action: Option<&'a str>,
    pub start_time: Option<&'a str>,
    pub end_time: Option<&'a str>,
}

/// 审计日志列表项。detail 保留库中的 JSON 文本，不做二次解析。
#[derive(Debug, PartialEq, Eq)]
pub struct AuditLog {
    pub id: i64,
    pub user_id: Option<i64>,
    pub action: String,
    pub target: Option<String>,
    pub detail: Option<String>,
    pub created_at: String,
}

const FILTER_WHERE: &str = "tenant_id = ?1
      AND (?2 IS NULL OR user_id = ?2)
      AND (?3 IS NULL OR action = ?3)
      AND (?4 IS NULL OR created_at >= ?4)
      AND (?5 IS NULL OR created_at <= ?5)";

/// 写一条审计日志，记在 tenant_id 这个租户名下。
/// user_id 是操作人，系统自动执行的操作传 None。
/// detail 是 JSON 文本，不要把密码这类敏感信息放进去。
pub fn insert(
    conn: &Connection,
    tenant_id: i64,
    user_id: Option<i64>,
    action: &str,
    target: &str,
    detail: &str,
) -> Result<(), AppError> {
    conn.execute(
        "INSERT INTO audit_log (tenant_id, user_id, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![tenant_id, user_id, action, target, detail],
    )?;
    Ok(())
}

/// 统计当前租户满足筛选条件的记录数，不受分页影响。
pub fn count_filtered(
    conn: &Connection,
    tenant_id: i64,
    filter: &AuditFilter<'_>,
) -> Result<i64, AppError> {
    let sql = format!("SELECT count(*) FROM audit_log WHERE {FILTER_WHERE}");
    let count = conn.query_row(
        &sql,
        params![
            tenant_id,
            filter.user_id,
            filter.action,
            filter.start_time,
            filter.end_time
        ],
        |r| r.get(0),
    )?;
    Ok(count)
}

/// 分页查询当前租户的审计记录，按 id 倒序，保证最新记录在前且顺序稳定。
pub fn list_filtered(
    conn: &Connection,
    tenant_id: i64,
    filter: &AuditFilter<'_>,
    limit: i64,
    offset: i64,
) -> Result<Vec<AuditLog>, AppError> {
    let sql = format!(
        "SELECT id, user_id, action, target, detail, created_at
         FROM audit_log
         WHERE {FILTER_WHERE}
         ORDER BY id DESC
         LIMIT ?6 OFFSET ?7"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![
            tenant_id,
            filter.user_id,
            filter.action,
            filter.start_time,
            filter.end_time,
            limit,
            offset
        ],
        |r| {
            Ok(AuditLog {
                id: r.get(0)?,
                user_id: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                detail: r.get(4)?,
                created_at: r.get(5)?,
            })
        },
    )?;
    let logs = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(logs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_all_fields() {
        let conn = crate::model::test_support::fresh_db();
        insert(
            &conn,
            7,
            Some(3),
            "dept.create",
            "dept:12",
            "{\"name\":\"研发部\"}",
        )
        .unwrap();
        insert(&conn, 7, None, "system.task", "tenant:7", "{}").unwrap();

        let rows: Vec<(i64, Option<i64>, String, String, String)> = conn
            .prepare("SELECT tenant_id, user_id, action, target, detail FROM audit_log ORDER BY id")
            .unwrap()
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            (
                7,
                Some(3),
                "dept.create".into(),
                "dept:12".into(),
                "{\"name\":\"研发部\"}".into()
            )
        );
        assert_eq!(
            rows[1],
            (
                7,
                None,
                "system.task".into(),
                "tenant:7".into(),
                "{}".into()
            )
        );
    }

    #[test]
    fn filters_counts_and_paginates_within_one_tenant() {
        let mut conn = crate::model::test_support::fresh_db();
        crate::model::test_support::create_tenant(&mut conn, "a", "甲");
        crate::model::test_support::create_tenant(&mut conn, "b", "乙");

        for (tenant_id, user_id, action, created_at) in [
            (1, Some(7), "user.create", "2026-01-01 09:00:00"),
            (1, Some(8), "role.create", "2026-01-02 00:00:00"),
            (1, Some(7), "user.update", "2026-01-02 23:59:59"),
            (1, None, "system.task", "2026-01-03 00:00:00"),
            (2, Some(7), "user.create", "2026-01-02 12:00:00"),
        ] {
            conn.execute(
                "INSERT INTO audit_log (tenant_id, user_id, action, target, detail, created_at)
                 VALUES (?1, ?2, ?3, 'x', '{}', ?4)",
                params![tenant_id, user_id, action, created_at],
            )
            .unwrap();
        }

        let all = AuditFilter::default();
        assert_eq!(count_filtered(&conn, 1, &all).unwrap(), 4);
        assert_eq!(count_filtered(&conn, 2, &all).unwrap(), 1);

        let filter = AuditFilter {
            user_id: Some(7),
            action: Some("user.update"),
            start_time: Some("2026-01-02 00:00:00"),
            end_time: Some("2026-01-02 23:59:59"),
        };
        assert_eq!(count_filtered(&conn, 1, &filter).unwrap(), 1);
        assert_eq!(count_filtered(&conn, 2, &filter).unwrap(), 0);

        let page = list_filtered(&conn, 1, &all, 2, 1).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].action, "user.update");
        assert_eq!(page[1].action, "role.create");
        assert_eq!(page[0].target.as_deref(), Some("x"));

        let boundary = AuditFilter {
            start_time: Some("2026-01-02 00:00:00"),
            end_time: Some("2026-01-02 23:59:59"),
            ..Default::default()
        };
        let rows = list_filtered(&conn, 1, &boundary, 20, 0).unwrap();
        assert_eq!(rows.len(), 2, "起止时间都应包含边界记录");
        assert_eq!(rows[0].created_at, "2026-01-02 23:59:59");
    }
}
