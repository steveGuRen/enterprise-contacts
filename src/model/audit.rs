use crate::error::AppError;
use rusqlite::{Connection, params};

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
}
