use crate::error::AppError;
use rusqlite::{Connection, OptionalExtension, params};

/// 当前登录的账号：由令牌查出来。之后所有操作都限定在 tenant_id 这个租户内。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub user_id: i64,
    pub tenant_id: i64,
}

/// 用令牌查找登录的账号。令牌不存在、已过期，或账号已被停用时返回 None。
pub fn find_session_by_token(conn: &Connection, token: &str) -> Result<Option<Session>, AppError> {
    let session = conn
        .query_row(
            "SELECT u.id, u.tenant_id
             FROM token t
             JOIN user u ON u.id = t.user_id
             WHERE t.token = ?1 AND t.expires_at > datetime('now') AND u.status = 1",
            params![token],
            |r| {
                Ok(Session {
                    user_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                })
            },
        )
        .optional()?;
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_support as ts;

    fn add_token(conn: &Connection, token: &str, user_id: i64, offset: &str) {
        conn.execute(
            "INSERT INTO token (token, user_id, expires_at) VALUES (?1, ?2, datetime('now', ?3))",
            params![token, user_id, offset],
        )
        .unwrap();
    }

    #[test]
    fn valid_token_returns_session() {
        let mut conn = ts::fresh_db();
        let tenant_id = ts::create_tenant(&mut conn, "a", "甲公司");
        add_token(&conn, "tok-ok", 1, "+1 day");

        let session = find_session_by_token(&conn, "tok-ok").unwrap().unwrap();
        assert_eq!(session.user_id, 1);
        assert_eq!(session.tenant_id, tenant_id);
    }

    #[test]
    fn unknown_or_expired_token_is_rejected() {
        let mut conn = ts::fresh_db();
        ts::create_tenant(&mut conn, "a", "甲公司");
        add_token(&conn, "tok-old", 1, "-1 second");

        assert_eq!(find_session_by_token(&conn, "no-such-token").unwrap(), None);
        assert_eq!(find_session_by_token(&conn, "tok-old").unwrap(), None);
        assert_eq!(find_session_by_token(&conn, "").unwrap(), None);
    }

    #[test]
    fn token_of_disabled_user_is_rejected() {
        let mut conn = ts::fresh_db();
        ts::create_tenant(&mut conn, "a", "甲公司");
        add_token(&conn, "tok-1", 1, "+1 day");
        assert!(find_session_by_token(&conn, "tok-1").unwrap().is_some());

        conn.execute("UPDATE user SET status = 0 WHERE id = 1", [])
            .unwrap();
        assert_eq!(find_session_by_token(&conn, "tok-1").unwrap(), None);
    }
}
