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

/// 登录时要用到的账号信息
#[derive(Debug, PartialEq)]
pub struct LoginUser {
    pub id: i64,
    pub tenant_id: i64,
    pub password_hash: String,
    pub status: i64,
    /// 当前是否处于锁定期内
    pub locked: bool,
    /// 以前被锁定过、但锁定时间已经过去。这时连续失败次数要从 1 重新计数
    pub lock_expired: bool,
}

/// 按租户编码和用户名查找账号，找不到时返回 None。
pub fn find_for_login(
    conn: &Connection,
    tenant_code: &str,
    username: &str,
) -> Result<Option<LoginUser>, AppError> {
    let user = conn
        .query_row(
            "SELECT u.id, u.tenant_id, u.password_hash, u.status,
                    (u.locked_until IS NOT NULL AND u.locked_until > datetime('now')),
                    (u.locked_until IS NOT NULL AND u.locked_until <= datetime('now'))
             FROM user u
             JOIN tenant t ON t.id = u.tenant_id
             WHERE t.code = ?1 AND u.username = ?2",
            params![tenant_code, username],
            |r| {
                Ok(LoginUser {
                    id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    password_hash: r.get(2)?,
                    status: r.get(3)?,
                    locked: r.get(4)?,
                    lock_expired: r.get(5)?,
                })
            },
        )
        .optional()?;
    Ok(user)
}

/// 记一次登录失败：连续失败次数加 1；连续失败达到 5 次时锁定 10 分钟。
/// lock_expired 为真（上一次锁定已过期）时，次数从 1 重新计数。
pub fn record_login_failure(
    conn: &Connection,
    user_id: i64,
    lock_expired: bool,
) -> Result<(), AppError> {
    conn.execute(
        // 新的失败次数：锁定已过期的从 1 算起，否则在原来的次数上加 1
        "UPDATE user
         SET failed_count = CASE WHEN ?2 THEN 1 ELSE failed_count + 1 END,
             locked_until = CASE
                 WHEN (CASE WHEN ?2 THEN 1 ELSE failed_count + 1 END) >= 5
                 THEN datetime('now', '+10 minutes')
                 ELSE locked_until
             END
         WHERE id = ?1",
        params![user_id, lock_expired],
    )?;
    Ok(())
}

/// 记一次登录成功：更新最近登录时间，清空连续失败次数和锁定时间。
pub fn record_login_success(conn: &Connection, user_id: i64) -> Result<(), AppError> {
    conn.execute(
        "UPDATE user
         SET last_login_at = datetime('now'), failed_count = 0, locked_until = NULL
         WHERE id = ?1",
        params![user_id],
    )?;
    Ok(())
}

/// 保存登录令牌，有效期 7 天。
pub fn insert_token(conn: &Connection, user_id: i64, token: &str) -> Result<(), AppError> {
    conn.execute(
        "INSERT INTO token (token, user_id, expires_at) VALUES (?1, ?2, datetime('now', '+7 days'))",
        params![token, user_id],
    )?;
    Ok(())
}

/// 删除一个登录令牌，返回删除的行数。登出只删当前这一个令牌，不影响同账号的其他令牌。
pub fn delete_token(conn: &Connection, token: &str) -> Result<usize, AppError> {
    let deleted = conn.execute("DELETE FROM token WHERE token = ?1", params![token])?;
    Ok(deleted)
}

/// 取本租户内某个账号的密码哈希。账号不存在或不属于本租户时返回 None。
pub fn find_password_hash(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
) -> Result<Option<String>, AppError> {
    let hash = conn
        .query_row(
            "SELECT password_hash FROM user WHERE id = ?1 AND tenant_id = ?2",
            params![user_id, tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(hash)
}

/// 更新本租户内某个账号的密码哈希，返回更新行数。
pub fn update_password_hash(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    password_hash: &str,
) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE user SET password_hash = ?3 WHERE id = ?1 AND tenant_id = ?2",
        params![user_id, tenant_id, password_hash],
    )?;
    Ok(updated)
}

/// 管理账号时需要读取的目标用户信息。
#[derive(Debug, PartialEq, Eq)]
pub struct ManagedUser {
    pub id: i64,
    pub username: String,
    pub status: i64,
}

/// 按 id 和租户查找被管理的账号。别的租户的账号按「不存在」处理，返回 None。
pub fn find_managed_user(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
) -> Result<Option<ManagedUser>, AppError> {
    let user = conn
        .query_row(
            "SELECT id, username, status FROM user WHERE id = ?1 AND tenant_id = ?2",
            params![user_id, tenant_id],
            |r| {
                Ok(ManagedUser {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    status: r.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(user)
}

/// 管理员重置本租户内某个账号的密码哈希，返回更新行数。
pub fn reset_password(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    password_hash: &str,
) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE user SET password_hash = ?3 WHERE id = ?1 AND tenant_id = ?2",
        params![user_id, tenant_id, password_hash],
    )?;
    Ok(updated)
}

/// 在指定租户内创建登录账号，返回新用户 id。必须在调用方的事务里执行。
/// 同一租户内用户名重复返回 1009；不同租户可以有同名账号。
pub fn create_user(
    conn: &Connection,
    tenant_id: i64,
    username: &str,
    password_hash: &str,
) -> Result<i64, AppError> {
    let exists: i64 = conn.query_row(
        "SELECT count(*) FROM user WHERE tenant_id = ?1 AND username = ?2",
        params![tenant_id, username],
        |r| r.get(0),
    )?;
    if exists > 0 {
        return Err(AppError::conflict(&format!("用户名 {username} 已存在")));
    }

    conn.execute(
        "INSERT INTO user (tenant_id, username, password_hash) VALUES (?1, ?2, ?3)",
        params![tenant_id, username, password_hash],
    )?;
    Ok(conn.last_insert_rowid())
}

/// 停用账号：只改 status，保留失败次数和锁定时间；同时删除它的全部令牌。
pub fn disable(conn: &Connection, tenant_id: i64, user_id: i64) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE user SET status = 0 WHERE id = ?1 AND tenant_id = ?2",
        params![user_id, tenant_id],
    )?;
    conn.execute(
        "DELETE FROM token WHERE user_id = ?1
         AND EXISTS (SELECT 1 FROM user u WHERE u.id = token.user_id AND u.tenant_id = ?2)",
        params![user_id, tenant_id],
    )?;
    Ok(updated)
}

/// 启用账号：恢复 status，并清空连续失败次数和锁定时间。
pub fn enable(conn: &Connection, tenant_id: i64, user_id: i64) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE user
         SET status = 1, failed_count = 0, locked_until = NULL
         WHERE id = ?1 AND tenant_id = ?2",
        params![user_id, tenant_id],
    )?;
    Ok(updated)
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

    /// 账号的（连续失败次数, 锁定时间）
    fn failure_state(conn: &Connection, user_id: i64) -> (i64, Option<String>) {
        conn.query_row(
            "SELECT failed_count, locked_until FROM user WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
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

    #[test]
    fn login_user_reflects_lock_state() {
        let mut conn = ts::fresh_db();
        ts::create_tenant(&mut conn, "a", "甲公司");

        let user = find_for_login(&conn, "a", "admin").unwrap().unwrap();
        assert_eq!(user.id, 1);
        assert_eq!(user.status, 1);
        assert!(!user.locked && !user.lock_expired);
        assert_eq!(find_for_login(&conn, "nope", "admin").unwrap(), None);
        assert_eq!(find_for_login(&conn, "a", "nope").unwrap(), None);

        conn.execute(
            "UPDATE user SET locked_until = datetime('now', '+10 minutes') WHERE id = 1",
            [],
        )
        .unwrap();
        let user = find_for_login(&conn, "a", "admin").unwrap().unwrap();
        assert!(user.locked && !user.lock_expired);

        conn.execute(
            "UPDATE user SET locked_until = datetime('now', '-1 minute') WHERE id = 1",
            [],
        )
        .unwrap();
        let user = find_for_login(&conn, "a", "admin").unwrap().unwrap();
        assert!(!user.locked && user.lock_expired);
    }

    #[test]
    fn failures_are_counted_and_lock_at_the_fifth() {
        let mut conn = ts::fresh_db();
        let admin_id = ts::create_tenant(&mut conn, "a", "甲公司");

        for n in 1..=4 {
            record_login_failure(&conn, admin_id, false).unwrap();
            assert_eq!(failure_state(&conn, admin_id), (n, None));
        }
        record_login_failure(&conn, admin_id, false).unwrap();

        let (count, locked_until) = failure_state(&conn, admin_id);
        assert_eq!(count, 5);
        assert!(locked_until.is_some(), "连续失败 5 次后应被锁定");
        let minutes: f64 = conn
            .query_row(
                "SELECT (julianday(locked_until) - julianday('now')) * 1440 FROM user WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        // datetime('now') 精确到秒，所以实际值略小于 10 分钟
        assert!(
            (9.9..=10.0).contains(&minutes),
            "应锁定约 10 分钟，实际 {minutes} 分钟"
        );
    }

    #[test]
    fn counting_restarts_after_lock_expires() {
        let mut conn = ts::fresh_db();
        let admin_id = ts::create_tenant(&mut conn, "a", "甲公司");
        for _ in 0..5 {
            record_login_failure(&conn, admin_id, false).unwrap();
        }
        assert_eq!(failure_state(&conn, admin_id).0, 5);

        // 锁定时间过去后再失败一次：次数从 1 重新计数，锁定时间保持为原来那个已经过去的时间
        record_login_failure(&conn, admin_id, true).unwrap();
        let (count, locked_until) = failure_state(&conn, admin_id);
        assert_eq!(count, 1);
        assert!(locked_until.is_some());
    }

    #[test]
    fn success_resets_failures_and_saves_token() {
        let mut conn = ts::fresh_db();
        let admin_id = ts::create_tenant(&mut conn, "a", "甲公司");
        record_login_failure(&conn, admin_id, false).unwrap();
        record_login_failure(&conn, admin_id, false).unwrap();

        record_login_success(&conn, admin_id).unwrap();
        insert_token(&conn, admin_id, "tok-1").unwrap();

        assert_eq!(failure_state(&conn, admin_id), (0, None));
        let (last_login, days): (Option<String>, f64) = conn
            .query_row(
                "SELECT u.last_login_at, (julianday(t.expires_at) - julianday('now'))
                 FROM token t JOIN user u ON u.id = t.user_id
                 WHERE t.token = 'tok-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(last_login.is_some(), "应更新最近登录时间");
        assert!(
            (6.99..=7.0).contains(&days),
            "令牌有效期应约为 7 天，实际 {days} 天"
        );
    }
}
