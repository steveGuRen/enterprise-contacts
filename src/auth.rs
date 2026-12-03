use crate::error::AppError;
use crate::model::{self, user::Session};
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use rusqlite::{Connection, TransactionBehavior};

/// 登录失败时统一使用的提示。不说明是租户编码、用户名还是密码不对。
const LOGIN_FAILED: &str = "租户编码、用户名或密码错误";

/// 计算密码的 argon2 哈希，结果自带盐和参数，可直接存库。
pub fn hash_password(password: &str) -> Result<String, AppError> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| AppError::internal(format!("密码哈希失败：{e}")))?;
    Ok(hash.to_string())
}

/// 核对密码与哈希是否匹配。
fn verify_password(password: &str, hash: &str) -> Result<bool, AppError> {
    let parsed = PasswordHash::new(hash)
        .map_err(|e| AppError::internal(format!("密码哈希格式错误：{e}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// 生成 n_bytes 字节的随机数，输出为十六进制文本。用作随机密码和登录令牌。
pub fn random_hex(n_bytes: usize) -> Result<String, AppError> {
    let mut buf = vec![0u8; n_bytes];
    getrandom::fill(&mut buf).map_err(|e| AppError::internal(format!("生成随机数失败：{e}")))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// 登录：核对租户编码、用户名和密码，成功时签发一个有效期 7 天的令牌并返回。
/// 账号被锁定、被停用，或租户编码、用户名、密码有任何一项不对，都返回 1001。
///
/// 连续失败 5 次会锁定 10 分钟；锁定时间过去后，失败次数从 0 重新计数。
pub fn login(
    conn: &mut Connection,
    tenant_code: &str,
    username: &str,
    password: &str,
) -> Result<String, AppError> {
    let user = model::user::find_for_login(conn, tenant_code, username)?
        .ok_or_else(|| AppError::unauthorized(LOGIN_FAILED))?;

    if user.locked {
        return Err(AppError::unauthorized("账号已被锁定，请 10 分钟后再试"));
    }
    if !verify_password(password, &user.password_hash)? {
        model::user::record_login_failure(conn, user.id, user.lock_expired)?;
        return Err(AppError::unauthorized(LOGIN_FAILED));
    }
    if user.status != 1 {
        return Err(AppError::unauthorized("账号已被停用"));
    }

    let token = random_hex(32)?;
    // 更新登录信息、保存令牌、写审计日志在同一个事务里
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    model::user::record_login_success(&tx, user.id)?;
    model::user::insert_token(&tx, user.id, &token)?;
    let detail = serde_json::json!({ "username": username }).to_string();
    model::audit::insert(
        &tx,
        user.tenant_id,
        Some(user.id),
        "auth.login",
        &format!("user:{}", user.id),
        &detail,
    )?;
    tx.commit()?;

    Ok(token)
}

/// 从请求头里取出令牌。请求头的格式是 Authorization: Bearer <token>，格式不对时返回 None。
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() {
        return None;
    }
    Some(token)
}

/// 取出当前登录的账号。之后的操作都限定在这个账号所属的租户内。
/// 请求里没有令牌、令牌无效或已过期、账号已被停用时返回 1001。
pub fn current_user(conn: &Connection, headers: &HeaderMap) -> Result<Session, AppError> {
    let token = bearer_token(headers).ok_or_else(|| AppError::unauthorized("未登录"))?;
    model::user::find_session_by_token(conn, token)?
        .ok_or_else(|| AppError::unauthorized("未登录或登录已过期"))
}

/// 检查账号在某个部门上拥有某个权限，没有则返回 1003。
pub fn require_permission(
    conn: &Connection,
    session: &Session,
    code: &str,
    dept_id: i64,
) -> Result<(), AppError> {
    let allowed =
        model::grant::has_permission(conn, session.tenant_id, session.user_id, code, dept_id)?;
    if allowed {
        Ok(())
    } else {
        Err(AppError::forbidden(&format!(
            "无权限：需要权限 {code}（部门 {dept_id}）"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_support as ts;
    use axum::http::HeaderValue;
    use rusqlite::params;

    const PASSWORD: &str = "Right_123456";

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn hash_is_not_plaintext() {
        let hash = hash_password("Admin_123456").unwrap();
        assert!(hash.starts_with("$argon2"), "应保存为 argon2 哈希：{hash}");
        assert!(!hash.contains("Admin_123456"), "哈希里不能出现明文密码");
    }

    #[test]
    fn verify_accepts_only_the_right_password() {
        let hash = hash_password(PASSWORD).unwrap();
        assert!(verify_password(PASSWORD, &hash).unwrap());
        assert!(!verify_password("Wrong_123456", &hash).unwrap());
    }

    #[test]
    fn random_hex_length() {
        let value = random_hex(8).unwrap();
        assert_eq!(value.len(), 16);
        assert!(value.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn bearer_token_is_parsed_from_authorization_header() {
        assert_eq!(bearer_token(&headers("Bearer abc123")), Some("abc123"));
        assert_eq!(bearer_token(&headers("bearer abc123")), Some("abc123"));
        assert_eq!(
            bearer_token(&headers("  Bearer   abc123  ")),
            Some("abc123")
        );
    }

    #[test]
    fn malformed_authorization_header_is_rejected() {
        assert_eq!(bearer_token(&HeaderMap::new()), None, "没有请求头");
        assert_eq!(bearer_token(&headers("abc123")), None, "没有 Bearer");
        assert_eq!(bearer_token(&headers("Basic abc123")), None, "不是 Bearer");
        assert_eq!(bearer_token(&headers("Bearer")), None, "没有令牌");
        assert_eq!(bearer_token(&headers("Bearer ")), None, "令牌为空");
        assert_eq!(
            bearer_token(&headers("Bearer a b")),
            None,
            "令牌后面多了内容"
        );
    }

    #[test]
    fn current_user_follows_token_validity() {
        let mut conn = ts::fresh_db();
        let tenant_id = ts::create_tenant(&mut conn, "a", "甲公司");
        conn.execute(
            "INSERT INTO token (token, user_id, expires_at) VALUES ('tok-1', 1, datetime('now', '+1 day'))",
            [],
        )
        .unwrap();

        let session = current_user(&conn, &headers("Bearer tok-1")).unwrap();
        assert_eq!(session.user_id, 1);
        assert_eq!(session.tenant_id, tenant_id);

        let no_header = current_user(&conn, &HeaderMap::new()).unwrap_err();
        assert!(matches!(no_header, AppError::Unauthorized(_)));
        let unknown = current_user(&conn, &headers("Bearer nope")).unwrap_err();
        assert!(matches!(unknown, AppError::Unauthorized(_)));
    }

    #[test]
    fn require_permission_reports_missing_permission() {
        let mut conn = ts::fresh_db();
        let tenant_id = ts::create_tenant(&mut conn, "a", "甲公司");
        let root = model::tenant::root_dept_id(&conn, tenant_id).unwrap();
        let admin = Session {
            user_id: 1,
            tenant_id,
        };
        let nobody = Session {
            user_id: 999,
            tenant_id,
        };

        require_permission(&conn, &admin, "perm:manage", root).unwrap();
        let err = require_permission(&conn, &nobody, "perm:manage", root).unwrap_err();
        match err {
            AppError::Forbidden(msg) => {
                assert!(
                    msg.contains("perm:manage") && msg.contains(&root.to_string()),
                    "{msg}"
                );
            }
            other => panic!("应返回无权限错误，实际 {other:?}"),
        }
    }

    // ---------- 登录 ----------

    /// 两个租户 a、b，各有一个密码为 PASSWORD 的账号 admin。
    /// a 里另有两个密码相同的账号：正常启用的 other，和已停用的 disabled。
    fn setup() -> Connection {
        let mut conn = ts::fresh_db();
        let a = ts::create_tenant_with_password(&mut conn, "a", "甲公司", PASSWORD);
        ts::create_tenant_with_password(&mut conn, "b", "乙公司", PASSWORD);
        conn.execute(
            "INSERT INTO user (tenant_id, username, password_hash, status)
             SELECT ?1, 'other', password_hash, 1 FROM user WHERE id = 1",
            [a],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user (tenant_id, username, password_hash, status)
             SELECT ?1, 'disabled', password_hash, 0 FROM user WHERE id = 1",
            [a],
        )
        .unwrap();
        conn
    }

    fn try_login(
        conn: &mut Connection,
        tenant: &str,
        username: &str,
        password: &str,
    ) -> Result<String, AppError> {
        login(conn, tenant, username, password)
    }

    /// 账号的（连续失败次数, 是否在锁定期内）
    fn failure_state(conn: &Connection, tenant: &str, username: &str) -> (i64, bool) {
        conn.query_row(
            "SELECT u.failed_count, (u.locked_until IS NOT NULL AND u.locked_until > datetime('now'))
             FROM user u JOIN tenant t ON t.id = u.tenant_id
             WHERE t.code = ?1 AND u.username = ?2",
            params![tenant, username],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }

    fn token_count(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM token", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn login_returns_a_usable_token_and_resets_failures() {
        let mut conn = setup();
        let admin_id = 1;
        model::user::record_login_failure(&conn, admin_id, false).unwrap();

        let token = try_login(&mut conn, "a", "admin", PASSWORD).unwrap();

        assert_eq!(token.len(), 64, "令牌是 32 字节的十六进制");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(token_count(&conn), 1);
        let session = model::user::find_session_by_token(&conn, &token)
            .unwrap()
            .unwrap();
        assert_eq!(session.user_id, admin_id);
        assert_eq!(failure_state(&conn, "a", "admin"), (0, false));
        let last_login: Option<String> = conn
            .query_row("SELECT last_login_at FROM user WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(last_login.is_some());

        let audit: Vec<(String, String, String)> = conn
            .prepare("SELECT action, target, detail FROM audit_log")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].0, "auth.login");
        assert!(audit[0].2.contains("admin") && !audit[0].2.contains(PASSWORD));
    }

    #[test]
    fn wrong_password_unknown_user_and_unknown_tenant_give_the_same_error() {
        let mut conn = setup();
        let messages: Vec<String> = ["a", "a", "no-such-tenant"]
            .iter()
            .zip(["admin", "no-such-user", "admin"])
            .map(|(tenant, username)| {
                match try_login(&mut conn, tenant, username, "Wrong_123456").unwrap_err() {
                    AppError::Unauthorized(msg) => msg,
                    other => panic!("应返回未登录错误，实际 {other:?}"),
                }
            })
            .collect();
        assert_eq!(messages, vec![LOGIN_FAILED; 3]);

        // 只有密码错误会计失败次数；账号不存在时没有可计的对象
        assert_eq!(failure_state(&conn, "a", "admin"), (1, false));
        assert_eq!(token_count(&conn), 0);
        let audit: i64 = conn
            .query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(audit, 0, "登录失败不写审计日志");
    }

    #[test]
    fn five_failures_lock_the_account_even_against_the_right_password() {
        let mut conn = setup();
        for n in 1..=4 {
            assert!(try_login(&mut conn, "a", "admin", "Wrong_123456").is_err());
            assert_eq!(failure_state(&conn, "a", "admin"), (n, false));
        }
        assert!(try_login(&mut conn, "a", "admin", "Wrong_123456").is_err());
        assert_eq!(failure_state(&conn, "a", "admin"), (5, true));

        let err = try_login(&mut conn, "a", "admin", PASSWORD).unwrap_err();
        match err {
            AppError::Unauthorized(msg) => assert!(msg.contains("锁定"), "{msg}"),
            other => panic!("锁定期间应返回未登录错误，实际 {other:?}"),
        }
        assert_eq!(
            failure_state(&conn, "a", "admin"),
            (5, true),
            "锁定期间的尝试不再计次"
        );
        assert_eq!(token_count(&conn), 0);
    }

    #[test]
    fn lock_is_per_account() {
        // 锁定 a 的 admin 不影响 a 的其他账号，也不影响 b 的 admin
        let mut conn = setup();
        for _ in 0..5 {
            try_login(&mut conn, "a", "admin", "Wrong_123456").unwrap_err();
        }
        assert_eq!(failure_state(&conn, "a", "admin"), (5, true));

        assert!(try_login(&mut conn, "b", "admin", PASSWORD).is_ok());
        assert!(try_login(&mut conn, "a", "other", PASSWORD).is_ok());
    }

    #[test]
    fn after_lock_expires_counting_starts_over() {
        let mut conn = setup();
        for _ in 0..5 {
            try_login(&mut conn, "a", "admin", "Wrong_123456").unwrap_err();
        }
        conn.execute(
            "UPDATE user SET locked_until = datetime('now', '-1 second') WHERE id = 1",
            [],
        )
        .unwrap();

        // 锁定时间过去：密码正确可以登录；密码错误则从 1 重新计数
        assert!(try_login(&mut conn, "a", "admin", "Wrong_123456").is_err());
        assert_eq!(failure_state(&conn, "a", "admin"), (1, false));
        let _token = try_login(&mut conn, "a", "admin", PASSWORD).unwrap();
        assert_eq!(token_count(&conn), 1);
        assert_eq!(failure_state(&conn, "a", "admin"), (0, false));
    }

    #[test]
    fn disabled_account_cannot_login() {
        let mut conn = setup();
        let err = try_login(&mut conn, "a", "disabled", PASSWORD).unwrap_err();
        match err {
            AppError::Unauthorized(msg) => assert!(msg.contains("停用"), "{msg}"),
            other => panic!("已停用的账号应返回未登录错误，实际 {other:?}"),
        }
        assert_eq!(token_count(&conn), 0);
    }

    #[test]
    fn same_username_in_two_tenants_gets_different_tokens() {
        let mut conn = setup();
        let token_a = try_login(&mut conn, "a", "admin", PASSWORD).unwrap();
        let token_b = try_login(&mut conn, "b", "admin", PASSWORD).unwrap();

        assert_ne!(token_a, token_b);
        let a = model::user::find_session_by_token(&conn, &token_a)
            .unwrap()
            .unwrap();
        let b = model::user::find_session_by_token(&conn, &token_b)
            .unwrap()
            .unwrap();
        assert_ne!(a.tenant_id, b.tenant_id);
        assert_ne!(a.user_id, b.user_id);
    }
}
