//! auth 模块的单元测试（S2 节点拆分）。
//! 规范见技术方案 11.1：单测代码超过 150 行拆到同目录同名子目录的 tests.rs。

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

// ---------- 登出 ----------

fn add_test_token(conn: &Connection, token: &str, user_id: i64, offset: &str) {
    conn.execute(
        "INSERT INTO token (token, user_id, expires_at) VALUES (?1, ?2, datetime('now', ?3))",
        params![token, user_id, offset],
    )
    .unwrap();
}

#[test]
fn logout_deletes_only_the_current_token() {
    let conn = setup();
    add_test_token(&conn, "tok-current", 1, "+1 day");
    add_test_token(&conn, "tok-other", 1, "+1 day");
    add_test_token(&conn, "tok-tenant-b", 2, "+1 day");

    logout(&conn, &headers("Bearer tok-current")).unwrap();

    assert_eq!(
        model::user::find_session_by_token(&conn, "tok-current").unwrap(),
        None
    );
    assert!(
        model::user::find_session_by_token(&conn, "tok-other")
            .unwrap()
            .is_some()
    );
    assert!(
        model::user::find_session_by_token(&conn, "tok-tenant-b")
            .unwrap()
            .is_some()
    );
    assert_eq!(token_count(&conn), 2);

    // 重复登出同一个令牌：1001（Unauthorized），且不会误删其他令牌
    let err = logout(&conn, &headers("Bearer tok-current")).unwrap_err();
    assert!(matches!(err, AppError::Unauthorized(_)));
    assert_eq!(token_count(&conn), 2);
}

#[test]
fn logout_rejects_missing_unknown_expired_and_disabled_tokens() {
    let conn = setup();
    add_test_token(&conn, "tok-expired", 1, "-1 second");
    add_test_token(&conn, "tok-disabled", 3, "+1 day");
    conn.execute("UPDATE user SET status = 0 WHERE id = 3", [])
        .unwrap();

    for value in [
        "",
        "Bearer no-such-token",
        "Bearer tok-expired",
        "Bearer tok-disabled",
    ] {
        let err = if value.is_empty() {
            logout(&conn, &HeaderMap::new()).unwrap_err()
        } else {
            logout(&conn, &headers(value)).unwrap_err()
        };
        assert!(
            matches!(err, AppError::Unauthorized(_)),
            "应返回未登录错误：{value}"
        );
    }
    assert_eq!(token_count(&conn), 2, "失败的登出不能删除令牌");
}

// ---------- 修改自己的密码 ----------

#[test]
fn password_change_verifies_old_password_and_keeps_tokens() {
    let mut conn = setup();
    let session = Session {
        user_id: 1,
        tenant_id: 1,
    };
    let old_hash = model::user::find_password_hash(&conn, 1, 1)
        .unwrap()
        .unwrap();
    conn.execute(
        "INSERT INTO token (token, user_id, expires_at) VALUES ('tok-keep', 1, datetime('now', '+1 day'))",
        [],
    )
    .unwrap();

    let err = change_password(&conn, &session, "Wrong_123456", "New_123456").unwrap_err();
    assert!(matches!(err, AppError::BadRequest(_)));
    let same_hash = model::user::find_password_hash(&conn, 1, 1)
        .unwrap()
        .unwrap();
    assert_eq!(same_hash, old_hash, "原密码错误时哈希不变");

    change_password(&conn, &session, PASSWORD, "New_123456").unwrap();
    let new_hash = model::user::find_password_hash(&conn, 1, 1)
        .unwrap()
        .unwrap();
    assert_ne!(new_hash, old_hash);
    assert!(verify_password("New_123456", &new_hash).unwrap());
    assert!(!verify_password(PASSWORD, &new_hash).unwrap());
    assert!(
        model::user::find_session_by_token(&conn, "tok-keep")
            .unwrap()
            .is_some()
    );

    // 新密码可以登录，旧密码不行
    assert!(try_login(&mut conn, "a", "admin", PASSWORD).is_err());
    assert!(try_login(&mut conn, "a", "admin", "New_123456").is_ok());
}

#[test]
fn password_change_is_limited_to_the_session_tenant() {
    let conn = setup();
    // 用户 1 属于租户 1；拿租户 2 的身份不能读到或改到租户 1 的密码
    let wrong_tenant = Session {
        user_id: 1,
        tenant_id: 2,
    };
    let err = change_password(&conn, &wrong_tenant, PASSWORD, "New_123456").unwrap_err();
    assert!(matches!(err, AppError::NotFound(_)));

    let hash = model::user::find_password_hash(&conn, 1, 1)
        .unwrap()
        .unwrap();
    assert!(verify_password(PASSWORD, &hash).unwrap());
    assert_eq!(
        model::user::update_password_hash(&conn, 2, 1, "other").unwrap(),
        0
    );
}
