use crate::error::AppError;
use crate::model::{self, user::Session};
use argon2::Argon2;
use argon2::password_hash::PasswordHasher;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use rusqlite::Connection;

/// 计算密码的 argon2 哈希，结果自带盐和参数，可直接存库。
pub fn hash_password(password: &str) -> Result<String, AppError> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| AppError::internal(format!("密码哈希失败：{e}")))?;
    Ok(hash.to_string())
}

/// 生成随机密码：n_bytes 字节随机数，输出为十六进制。
pub fn random_password(n_bytes: usize) -> Result<String, AppError> {
    let mut buf = vec![0u8; n_bytes];
    getrandom::fill(&mut buf).map_err(|e| AppError::internal(format!("生成随机数失败：{e}")))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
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
    fn same_password_gets_different_hash() {
        // 每次哈希使用随机盐，所以同一密码的两份哈希不同
        let a = hash_password("abc").unwrap();
        let b = hash_password("abc").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn random_password_length() {
        let pw = random_password(8).unwrap();
        assert_eq!(pw.len(), 16);
        assert!(pw.chars().all(|c| c.is_ascii_hexdigit()));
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
}
