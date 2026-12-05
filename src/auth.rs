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

/// 登出：先确认当前令牌有效，再只删除这一个令牌。
/// 令牌不存在、已过期或账号已停用时返回 1001，不删除任何数据。
pub fn logout(conn: &Connection, headers: &HeaderMap) -> Result<(), AppError> {
    let token = bearer_token(headers).ok_or_else(|| AppError::unauthorized("未登录"))?;
    model::user::find_session_by_token(conn, token)?
        .ok_or_else(|| AppError::unauthorized("未登录或登录已过期"))?;

    // 正常情况下上面已经查到令牌；这里再检查删除行数，避免并发删除后仍返回成功
    let deleted = model::user::delete_token(conn, token)?;
    if deleted == 0 {
        return Err(AppError::unauthorized("未登录或登录已过期"));
    }
    Ok(())
}

/// 修改自己的密码：必须先核对原密码。成功后只更新密码哈希，不删除任何令牌。
/// 原密码错误返回 1000；账号在鉴权后被删除等异常情况返回 1004。
pub fn change_password(
    conn: &Connection,
    session: &Session,
    old_password: &str,
    new_password: &str,
) -> Result<(), AppError> {
    let password_hash = model::user::find_password_hash(conn, session.tenant_id, session.user_id)?
        .ok_or_else(|| AppError::not_found("账号不存在"))?;
    if !verify_password(old_password, &password_hash)? {
        return Err(AppError::bad_request("原密码错误"));
    }

    let new_hash = hash_password(new_password)?;
    let updated =
        model::user::update_password_hash(conn, session.tenant_id, session.user_id, &new_hash)?;
    if updated == 0 {
        return Err(AppError::not_found("账号不存在"));
    }
    Ok(())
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

// 单测拆分规范见技术方案 11.1：单测代码超过 150 行拆到同目录同名子目录的 tests.rs
#[cfg(test)]
mod tests;
