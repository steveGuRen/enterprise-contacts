use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

/// 登录的请求体。tenant 是租户编码，用它指定登录哪一个企业。
#[derive(Deserialize)]
pub struct LoginRequest {
    pub tenant: String,
    pub username: String,
    pub password: String,
}

/// POST /api/v1/auth/login：登录，成功后返回令牌。公开接口，不需要令牌。
/// 之后请求其他接口时带请求头 Authorization: Bearer <token>。
pub async fn login(State(pool): State<DbPool>, body: String) -> Result<Json<Value>, AppError> {
    let req: LoginRequest = serde_json::from_str(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let tenant = req.tenant.trim();
    let username = req.username.trim();
    if tenant.is_empty() || username.is_empty() || req.password.is_empty() {
        return Err(AppError::bad_request(
            "tenant、username、password 都不能为空",
        ));
    }

    let mut conn = pool.get()?;
    let token = auth::login(&mut conn, tenant, username, &req.password)?;
    Ok(view::ok(json!({ "token": token })))
}

/// POST /api/v1/auth/logout：登出，只删除请求所用的这一个令牌。
/// 不需要请求体；同一账号的其他令牌继续有效。
pub async fn logout(
    State(pool): State<DbPool>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    auth::logout(&conn, &headers)?;
    Ok(view::ok(Value::Null))
}

/// 修改自己密码的请求体。新密码要输入两次，避免输错。
#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: String,
    pub new_password: String,
    pub confirm_password: String,
}

/// PUT /api/v1/auth/password：修改当前登录账号自己的密码。
/// 原密码错误或两次新密码不一致都返回 1000；成功不影响已签发的令牌。
pub async fn change_password(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;

    // 先确认登录，再解析请求体。使用 Bytes 接收，避免非法 UTF-8 在鉴权前被框架拒绝。
    let req: ChangePasswordRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    if req.old_password.is_empty() || req.new_password.is_empty() || req.confirm_password.is_empty()
    {
        return Err(AppError::bad_request(
            "old_password、new_password、confirm_password 都不能为空",
        ));
    }
    if req.new_password != req.confirm_password {
        return Err(AppError::bad_request("两次输入的新密码不一致"));
    }

    auth::change_password(&conn, &session, &req.old_password, &req.new_password)?;
    Ok(view::ok(Value::Null))
}
