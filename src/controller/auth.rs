use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::view;
use axum::Json;
use axum::extract::State;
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
