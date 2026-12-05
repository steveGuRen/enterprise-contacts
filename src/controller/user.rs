use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, user};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};

/// 新增登录账号的请求体。租户只取自当前令牌，不接受请求体里的 tenant_id。
#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
}

/// POST /api/v1/users：在当前租户内新增登录账号。
/// 需要根部门上的 perm:manage（含子树的授权同样有效）。
pub async fn create(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = crate::model::tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    // 先鉴权，后解析请求体。Bytes 不会在鉴权前做 UTF-8 校验。
    let req: CreateUserRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let username = req.username.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(AppError::bad_request("username、password 都不能为空"));
    }
    let password_hash = auth::hash_password(&req.password)?;

    // 插入账号和写审计在同一个事务里；用户名重复时事务不提交，不会留下部分数据
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let user_id = user::create_user(&tx, session.tenant_id, username, &password_hash)?;
    let detail = json!({ "username": username }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "user.create",
        &format!("user:{user_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(json!({ "id": user_id, "username": username })))
}
