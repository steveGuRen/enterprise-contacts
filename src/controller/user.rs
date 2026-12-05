use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, tenant, user};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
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
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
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

/// 修改账号的请求体。两个字段都可选，但至少要提供一个。
/// new_password 用于管理员重置密码；status=0 停用，status=1 启用。
#[derive(Deserialize)]
pub struct UpdateUserRequest {
    pub new_password: Option<String>,
    pub status: Option<i64>,
}

/// PUT /api/v1/users/{id}：重置密码、启用或停用本租户内的账号。
/// 需要根部门上的 perm:manage。不能停用自己。
pub async fn update(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    // 不用 Path<String>：它会在进入 handler 前解码并校验 UTF-8，导致非法 %FF 抢先返回框架 400。
    // OriginalUri 保留原始路径，这里在鉴权和权限检查之后再解码最后一段并解析整数。
    let path = original_uri.path();
    let path_id = path
        .rsplit('/')
        .next()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::bad_request("用户 id 必须是整数"))?;
    let decoded_id = percent_encoding::percent_decode_str(path_id)
        .decode_utf8()
        .map_err(|_| AppError::bad_request("用户 id 必须是整数"))?;
    let user_id: i64 = decoded_id
        .parse()
        .map_err(|_| AppError::bad_request("用户 id 必须是整数"))?;

    // 先鉴权，再解析请求体。Bytes 不会在鉴权前做 UTF-8 校验。
    let req: UpdateUserRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let new_password = req.new_password.as_deref();
    if new_password.is_none() && req.status.is_none() {
        return Err(AppError::bad_request("new_password、status 至少要提供一项"));
    }
    if let Some(password) = new_password
        && password.is_empty()
    {
        return Err(AppError::bad_request("new_password 不能为空"));
    }
    if let Some(status) = req.status
        && status != 0
        && status != 1
    {
        return Err(AppError::bad_request("status 只能是 0（停用）或 1（启用）"));
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = user::find_managed_user(&tx, session.tenant_id, user_id)?
        .ok_or_else(|| AppError::not_found("账号不存在"))?;

    if req.status == Some(0) && target.id == session.user_id {
        return Err(AppError::conflict("不能停用当前登录的自己"));
    }

    // detail 只记录改了哪些字段，不放密码、哈希或令牌
    let mut changes = Vec::new();
    if let Some(password) = new_password {
        let password_hash = auth::hash_password(password)?;
        let updated = user::reset_password(&tx, session.tenant_id, user_id, &password_hash)?;
        if updated == 0 {
            return Err(AppError::not_found("账号不存在"));
        }
        changes.push("password_reset");
    }

    if let Some(status) = req.status {
        let updated = if status == 0 {
            user::disable(&tx, session.tenant_id, user_id)?
        } else {
            user::enable(&tx, session.tenant_id, user_id)?
        };
        if updated == 0 {
            return Err(AppError::not_found("账号不存在"));
        }
        changes.push(if status == 0 { "disabled" } else { "enabled" });
    }

    let detail = json!({ "username": target.username, "changes": changes }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "user.update",
        &format!("user:{user_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(
        json!({ "id": target.id, "username": target.username }),
    ))
}
