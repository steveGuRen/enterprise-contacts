use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, tenant, user};
use crate::view;
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};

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
    path: axum::extract::Path<String>,
    body: String,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    // 路径参数也在鉴权后解析，保证未登录/无权限优先返回 1001/1003，非法 id 返回统一的 1000
    let user_id: i64 = path
        .parse()
        .map_err(|_| AppError::bad_request("用户 id 必须是整数"))?;

    // 先鉴权，再解析请求体
    let req: UpdateUserRequest = serde_json::from_str(&body)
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
