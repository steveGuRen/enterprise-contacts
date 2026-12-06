use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, role, tenant};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};

/// 新建角色的请求体。租户只取自令牌，不接受请求体里的 tenant_id。
#[derive(Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub permission_codes: Vec<String>,
}

/// POST /api/v1/roles：在当前租户内新建角色并配置权限码。
/// 需要根部门上的 perm:manage。
pub async fn create(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    // 先鉴权，后解析请求体，非法 UTF-8 也不能绕过 1001/1003 的优先级
    let req: CreateRoleRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("name 不能为空"));
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let permission_codes = role::normalize_permission_codes(&tx, &req.permission_codes)?;
    let role_id = role::create(&tx, session.tenant_id, name, &permission_codes)?;
    let detail = json!({ "name": name, "permission_codes": permission_codes }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "role.create",
        &format!("role:{role_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(json!({
        "id": role_id,
        "name": name,
        "builtin": false,
        "permission_codes": permission_codes,
    })))
}
