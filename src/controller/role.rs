use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, role, tenant};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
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

/// 修改角色的请求体。名称和权限码都按请求整体更新。
#[derive(Deserialize)]
pub struct UpdateRoleRequest {
    pub name: String,
    pub permission_codes: Vec<String>,
}

/// 从原始 URI 最后一段解析角色 id，避免 Path<String> 在鉴权前对非法 UTF-8 返回框架 400。
fn role_id_from_uri(uri: &OriginalUri) -> Result<i64, AppError> {
    let path_id = uri
        .path()
        .rsplit('/')
        .next()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::bad_request("角色 id 必须是整数"))?;
    let decoded = percent_encoding::percent_decode_str(path_id)
        .decode_utf8()
        .map_err(|_| AppError::bad_request("角色 id 必须是整数"))?;
    decoded
        .parse()
        .map_err(|_| AppError::bad_request("角色 id 必须是整数"))
}

/// PUT /api/v1/roles/{id}：修改本租户角色的名称和权限码集合。
/// 内置 super_admin 不允许修改；需要根部门 perm:manage。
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

    let role_id = role_id_from_uri(&original_uri)?;
    let req: UpdateRoleRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("name 不能为空"));
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = role::find(&tx, session.tenant_id, role_id)?
        .ok_or_else(|| AppError::not_found("角色不存在"))?;
    if target.builtin {
        return Err(AppError::conflict("内置角色 super_admin 不允许修改"));
    }
    let permission_codes = role::normalize_permission_codes(&tx, &req.permission_codes)?;
    if role::name_exists(&tx, session.tenant_id, name, role_id)? {
        return Err(AppError::conflict(&format!("角色名 {name} 已存在")));
    }

    role::update_name(&tx, session.tenant_id, role_id, name)?;
    role::replace_permissions(&tx, role_id, &permission_codes)?;
    let detail = json!({ "name": name, "permission_codes": permission_codes }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "role.update",
        &format!("role:{role_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(json!({
        "id": role_id,
        "name": name,
        "builtin": target.builtin,
        "permission_codes": permission_codes,
    })))
}

/// DELETE /api/v1/roles/{id}：删除本租户角色。
/// 内置 super_admin 不能删；权限行和授权行由数据库外键级联删除。
pub async fn delete(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let role_id = role_id_from_uri(&original_uri)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = role::find(&tx, session.tenant_id, role_id)?
        .ok_or_else(|| AppError::not_found("角色不存在"))?;
    if target.builtin {
        return Err(AppError::conflict("内置角色 super_admin 不允许删除"));
    }

    let deleted = role::delete(&tx, session.tenant_id, role_id)?;
    if deleted == 0 {
        return Err(AppError::not_found("角色不存在"));
    }
    let detail = json!({ "name": target.name }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "role.delete",
        &format!("role:{role_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(Value::Null))
}

/// GET /api/v1/roles：列出当前租户的角色及其权限码，包含内置角色。
pub async fn list(State(pool): State<DbPool>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let roles = role::list(&conn, session.tenant_id)?;
    let mut items = Vec::with_capacity(roles.len());
    for role in roles {
        let permission_codes = role::permission_codes(&conn, role.id)?;
        items.push(json!({
            "id": role.id,
            "name": role.name,
            "builtin": role.builtin,
            "permission_codes": permission_codes,
        }));
    }
    Ok(view::ok(json!({ "items": items })))
}
