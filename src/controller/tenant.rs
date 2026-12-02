use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, tenant};
use crate::view;
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};

/// 创建租户的请求体
#[derive(Deserialize)]
pub struct CreateTenantRequest {
    /// 新租户的编码，登录时用它指定企业
    pub code: String,
    pub name: String,
    /// 新租户管理员 admin 的初始密码
    pub admin_password: String,
}

/// POST /api/v1/tenants：创建租户，同时建好它的根部门、super_admin 角色和管理员账号 admin。
/// 只有默认租户（编码 default）里在根部门有 perm:manage 的账号可以调用。
pub async fn create(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;

    if tenant::get_code(&conn, session.tenant_id)?.as_deref() != Some("default") {
        return Err(AppError::forbidden(
            "无权限：只有默认租户的管理员可以创建租户",
        ));
    }
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let req: CreateTenantRequest = serde_json::from_str(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let code = req.code.trim();
    let name = req.name.trim();
    if code.is_empty() || name.is_empty() || req.admin_password.trim().is_empty() {
        return Err(AppError::bad_request(
            "code、name、admin_password 都不能为空",
        ));
    }
    let password_hash = auth::hash_password(&req.admin_password)?;

    // 创建租户和写审计日志在同一个事务里。审计日志记在调用方名下。
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let tenant_id = tenant::create_tenant(&tx, code, name, &password_hash)?;
    let detail = json!({ "code": code, "name": name }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "tenant.create",
        &format!("tenant:{tenant_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(
        json!({ "id": tenant_id, "code": code, "name": name }),
    ))
}
