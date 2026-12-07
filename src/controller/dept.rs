use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, dept, tenant};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};

/// 新建部门请求。parent_id 省略或为 null 时挂到当前租户根部门下。
#[derive(Deserialize)]
pub struct CreateDeptRequest {
    pub name: String,
    pub code: String,
    pub parent_id: Option<i64>,
}

/// 部门对外字段，不暴露 tenant_id 和时间等内部列。
fn dept_json(dept: &dept::Dept) -> Value {
    json!({
        "id": dept.id,
        "parent_id": dept.parent_id,
        "name": dept.name,
        "code": dept.code,
        "sort_no": dept.sort_no,
        "leader_id": dept.leader_id,
        "status": dept.status,
    })
}

/// POST /api/v1/depts：在当前租户内新建部门。
/// 当前阶段统一要求根部门上的 perm:manage；先鉴权和权限检查，再解析请求体。
pub async fn create(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let req: CreateDeptRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let name = req.name.trim();
    let code = req.code.trim();
    if name.is_empty() || code.is_empty() {
        return Err(AppError::bad_request("name、code 都不能为空"));
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let parent_id = match req.parent_id {
        Some(parent_id) => parent_id,
        None => root_dept_id,
    };
    let parent = dept::find(&tx, session.tenant_id, parent_id)?
        .ok_or_else(|| AppError::not_found("父部门不存在"))?;

    let dept_id = dept::create(&tx, session.tenant_id, parent.id, name, code)?;
    let detail = json!({ "name": name, "code": code, "parent_id": parent.id }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "dept.create",
        &format!("dept:{dept_id}"),
        &detail,
    )?;
    tx.commit()?;

    let created = dept::find(&conn, session.tenant_id, dept_id)?
        .ok_or_else(|| AppError::internal("部门创建后查询失败".to_string()))?;
    Ok(view::ok(dept_json(&created)))
}
