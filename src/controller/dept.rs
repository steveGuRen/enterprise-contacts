use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, dept, tenant};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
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

/// 完整更新部门资料；五个字段都必须出现，leader_id 可为 null。
#[derive(Deserialize)]
pub struct UpdateDeptRequest {
    pub name: String,
    pub code: String,
    pub sort_no: i64,
    // Value 使字段缺失在反序列化阶段报错；null 与员工 id 在下方另行校验。
    pub leader_id: Value,
    pub status: i64,
}

/// 从原始 URI 的指定位置解析部门 id，避免 Path<String> 在鉴权前处理非法 UTF-8。
fn dept_id_from_segment(raw: &str) -> Result<i64, AppError> {
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| AppError::bad_request("部门 id 必须是整数"))?;
    decoded
        .parse()
        .map_err(|_| AppError::bad_request("部门 id 必须是整数"))
}

/// PUT /api/v1/depts/{id}：修改本租户部门的名称、编码、排序、负责人和状态。
/// 移动父部门只能走 move 接口；管理操作统一要求根部门 perm:manage。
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

    let raw_id = original_uri
        .path()
        .rsplit('/')
        .next()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::bad_request("部门 id 必须是整数"))?;
    let dept_id = dept_id_from_segment(raw_id)?;
    let req: UpdateDeptRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let name = req.name.trim();
    let code = req.code.trim();
    if name.is_empty() || code.is_empty() {
        return Err(AppError::bad_request("name、code 都不能为空"));
    }
    if req.status != 0 && req.status != 1 {
        return Err(AppError::bad_request("status 只能是 0 或 1"));
    }
    let leader_id = if req.leader_id.is_null() {
        None
    } else {
        Some(
            req.leader_id
                .as_i64()
                .filter(|id| *id > 0)
                .ok_or_else(|| AppError::bad_request("leader_id 必须是员工 id 或 null"))?,
        )
    };

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = dept::find(&tx, session.tenant_id, dept_id)?
        .ok_or_else(|| AppError::not_found("部门不存在"))?;
    if let Some(employee_id) = leader_id
        && !dept::employee_exists(&tx, session.tenant_id, employee_id)?
    {
        return Err(AppError::not_found("负责人不存在或不属于当前租户"));
    }
    if dept::code_exists(&tx, session.tenant_id, code, dept_id)? {
        return Err(AppError::conflict(&format!("部门编码 {code} 已存在")));
    }
    if dept::sibling_name_exists(&tx, session.tenant_id, target.parent_id, name, dept_id)? {
        return Err(AppError::conflict(&format!("同级部门名称 {name} 已存在")));
    }

    let mut changes = target.clone();
    changes.name = name.to_string();
    changes.code = code.to_string();
    changes.sort_no = req.sort_no;
    changes.leader_id = leader_id;
    changes.status = req.status;
    dept::update(&tx, &changes)?;
    let detail = json!({
        "name": name,
        "code": code,
        "sort_no": req.sort_no,
        "leader_id": leader_id,
        "status": req.status,
        "parent_id": target.parent_id,
    })
    .to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "dept.update",
        &format!("dept:{dept_id}"),
        &detail,
    )?;
    tx.commit()?;

    let updated = dept::find(&conn, session.tenant_id, dept_id)?
        .ok_or_else(|| AppError::internal("部门更新后查询失败".to_string()))?;
    Ok(view::ok(dept_json(&updated)))
}

/// DELETE /api/v1/depts/{id}：删除无子部门、无在职员工的非根部门。
/// 成功时部门授权由数据库级联清理；管理操作要求根部门 perm:manage。
pub async fn delete(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let raw_id = original_uri
        .path()
        .rsplit('/')
        .next()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::bad_request("部门 id 必须是整数"))?;
    let dept_id = dept_id_from_segment(raw_id)?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = dept::find(&tx, session.tenant_id, dept_id)?
        .ok_or_else(|| AppError::not_found("部门不存在"))?;
    if target.parent_id.is_none() {
        return Err(AppError::conflict("租户根部门不能删除"));
    }
    if dept::has_children(&tx, session.tenant_id, dept_id)? {
        return Err(AppError::conflict("部门仍有下级部门，不能删除"));
    }
    if dept::has_employees(&tx, session.tenant_id, dept_id, true)? {
        return Err(AppError::conflict("部门仍有在职员工，不能删除"));
    }

    let deleted = dept::delete(&tx, session.tenant_id, dept_id)?;
    if deleted == 0 {
        return Err(AppError::not_found("部门不存在"));
    }
    let detail = json!({
        "name": target.name,
        "code": target.code,
        "parent_id": target.parent_id,
    })
    .to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "dept.delete",
        &format!("dept:{dept_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(Value::Null))
}

/// 移动部门请求。新父部门必须显式提供；不接受 tenant_id 等额外字段。
#[derive(Deserialize)]
pub struct MoveDeptRequest {
    pub parent_id: i64,
}

/// POST /api/v1/depts/{id}/move：只改变目标部门的直接父级。
/// 禁止移动根部门，禁止移动到自身或后代下；管理操作要求根部门 perm:manage。
pub async fn move_dept(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let raw_path = original_uri.path();
    let path_without_action = raw_path
        .strip_suffix("/move")
        .ok_or_else(|| AppError::bad_request("移动部门路径不正确"))?;
    let raw_id = path_without_action
        .rsplit('/')
        .next()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::bad_request("部门 id 必须是整数"))?;
    let dept_id = dept_id_from_segment(raw_id)?;

    let req: MoveDeptRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = dept::find(&tx, session.tenant_id, dept_id)?
        .ok_or_else(|| AppError::not_found("部门不存在"))?;
    if target.parent_id.is_none() {
        return Err(AppError::conflict("租户根部门不能移动"));
    }
    let new_parent = dept::find(&tx, session.tenant_id, req.parent_id)?
        .ok_or_else(|| AppError::not_found("新父部门不存在或不属于当前租户"))?;
    if dept::is_in_subtree(&tx, session.tenant_id, dept_id, new_parent.id)? {
        return Err(AppError::conflict("不能把部门移动到自身或自己的下级下面"));
    }
    if dept::sibling_name_exists(
        &tx,
        session.tenant_id,
        Some(new_parent.id),
        &target.name,
        dept_id,
    )? {
        return Err(AppError::conflict(&format!(
            "新父部门下已存在同名部门 {}",
            target.name
        )));
    }

    dept::update_parent(&tx, session.tenant_id, dept_id, new_parent.id)?;
    let detail = json!({
        "name": target.name,
        "old_parent_id": target.parent_id,
        "new_parent_id": new_parent.id,
    })
    .to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "dept.move",
        &format!("dept:{dept_id}"),
        &detail,
    )?;
    tx.commit()?;

    let updated = dept::find(&conn, session.tenant_id, dept_id)?
        .ok_or_else(|| AppError::internal("部门移动后查询失败".to_string()))?;
    Ok(view::ok(dept_json(&updated)))
}
