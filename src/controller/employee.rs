use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, employee, tenant};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

/// 从 OriginalUri 的原始 query 解析表单参数，在鉴权后调用。
/// 非法 percent-encoding 或非 UTF-8 键值统一按参数错误处理，不让框架提前返回 400。
pub fn raw_query_map(uri: &OriginalUri) -> Result<HashMap<String, String>, AppError> {
    let Some(query) = uri.query() else {
        return Ok(HashMap::new());
    };
    let mut result = HashMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_encoding::percent_decode_str(raw_key)
            .decode_utf8()
            .map_err(|_| AppError::bad_request("查询参数编码不合法"))?;
        let raw_value = raw_value.replace('+', " ");
        let value = percent_encoding::percent_decode_str(&raw_value)
            .decode_utf8()
            .map_err(|_| AppError::bad_request("查询参数编码不合法"))?;
        result.insert(key.into_owned(), value.into_owned());
    }
    Ok(result)
}

/// 分页参数：默认 1/20，page_size 最大 100；非整数、0、负数均为 1000。
pub fn pagination(query: &HashMap<String, String>) -> Result<(i64, i64), AppError> {
    let page = match query.get("page") {
        Some(value) => value
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| AppError::bad_request("page 必须是正整数"))?,
        None => 1,
    };
    let page_size = match query.get("page_size") {
        Some(value) => value
            .parse::<i64>()
            .ok()
            .filter(|v| (1..=100).contains(v))
            .ok_or_else(|| AppError::bad_request("page_size 必须是 1–100 的整数"))?,
        None => 20,
    };
    Ok((page, page_size))
}

/// 员工/成员列表统一的员工 JSON，不含时间戳和 tenant_id。
pub fn employee_json(employee: &employee::Employee, dept_name: &str) -> Value {
    json!({
        "id": employee.id,
        "emp_no": employee.emp_no,
        "name": employee.name,
        "pinyin_full": employee.pinyin_full,
        "pinyin_abbr": employee.pinyin_abbr,
        "mobile": employee.mobile,
        "email": employee.email,
        "title": employee.title,
        "dept_id": employee.dept_id,
        "dept_name": dept_name,
        "status": employee.status,
    })
}

/// 创建员工请求。tenant_id 即使出现也忽略；可选文本缺省为空字符串。
#[derive(Deserialize)]
pub struct CreateEmployeeRequest {
    pub emp_no: String,
    pub name: String,
    #[serde(default)]
    pub mobile: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub dept_id: i64,
}

fn optional_text(value: Option<String>) -> String {
    value.unwrap_or_default().trim().to_string()
}

/// 从原始 URI 指定位置解析整数 id，避免 Path<String> 在鉴权前做 UTF-8 校验。
pub fn path_id(uri: &OriginalUri, position_from_end: usize, label: &str) -> Result<i64, AppError> {
    let segment = uri
        .path()
        .trim_end_matches('/')
        .split('/')
        .rev()
        .nth(position_from_end)
        .filter(|segment| !segment.is_empty())
        .ok_or_else(|| AppError::bad_request(&format!("{label} id 必须是整数")))?;
    let decoded = percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .map_err(|_| AppError::bad_request(&format!("{label} id 必须是整数")))?;
    decoded
        .parse()
        .map_err(|_| AppError::bad_request(&format!("{label} id 必须是整数")))
}

/// POST /api/v1/employees：在当前租户创建在职员工。
/// 按本次约定，写操作统一要求根部门 perm:manage，而不是所属部门 contact:write。
pub async fn create(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    // 先鉴权，后解析 body，保证非法 UTF-8 不会抢先变成框架 400。
    let req: CreateEmployeeRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    let emp_no = req.emp_no.trim();
    let name = req.name.trim();
    if emp_no.is_empty() || name.is_empty() {
        return Err(AppError::bad_request("emp_no、name 不能为空"));
    }

    let input = employee::EmployeeInput {
        emp_no: emp_no.to_string(),
        name: name.to_string(),
        mobile: optional_text(req.mobile),
        email: optional_text(req.email),
        title: optional_text(req.title),
        dept_id: req.dept_id,
    };

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    employee::ensure_dept(&tx, session.tenant_id, input.dept_id)?;
    if employee::emp_no_exists(&tx, session.tenant_id, &input.emp_no, None)? {
        return Err(AppError::conflict(&format!("工号 {} 已存在", input.emp_no)));
    }
    let employee_id = employee::create(&tx, session.tenant_id, &input)?;
    // 审计只记录对象 id，不记录姓名、手机号、邮箱或工号。
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "employee.create",
        &format!("employee:{employee_id}"),
        "{}",
    )?;
    tx.commit()?;

    Ok(view::ok(json!({ "id": employee_id })))
}

/// 更新员工请求。所有字段可选，但至少提供一项；未提供的字段保留原值。
#[derive(Deserialize)]
pub struct UpdateEmployeeRequest {
    pub emp_no: Option<String>,
    pub name: Option<String>,
    pub mobile: Option<String>,
    pub email: Option<String>,
    pub title: Option<String>,
    pub dept_id: Option<i64>,
}

/// PUT /api/v1/employees/{id}：局部更新本租户员工资料。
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

    let employee_id = path_id(&original_uri, 0, "员工")?;
    let req: UpdateEmployeeRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    if req.emp_no.is_none()
        && req.name.is_none()
        && req.mobile.is_none()
        && req.email.is_none()
        && req.title.is_none()
        && req.dept_id.is_none()
    {
        return Err(AppError::bad_request("至少提供一个待更新字段"));
    }
    if req.emp_no.as_deref().is_some_and(|v| v.trim().is_empty())
        || req.name.as_deref().is_some_and(|v| v.trim().is_empty())
    {
        return Err(AppError::bad_request("emp_no、name 不能为空"));
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = employee::find(&tx, session.tenant_id, employee_id)?
        .ok_or_else(|| AppError::not_found("员工不存在"))?;

    let emp_no = req
        .emp_no
        .as_deref()
        .map(str::trim)
        .unwrap_or(&target.emp_no);
    let name = req.name.as_deref().map(str::trim).unwrap_or(&target.name);
    let mobile = req
        .mobile
        .as_deref()
        .map(str::trim)
        .unwrap_or(&target.mobile);
    let email = req.email.as_deref().map(str::trim).unwrap_or(&target.email);
    let title = req.title.as_deref().map(str::trim).unwrap_or(&target.title);
    let dept_id = req.dept_id.unwrap_or(target.dept_id);

    employee::ensure_dept(&tx, session.tenant_id, dept_id)?;
    if employee::emp_no_exists(&tx, session.tenant_id, emp_no, Some(employee_id))? {
        return Err(AppError::conflict(&format!("工号 {emp_no} 已存在")));
    }
    let (pinyin_full, pinyin_abbr) = employee::pinyin_fields(name);
    let updated = employee::update_profile(
        &tx,
        session.tenant_id,
        employee_id,
        emp_no,
        name,
        &pinyin_full,
        &pinyin_abbr,
        mobile,
        email,
        title,
        dept_id,
    )?;
    if updated == 0 {
        return Err(AppError::not_found("员工不存在"));
    }

    let mut changes = Vec::new();
    for (provided, field) in [
        (req.emp_no.is_some(), "emp_no"),
        (req.name.is_some(), "name"),
        (req.mobile.is_some(), "mobile"),
        (req.email.is_some(), "email"),
        (req.title.is_some(), "title"),
        (req.dept_id.is_some(), "dept_id"),
    ] {
        if provided {
            changes.push(field);
        }
    }
    let detail = json!({ "changes": changes }).to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "employee.update",
        &format!("employee:{employee_id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(json!({ "id": employee_id })))
}

/// DELETE /api/v1/employees/{id}：把本租户员工标记为离职（软删除）。
/// 重复删除已经离职的员工幂等成功，不重复写审计；行及其他字段保持不变。
pub async fn delete(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    let employee_id = path_id(&original_uri, 0, "员工")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = employee::find(&tx, session.tenant_id, employee_id)?
        .ok_or_else(|| AppError::not_found("员工不存在"))?;

    if target.status == 1 {
        let updated = employee::mark_left(&tx, session.tenant_id, employee_id)?;
        if updated == 0 {
            return Err(AppError::not_found("员工不存在"));
        }
        audit::insert(
            &tx,
            session.tenant_id,
            Some(session.user_id),
            "employee.delete",
            &format!("employee:{employee_id}"),
            "{}",
        )?;
        tx.commit()?;
    } else {
        // 已离职员工重复删除：成功且不再写审计，事务无需提交。
        drop(tx);
    }

    Ok(view::ok(Value::Null))
}

/// GET /api/v1/employees/{id}：返回当前用户可见的员工详情及部门名。
/// 没有任何 contact:read 授权时 1003；有该权限但目标不可见、不存在或跨租户时 1004。
pub async fn get(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    if employee::permission_grant_count(&conn, session.tenant_id, session.user_id, "contact:read")?
        == 0
    {
        return Err(AppError::forbidden("无权限：需要权限 contact:read"));
    }
    let employee_id = path_id(&original_uri, 0, "员工")?;

    let (employee, dept_name) = employee::find_visible_with_dept(
        &conn,
        session.tenant_id,
        session.user_id,
        "contact:read",
        employee_id,
    )?
    .ok_or_else(|| AppError::not_found("员工不存在或不在可见范围"))?;
    Ok(view::ok(employee_json(&employee, &dept_name)))
}

/// GET /api/v1/depts/{id}/members：直接挂载于本部门的在职可见员工，分页按 id 升序。
/// 部门不存在、跨租户或同租户但不可见均返回 1004；完全没有 contact:read 返回 1003。
pub async fn members(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    if employee::permission_grant_count(&conn, session.tenant_id, session.user_id, "contact:read")?
        == 0
    {
        return Err(AppError::forbidden("无权限：需要权限 contact:read"));
    }
    // /api/v1/depts/{id}/members 最后一段是 members，id 在倒数第二段。
    let dept_id = path_id(&original_uri, 1, "部门")?;
    let query = raw_query_map(&original_uri)?;
    let (page, page_size) = pagination(&query)?;

    employee::ensure_dept(&conn, session.tenant_id, dept_id)?;
    if !employee::dept_visible(
        &conn,
        session.tenant_id,
        session.user_id,
        "contact:read",
        dept_id,
    )? {
        return Err(AppError::not_found("部门不存在或不在可见范围"));
    }
    let total = employee::count_members(
        &conn,
        session.tenant_id,
        session.user_id,
        "contact:read",
        dept_id,
    )?;
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page 过大"))?;
    let rows = employee::list_members(
        &conn,
        session.tenant_id,
        session.user_id,
        "contact:read",
        dept_id,
        page_size,
        offset,
    )?;
    let items = rows
        .iter()
        .map(|(employee, dept_name)| employee_json(employee, dept_name))
        .collect::<Vec<_>>();
    Ok(view::ok(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

/// GET /api/v1/employees：搜索当前用户可见的在职员工。
/// dept_id 是精确部门过滤；q 是姓名/全拼/缩写/工号前缀或手机后四位，各字段 OR。
pub async fn list(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    if employee::permission_grant_count(&conn, session.tenant_id, session.user_id, "contact:read")?
        == 0
    {
        return Err(AppError::forbidden("无权限：需要权限 contact:read"));
    }

    let query = raw_query_map(&original_uri)?;
    let (page, page_size) = pagination(&query)?;
    let q = query
        .get("q")
        .map(|value| value.trim().to_lowercase())
        .unwrap_or_default();
    let dept_id = match query.get("dept_id") {
        Some(value) => {
            let id = value
                .parse::<i64>()
                .ok()
                .filter(|id| *id > 0)
                .ok_or_else(|| AppError::bad_request("dept_id 必须是正整数"))?;
            // 显式部门过滤仍检查租户；同租户范围外则由可见 CTE 得到空结果。
            employee::ensure_dept(&conn, session.tenant_id, id)?;
            Some(id)
        }
        None => None,
    };
    let filter = employee::EmployeeFilter { q, dept_id };

    let total = employee::count_search(
        &conn,
        session.tenant_id,
        session.user_id,
        "contact:read",
        &filter,
    )?;
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page 过大"))?;
    let rows = employee::search(
        &conn,
        session.tenant_id,
        session.user_id,
        "contact:read",
        &filter,
        page_size,
        offset,
    )?;
    let items = rows
        .iter()
        .map(|(employee, dept_name)| employee_json(employee, dept_name))
        .collect::<Vec<_>>();
    Ok(view::ok(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}
