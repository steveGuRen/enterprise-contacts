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
#[allow(dead_code)] // 节点 24–27 起由路径接口复用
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
