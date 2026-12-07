use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, grant, tenant, user::Session};
use crate::view;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::http::HeaderMap;
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Deserialize)]
pub struct CreateGrantRequest {
    pub user_id: i64,
    pub role_id: i64,
    pub dept_id: i64,
    pub scope: i64,
}

/// 从原始 URI 取查询参数；解析发生在鉴权之后。同名参数最多出现一次，避免歧义。
fn query_value(uri: &OriginalUri, key: &str) -> Result<Option<String>, AppError> {
    let Some(query) = uri.path_and_query().and_then(|q| q.query()) else {
        return Ok(None);
    };
    let mut values = form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned());
    let value = values.next();
    if values.next().is_some() {
        return Err(AppError::bad_request(&format!("{key} 只能出现一次")));
    }
    Ok(value)
}

fn optional_i64(uri: &OriginalUri, key: &str) -> Result<Option<i64>, AppError> {
    query_value(uri, key)?
        .map(|value| {
            value
                .parse::<i64>()
                .map_err(|_| AppError::bad_request(&format!("{key} 必须是整数")))
        })
        .transpose()
}

fn required_i64(uri: &OriginalUri, key: &str) -> Result<i64, AppError> {
    optional_i64(uri, key)?.ok_or_else(|| AppError::bad_request(&format!("缺少参数 {key}")))
}

fn path_id(uri: &OriginalUri, label: &str) -> Result<i64, AppError> {
    let raw = uri
        .path()
        .rsplit('/')
        .next()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| AppError::bad_request(&format!("{label} 必须是整数")))?;
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| AppError::bad_request(&format!("{label} 必须是整数")))?;
    decoded
        .parse()
        .map_err(|_| AppError::bad_request(&format!("{label} 必须是整数")))
}

fn require_root_manage(conn: &rusqlite::Connection, session: &Session) -> Result<(), AppError> {
    let root = tenant::root_dept_id(conn, session.tenant_id)?;
    auth::require_permission(conn, session, "perm:manage", root)
}

fn grant_json(g: &grant::GrantView) -> Value {
    json!({
        "id": g.id,
        "user_id": g.user_id,
        "username": g.username,
        "role_id": g.role_id,
        "role_name": g.role_name,
        "dept_id": g.dept_id,
        "dept_name": g.dept_name,
        "scope": g.scope,
        "created_by": g.created_by,
        "created_at": g.created_at,
    })
}

/// POST /api/v1/grants：给本租户用户授予某个角色在部门上的权限。
pub async fn create(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    require_root_manage(&conn, &session)?;

    let req: CreateGrantRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::bad_request(&format!("请求体格式错误：{e}")))?;
    if req.scope != 1 && req.scope != 2 {
        return Err(AppError::bad_request(
            "scope 只能是 1（仅本部门）或 2（含子树）",
        ));
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    grant::validate_targets(
        &tx,
        session.tenant_id,
        req.user_id,
        req.role_id,
        req.dept_id,
    )?;
    if grant::duplicate_exists(
        &tx,
        session.tenant_id,
        req.user_id,
        req.role_id,
        req.dept_id,
        req.scope,
    )? {
        return Err(AppError::conflict("相同用户、角色、部门和范围的授权已存在"));
    }
    let id = grant::insert(
        &tx,
        session.tenant_id,
        req.user_id,
        req.role_id,
        req.dept_id,
        req.scope,
        session.user_id,
    )?;
    let detail = json!({
        "user_id": req.user_id,
        "role_id": req.role_id,
        "dept_id": req.dept_id,
        "scope": req.scope,
    })
    .to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "grant.create",
        &format!("grant:{id}"),
        &detail,
    )?;
    tx.commit()?;

    Ok(view::ok(json!({ "id": id })))
}

/// DELETE /api/v1/grants/{id}：回收授权。
pub async fn delete(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let mut conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    require_root_manage(&conn, &session)?;
    let id = path_id(&uri, "授权 id")?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = grant::find_target(&tx, session.tenant_id, id)?
        .ok_or_else(|| AppError::not_found("授权不存在"))?;
    let deleted = grant::delete(&tx, session.tenant_id, id)?;
    if deleted == 0 {
        return Err(AppError::not_found("授权不存在"));
    }
    let detail = json!({
        "user_id": target.0,
        "role_id": target.1,
        "dept_id": target.2,
        "scope": target.3,
    })
    .to_string();
    audit::insert(
        &tx,
        session.tenant_id,
        Some(session.user_id),
        "grant.delete",
        &format!("grant:{id}"),
        &detail,
    )?;
    tx.commit()?;
    Ok(view::ok(Value::Null))
}

/// GET /api/v1/grants?user_id=：授权列表，附带用户名、角色名、部门名。
pub async fn list(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    require_root_manage(&conn, &session)?;
    let user_id = optional_i64(&uri, "user_id")?;
    if let Some(user_id) = user_id {
        let count: i64 = conn.query_row(
            "SELECT count(*) FROM user WHERE id = ?1 AND tenant_id = ?2",
            rusqlite::params![user_id, session.tenant_id],
            |r| r.get(0),
        )?;
        if count == 0 {
            return Err(AppError::not_found("用户不存在"));
        }
    }
    let items = grant::list(&conn, session.tenant_id, user_id)?
        .iter()
        .map(grant_json)
        .collect::<Vec<_>>();
    Ok(view::ok(json!({ "items": items })))
}

/// GET /api/v1/grants/who-can?dept_id=&code=：某部门上拥有指定权限的用户。
pub async fn who_can(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    require_root_manage(&conn, &session)?;
    let dept_id = required_i64(&uri, "dept_id")?;
    let code = query_value(&uri, "code")?
        .filter(|c| !c.trim().is_empty())
        .ok_or_else(|| AppError::bad_request("缺少参数 code"))?;
    let code = code.trim().to_owned();

    let dept_count: i64 = conn.query_row(
        "SELECT count(*) FROM dept WHERE id = ?1 AND tenant_id = ?2",
        rusqlite::params![dept_id, session.tenant_id],
        |r| r.get(0),
    )?;
    if dept_count == 0 {
        return Err(AppError::not_found("部门不存在"));
    }
    let permission_count: i64 = conn.query_row(
        "SELECT count(*) FROM permission WHERE code = ?1",
        rusqlite::params![code],
        |r| r.get(0),
    )?;
    if permission_count == 0 {
        return Err(AppError::bad_request("权限码不存在"));
    }

    let items = grant::who_can(&conn, session.tenant_id, dept_id, &code)?
        .into_iter()
        .map(|(user_id, username, employee_id)| {
            json!({ "user_id": user_id, "username": username, "employee_id": employee_id })
        })
        .collect::<Vec<_>>();
    Ok(view::ok(json!({ "items": items })))
}

/// GET /api/v1/me/permissions：当前用户全部有效权限，按权限码合并部门列表。
pub async fn my_permissions(
    State(pool): State<DbPool>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let mut grouped: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for (code, dept_id) in grant::effective_permissions(&conn, session.tenant_id, session.user_id)?
    {
        grouped.entry(code).or_default().push(dept_id);
    }
    let items = grouped
        .into_iter()
        .map(|(code, dept_ids)| json!({ "code": code, "dept_ids": dept_ids }))
        .collect::<Vec<_>>();
    Ok(view::ok(json!({ "items": items })))
}
