pub mod audit;
pub mod auth;
pub mod dept;
pub mod employee;
pub mod grant;
pub mod role;
pub mod tenant;
pub mod user;

use crate::db::DbPool;
use crate::error::AppError;
use crate::view;
use axum::{Json, Router, routing};
use serde_json::json;

/// 路由表。业务接口在后续节点里逐个加在这里。
pub fn router(pool: DbPool) -> Router {
    Router::new()
        .route("/healthz", routing::get(healthz))
        .route("/api/v1/auth/login", routing::post(auth::login))
        .route("/api/v1/auth/logout", routing::post(auth::logout))
        .route("/api/v1/auth/password", routing::put(auth::change_password))
        .route("/api/v1/tenants", routing::post(tenant::create))
        .route("/api/v1/audit/logs", routing::get(audit::list))
        .route("/api/v1/users", routing::post(user::create))
        .route("/api/v1/users/{id}", routing::put(user::update))
        .route("/api/v1/me/tree", routing::get(dept::my_tree))
        .route("/api/v1/depts/tree", routing::get(dept::tree))
        .route("/api/v1/depts", routing::post(dept::create))
        .route("/api/v1/depts/{id}/move", routing::post(dept::move_dept))
        .route(
            "/api/v1/depts/{id}",
            routing::put(dept::update).delete(dept::delete),
        )
        .route("/api/v1/roles", routing::post(role::create).get(role::list))
        .route(
            "/api/v1/employees",
            routing::post(employee::create).get(employee::list),
        )
        .route(
            "/api/v1/depts/{id}/members",
            routing::get(employee::members),
        )
        .route("/api/v1/employees/import", routing::post(employee::import))
        .route("/api/v1/employees/export", routing::get(employee::export))
        .route(
            "/api/v1/employees/{id}",
            routing::put(employee::update)
                .delete(employee::delete)
                .get(employee::get),
        )
        .route(
            "/api/v1/roles/{id}",
            routing::put(role::update).delete(role::delete),
        )
        .route(
            "/api/v1/grants",
            routing::post(grant::create).get(grant::list),
        )
        .route("/api/v1/grants/who-can", routing::get(grant::who_can))
        .route("/api/v1/grants/{id}", routing::delete(grant::delete))
        .route(
            "/api/v1/me/permissions",
            routing::get(grant::my_permissions),
        )
        .route("/{*path}", routing::any(not_found))
        .with_state(pool)
}

/// 存活检查：进程能应答即视为健康。公开接口，不校验令牌，也不访问数据库。
async fn healthz() -> Json<serde_json::Value> {
    view::ok(json!({ "status": "healthy" }))
}

/// 未登记的路径统一返回 1004，与业务接口的错误格式一致
async fn not_found() -> AppError {
    AppError::not_found("接口不存在")
}
