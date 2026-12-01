use crate::db::DbPool;
use crate::error::AppError;
use axum::{Router, routing::any};

/// 路由表。业务接口在后续节点里逐个加在这里。
pub fn router(pool: DbPool) -> Router {
    Router::new()
        .route("/{*path}", any(not_found))
        .with_state(pool)
}

/// 未登记的路径统一返回 1004，与业务接口的错误格式一致
async fn not_found() -> AppError {
    AppError::not_found("接口不存在")
}
