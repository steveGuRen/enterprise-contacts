use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// 统一错误类型。每个变体对应一个错误码和一个 HTTP 状态码。
#[derive(Debug)]
pub enum AppError {
    /// 1004：对象不存在，或属于别的租户
    NotFound(String),
    /// 1009：冲突，如名称重复、有下属部门不能删
    Conflict(String),
    /// 1500：数据库错误。具体信息只写日志，不返回给调用方
    Db(rusqlite::Error),
    /// 1500：其他内部错误
    Internal(String),
}

impl AppError {
    pub fn not_found(msg: &str) -> Self {
        AppError::NotFound(msg.to_string())
    }

    pub fn conflict(msg: &str) -> Self {
        AppError::Conflict(msg.to_string())
    }

    pub fn internal(msg: String) -> Self {
        AppError::Internal(msg)
    }

    /// 返回（HTTP 状态码，业务错误码，提示信息）
    fn parts(&self) -> (StatusCode, i32, String) {
        match self {
            AppError::NotFound(msg) => (StatusCode::NOT_FOUND, 1004, msg.clone()),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, 1009, msg.clone()),
            AppError::Db(e) => {
                tracing::error!("数据库错误：{e:?}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    1500,
                    "数据库错误".to_string(),
                )
            }
            AppError::Internal(msg) => {
                tracing::error!("内部错误：{msg}");
                (StatusCode::INTERNAL_SERVER_ERROR, 1500, msg.clone())
            }
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, msg) = self.parts();
        (status, Json(json!({ "code": code, "msg": msg }))).into_response()
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self {
        AppError::Db(e)
    }
}

impl From<r2d2::Error> for AppError {
    fn from(e: r2d2::Error) -> Self {
        AppError::internal(format!("获取数据库连接失败：{e}"))
    }
}
