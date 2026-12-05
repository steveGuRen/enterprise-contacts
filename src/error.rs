use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// 统一错误类型。每个变体对应一个错误码和一个 HTTP 状态码。
#[derive(Debug)]
pub enum AppError {
    /// 1000：参数错误
    BadRequest(String),
    /// 1001：未登录、令牌无效或已过期、账号已被停用
    Unauthorized(String),
    /// 1003：无权限
    Forbidden(String),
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
    pub fn bad_request(msg: &str) -> Self {
        AppError::BadRequest(msg.to_string())
    }

    pub fn unauthorized(msg: &str) -> Self {
        AppError::Unauthorized(msg.to_string())
    }

    pub fn forbidden(msg: &str) -> Self {
        AppError::Forbidden(msg.to_string())
    }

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
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, 1000, msg.clone()),
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, 1001, msg.clone()),
            AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, 1003, msg.clone()),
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
        // SQLite 的扩展错误码：2067 = SQLITE_CONSTRAINT_UNIQUE。
        // 只把唯一约束冲突映射为 1009；NOT NULL、外键等其他约束错误仍是 1500，
        // 避免把程序错误或数据损坏误报成「名称重复」。
        if let rusqlite::Error::SqliteFailure(ref err, _) = e
            && err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        {
            tracing::warn!("唯一约束冲突：{e:?}");
            return AppError::conflict("数据已存在或与现有记录冲突");
        }
        AppError::Db(e)
    }
}

impl From<r2d2::Error> for AppError {
    fn from(e: r2d2::Error) -> Self {
        AppError::internal(format!("获取数据库连接失败：{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    /// 把错误转成响应，返回（HTTP 状态码, 响应体 JSON）
    async fn respond(err: AppError) -> (StatusCode, serde_json::Value) {
        let response = err.into_response();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn each_variant_has_its_own_status_and_code() {
        let cases = [
            (AppError::bad_request("x"), StatusCode::BAD_REQUEST, 1000),
            (AppError::unauthorized("x"), StatusCode::UNAUTHORIZED, 1001),
            (AppError::forbidden("x"), StatusCode::FORBIDDEN, 1003),
            (AppError::not_found("x"), StatusCode::NOT_FOUND, 1004),
            (AppError::conflict("x"), StatusCode::CONFLICT, 1009),
            (
                AppError::internal("x".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
                1500,
            ),
        ];
        for (err, status, code) in cases {
            let (got_status, body) = respond(err).await;
            assert_eq!(got_status, status);
            assert_eq!(body, json!({ "code": code, "msg": "x" }));
        }
    }

    #[tokio::test]
    async fn database_error_detail_is_not_returned() {
        let (status, body) = respond(AppError::Db(rusqlite::Error::InvalidQuery)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, json!({ "code": 1500, "msg": "数据库错误" }));
    }

    #[test]
    fn only_sqlite_unique_conflicts_become_1009() {
        let unique = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE),
            None,
        );
        assert!(matches!(AppError::from(unique), AppError::Conflict(_)));

        let not_null = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL),
            None,
        );
        assert!(matches!(AppError::from(not_null), AppError::Db(_)));
    }

    #[test]
    fn real_sqlite_unique_violation_is_mapped_to_conflict() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE t (code TEXT NOT NULL UNIQUE);
             INSERT INTO t (code) VALUES ('same');",
        )
        .unwrap();
        let err = conn
            .execute("INSERT INTO t (code) VALUES ('same')", [])
            .unwrap_err();
        assert!(matches!(AppError::from(err), AppError::Conflict(_)));
    }
}
