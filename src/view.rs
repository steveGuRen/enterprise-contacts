use axum::Json;
use serde::Serialize;

/// 统一成功响应：{"code": 0, "msg": "ok", "data": ...}
/// 没有数据可返回时传 serde_json::Value::Null。
pub fn ok<T: Serialize>(data: T) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "code": 0, "msg": "ok", "data": data }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn success_body_has_code_msg_data() {
        let Json(body) = ok(json!({ "status": "healthy" }));
        assert_eq!(
            body,
            json!({ "code": 0, "msg": "ok", "data": { "status": "healthy" } })
        );
    }

    #[test]
    fn success_body_can_carry_null_data() {
        let Json(body) = ok(serde_json::Value::Null);
        assert_eq!(body, json!({ "code": 0, "msg": "ok", "data": null }));
    }
}
