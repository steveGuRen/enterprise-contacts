use crate::auth;
use crate::db::DbPool;
use crate::error::AppError;
use crate::model::{audit, tenant, user};
use crate::view;
use axum::Json;
use axum::extract::{OriginalUri, State};
use axum::http::HeaderMap;
use serde_json::{Value, json};
use std::collections::HashMap;

/// 从 OriginalUri 的原始 query 解析参数，必须在登录和权限检查之后调用。
/// 不使用 Query 提取器，避免非法 UTF-8 在进入 handler 前被框架拒绝。
fn raw_query_map(uri: &OriginalUri) -> Result<HashMap<String, String>, AppError> {
    let Some(query) = uri.query() else {
        return Ok(HashMap::new());
    };
    let mut result = HashMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(raw_key)?;
        let value = decode_component(&raw_value.replace('+', " "))?;
        result.insert(key, value);
    }
    Ok(result)
}

fn decode_component(raw: &str) -> Result<String, AppError> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(AppError::bad_request("查询参数编码不合法"));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| AppError::bad_request("查询参数必须是 UTF-8 文本"))
}

fn positive_i64(value: Option<&String>, name: &str) -> Result<Option<i64>, AppError> {
    value
        .map(|raw| {
            raw.parse::<i64>()
                .ok()
                .filter(|number| *number >= 1)
                .ok_or_else(|| AppError::bad_request(&format!("{name} 必须是正整数")))
        })
        .transpose()
}

fn pagination(query: &HashMap<String, String>) -> Result<(i64, i64), AppError> {
    let page = positive_i64(query.get("page"), "page")?.unwrap_or(1);
    let page_size = match query.get("page_size") {
        Some(value) => value
            .parse::<i64>()
            .ok()
            .filter(|size| (1..=100).contains(size))
            .ok_or_else(|| AppError::bad_request("page_size 必须是 1–100 的整数"))?,
        None => 20,
    };
    Ok((page, page_size))
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn valid_date(year: i64, month: i64, day: i64) -> bool {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => unreachable!(),
    };
    day <= days
}

/// 接受 `YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM:SS`（也可用 T 分隔），统一为 UTC 文本。
/// 日期在 start/end 中分别展开为当天 00:00:00 / 23:59:59，由调用方决定。
fn normalize_time(raw: &str, end_of_day: bool) -> Result<String, AppError> {
    let bytes = raw.as_bytes();
    let valid_layout = match bytes.len() {
        10 => true,
        19 => bytes[10] == b' ' || bytes[10] == b'T',
        _ => false,
    };
    if !valid_layout
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || bytes[4] != b'-'
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || bytes[7] != b'-'
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err(AppError::bad_request(
            "时间格式必须是 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS（UTC）",
        ));
    }
    let year = raw[0..4].parse::<i64>().unwrap();
    let month = raw[5..7].parse::<i64>().unwrap();
    let day = raw[8..10].parse::<i64>().unwrap();
    if !valid_date(year, month, day) {
        return Err(AppError::bad_request("时间中的日期不合法"));
    }

    if bytes.len() == 10 {
        return Ok(format!(
            "{raw} {}",
            if end_of_day { "23:59:59" } else { "00:00:00" }
        ));
    }
    if bytes[13] != b':'
        || bytes[16] != b':'
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return Err(AppError::bad_request(
            "时间格式必须是 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS（UTC）",
        ));
    }
    let hour = raw[11..13].parse::<i64>().unwrap();
    let minute = raw[14..16].parse::<i64>().unwrap();
    let second = raw[17..19].parse::<i64>().unwrap();
    if hour > 23 || minute > 59 || second > 59 {
        return Err(AppError::bad_request("时间中的时分秒不合法"));
    }
    Ok(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
    ))
}

fn time_filter(
    query: &HashMap<String, String>,
    canonical: &str,
    alias: &str,
    end_of_day: bool,
) -> Result<Option<String>, AppError> {
    match (query.get(canonical), query.get(alias)) {
        (Some(_), Some(_)) => Err(AppError::bad_request(&format!(
            "{canonical} 与 {alias} 只能提供一个"
        ))),
        (Some(value), None) | (None, Some(value)) => {
            if value.is_empty() {
                return Err(AppError::bad_request(&format!("{canonical} 不能为空")));
            }
            normalize_time(value, end_of_day).map(Some)
        }
        (None, None) => Ok(None),
    }
}

/// GET /api/v1/audit/logs：查询当前租户的审计日志。
/// 需要当前租户根部门上的 perm:manage；只读，不写审计。
pub async fn list(
    State(pool): State<DbPool>,
    headers: HeaderMap,
    original_uri: OriginalUri,
) -> Result<Json<Value>, AppError> {
    let conn = pool.get()?;
    let session = auth::current_user(&conn, &headers)?;
    let root_dept_id = tenant::root_dept_id(&conn, session.tenant_id)?;
    auth::require_permission(&conn, &session, "perm:manage", root_dept_id)?;

    // 鉴权通过后才解析原始 query，非法 UTF-8 编码不会抢先返回框架 400。
    let query = raw_query_map(&original_uri)?;
    let (page, page_size) = pagination(&query)?;
    let user_id = positive_i64(query.get("user_id"), "user_id")?;
    let action = match query.get("action") {
        Some(value) => {
            let action = value.trim();
            if action.is_empty() {
                return Err(AppError::bad_request("action 不能为空"));
            }
            Some(action.to_string())
        }
        None => None,
    };
    let start_time = time_filter(&query, "start_time", "from", false)?;
    let end_time = time_filter(&query, "end_time", "to", true)?;
    if let (Some(start), Some(end)) = (&start_time, &end_time)
        && start > end
    {
        return Err(AppError::bad_request("start_time 不能晚于 end_time"));
    }
    if let Some(user_id) = user_id {
        let exists = user::find_managed_user(&conn, session.tenant_id, user_id)?.is_some();
        if !exists {
            return Err(AppError::not_found("操作人不存在或不属于当前租户"));
        }
    }

    let filter = audit::AuditFilter {
        user_id,
        action: action.as_deref(),
        start_time: start_time.as_deref(),
        end_time: end_time.as_deref(),
    };
    let total = audit::count_filtered(&conn, session.tenant_id, &filter)?;
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page 过大"))?;
    let logs = audit::list_filtered(&conn, session.tenant_id, &filter, page_size, offset)?;
    let items = logs
        .iter()
        .map(|log| {
            json!({
                "id": log.id,
                "user_id": log.user_id,
                "action": log.action,
                "target": log.target,
                "detail": log.detail,
                "created_at": log.created_at,
            })
        })
        .collect::<Vec<_>>();

    Ok(view::ok(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dates_and_datetimes() {
        assert_eq!(
            normalize_time("2026-01-02", false).unwrap(),
            "2026-01-02 00:00:00"
        );
        assert_eq!(
            normalize_time("2026-01-02", true).unwrap(),
            "2026-01-02 23:59:59"
        );
        assert_eq!(
            normalize_time("2026-02-03T04:05:06", false).unwrap(),
            "2026-02-03 04:05:06"
        );
        assert_eq!(
            normalize_time("2024-02-29 23:59:59", false).unwrap(),
            "2024-02-29 23:59:59"
        );
        for invalid in [
            "",
            "2026-02-29",
            "2025-02-29",
            "2026-13-01",
            "2026-01-32",
            "2026-01-01 24:00:00",
            "2026-01-01 12:60:00",
            "2026-01-01 12:00:60",
            "2026-01-01T12:00",
            "2026-01-01 12:00:00Z",
        ] {
            assert!(normalize_time(invalid, false).is_err(), "应拒绝 {invalid}");
        }
    }

    #[test]
    fn parses_pagination_only_after_caller_authentication() {
        let query = HashMap::new();
        assert_eq!(pagination(&query).unwrap(), (1, 20));
        let query = HashMap::from([
            ("page".into(), "3".into()),
            ("page_size".into(), "100".into()),
        ]);
        assert_eq!(pagination(&query).unwrap(), (3, 100));
        for (key, value) in [
            ("page", "0"),
            ("page", "-1"),
            ("page", "1.5"),
            ("page_size", "0"),
            ("page_size", "101"),
            ("page_size", "x"),
        ] {
            let query = HashMap::from([(key.into(), value.into())]);
            assert!(pagination(&query).is_err(), "应拒绝 {key}={value}");
        }
    }
}
