//! SQL 日志（S1 节点）：把每条执行完的 SQL 打进日志。
//! 只打印 SQL 文本和耗时，不打印绑定参数——参数里可能有密码哈希、令牌等敏感值，
//! SQL 文本里只有 `?1` 占位符，不会泄漏。
//!
//! 用法：连接池的每个连接建立后调用 [`install`]，之后这条连接上的每条 SQL
//! （读、写、PRAGMA）执行完都会触发一次日志，target 为 `sql`，级别 info。
//! 关闭方式：`RUST_LOG=info,sql=off`。

use std::borrow::Cow;

use rusqlite::Connection;
use rusqlite::trace::{TraceEvent, TraceEventCodes};

/// SQL 文本超过这个字符数时截断，避免超长语句刷爆日志
const MAX_SQL_LEN: usize = 200;

/// 给一条连接安装 SQL 日志钩子。
pub fn install(conn: &mut Connection) -> rusqlite::Result<()> {
    // 只订阅 PROFILE 事件（语句执行完时触发，带耗时）。
    // stmt.sql() 返回未展开参数的 SQL 文本（`?1` 占位符），不含绑定值
    conn.trace_v2(
        TraceEventCodes::SQLITE_TRACE_PROFILE,
        Some(|event: TraceEvent<'_>| {
            if let TraceEvent::Profile(stmt, duration) = event {
                let sql = stmt.sql();
                // execute_batch 这类多语句执行会产生空片段，不值得打一行日志
                if sql.trim().is_empty() {
                    return;
                }
                tracing::info!(target: "sql", "{} 微秒 {}", duration.as_micros(), truncate(&sql));
            }
        }),
    )
}

/// SQL 文本超过 [`MAX_SQL_LEN`] 个字符时截断并加省略号；按字符边界切，不会切出半个多字节字符。
/// 多行 SQL 先把换行折叠成空格——保证一条 SQL 在日志里只占一行，续行不会丢失时间戳和 target 前缀。
fn truncate(sql: &str) -> Cow<'_, str> {
    let folded: Cow<'_, str> = if sql.contains('\n') || sql.contains('\r') {
        Cow::Owned(sql.lines().map(str::trim).collect::<Vec<_>>().join(" "))
    } else {
        Cow::Borrowed(sql)
    };
    if folded.chars().count() <= MAX_SQL_LEN {
        return folded;
    }
    let end = folded
        .char_indices()
        .nth(MAX_SQL_LEN)
        .map(|(i, _)| i)
        .unwrap_or(folded.len());
    Cow::Owned(format!("{}……", &folded[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 短文本原样返回() {
        let sql = "SELECT 1";
        assert!(matches!(truncate(sql), Cow::Borrowed("SELECT 1")));
    }

    #[test]
    fn 恰好二百字符不截断() {
        let sql = "a".repeat(MAX_SQL_LEN);
        assert!(matches!(truncate(&sql), Cow::Borrowed(_)));
    }

    #[test]
    fn 超长文本截断到二百字符加省略号() {
        let sql = "b".repeat(MAX_SQL_LEN + 10);
        let out = truncate(&sql);
        let Cow::Owned(out) = out else {
            panic!("应当截断为 Owned")
        };
        assert_eq!(out.chars().count(), MAX_SQL_LEN + 2); // 200 字符 + 2 个省略号字符
        assert!(out.ends_with("……"));
    }

    #[test]
    fn 截断不切出半个多字节字符() {
        // 201 个汉字：第 200 个字符是汉字，截断点必须落在它的边界上
        let sql = "汉".repeat(MAX_SQL_LEN + 1);
        let out = truncate(&sql);
        assert!(matches!(out, Cow::Owned(_)));
        assert_eq!(out.chars().count(), MAX_SQL_LEN + 2);
        assert!(out.starts_with(&"汉".repeat(MAX_SQL_LEN)));
    }

    #[test]
    fn 多行_sql_折叠成一行() {
        let sql = "INSERT INTO tenant (code, name)\n  VALUES (?1, ?2)\n  RETURNING id";
        let out = truncate(sql);
        assert!(!out.contains('\n'), "输出里不能有换行：{out}");
        assert!(!out.contains('\r'), "输出里不能有回车：{out}");
        // 行内的缩进被去掉，但同一行内部的空格保持原样
        assert!(out.contains("INSERT INTO tenant (code, name) VALUES (?1, ?2) RETURNING id"));
    }

    #[test]
    fn 超长的多行_sql_折叠后再截断() {
        let sql = format!("SELECT *\n  FROM t\n  WHERE {}", "x".repeat(MAX_SQL_LEN));
        let out = truncate(&sql);
        let Cow::Owned(out) = out else {
            panic!("应当截断为 Owned")
        };
        assert!(!out.contains('\n'), "折叠后仍要单行：{out}");
        assert_eq!(out.chars().count(), MAX_SQL_LEN + 2);
        assert!(out.ends_with("……"));
    }

    #[test]
    fn 单行_sql_不受折叠影响() {
        let sql = "SELECT 1";
        assert!(matches!(truncate(sql), Cow::Borrowed("SELECT 1")));
    }
}
