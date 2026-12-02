pub mod audit;
pub mod grant;
pub mod tenant;
pub mod user;

/// 建表语句，编译期嵌入二进制
pub const SCHEMA: &str = include_str!("../../schema.sql");

/// 内置权限码：(code, 名称)。所有租户共用。
pub const PERMISSIONS: [(&str, &str); 6] = [
    ("contact:read", "查看通讯录"),
    ("contact:write", "新增、修改、删除员工"),
    ("contact:export", "导入导出"),
    ("dept:manage", "部门增删改、移动"),
    ("perm:manage", "角色、授权与账号管理"),
    ("audit:read", "查看审计日志"),
];

/// 单元测试共用的辅助函数
#[cfg(test)]
pub(crate) mod test_support {
    use crate::model::{PERMISSIONS, SCHEMA};
    use rusqlite::{Connection, TransactionBehavior, params};

    /// 建一个内存库：已建表、已写入权限码
    pub fn fresh_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        for (code, name) in PERMISSIONS.iter() {
            conn.execute(
                "INSERT INTO permission (code, name) VALUES (?1, ?2)",
                params![code, name],
            )
            .unwrap();
        }
        conn
    }

    /// 创建租户并提交，返回租户 id
    pub fn create_tenant(conn: &mut Connection, code: &str, name: &str) -> i64 {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let id = super::tenant::create_tenant(&tx, code, name, "$argon2$hash").unwrap();
        tx.commit().unwrap();
        id
    }
}
