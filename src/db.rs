use crate::auth;
use crate::config::Config;
use crate::error::AppError;
use crate::model::{self, PERMISSIONS};
use crate::sql_log;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::path::Path;

/// 连接池类型。controller 通过 State 拿到它，再用 pool.get() 取连接。
pub type DbPool = Pool<SqliteConnectionManager>;

/// 打开数据库文件：建表、写入权限码、首次启动时创建默认租户。返回连接池。
pub fn open(config: &Config) -> Result<DbPool, AppError> {
    if let Some(dir) = config.db_path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| AppError::internal(format!("创建数据目录失败：{e}")))?;
    }

    // WAL 模式写入库文件，只需设置一次：建池时 r2d2 会并发补满连接，
    // 全新库首次切到 WAL 需要独占锁，放在每个连接的初始化里会互相撞锁并打出 ERROR 日志
    let conn = Connection::open(&config.db_path).map_err(AppError::from)?;
    let _mode: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .map_err(AppError::from)?;
    drop(conn);

    // 每个连接建立时执行的设置
    let manager = SqliteConnectionManager::file(&config.db_path).with_init(|conn| {
        conn.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;",
        )?;
        sql_log::install(conn)?;
        Ok(())
    });

    let pool: DbPool = Pool::builder()
        .max_size(config.pool_size)
        .build(manager)
        .map_err(|e| AppError::internal(format!("创建连接池失败：{e}")))?;

    let mut conn = pool.get()?;
    conn.execute_batch(model::SCHEMA).map_err(AppError::from)?;
    seed(&mut conn, &config.default_tenant_name)?;
    tracing::info!("数据库就绪：{}", config.db_path.display());
    Ok(pool)
}

/// 在服务运行期间生成一致性的整库备份，不执行建表、seed 或其他写入。
pub fn backup_to(config: &Config, output: &Path) -> Result<(), String> {
    if !config.db_path.exists() {
        return Err(format!("原数据库不存在：{}", config.db_path.display()));
    }

    // symlink_metadata 不跟随符号链接：任何已存在的目录、文件或链接都拒绝覆盖。
    match std::fs::symlink_metadata(output) {
        Ok(_) => {
            return Err(format!("输出路径已存在，拒绝覆盖：{}", output.display()));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("检查输出路径 {} 失败：{e}", output.display())),
    }

    let conn = Connection::open_with_flags(
        &config.db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("打开原数据库失败：{e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| format!("设置数据库等待超时失败：{e}"))?;

    let output_str = output
        .to_str()
        .ok_or_else(|| "输出路径必须是有效的 UTF-8 字符串".to_string())?;

    // VACUUM INTO 自己也不会覆盖已有文件；这里绑定路径，避免把用户输入拼进 SQL。
    conn.execute("VACUUM INTO ?1", rusqlite::params![output_str])
        .map_err(|e| format!("生成备份失败：{e}"))?;
    Ok(())
}

/// 写入内置权限码；tenant 表为空时创建默认租户。
fn seed(conn: &mut Connection, default_tenant_name: &str) -> Result<(), AppError> {
    for (code, name) in PERMISSIONS.iter() {
        conn.execute(
            "INSERT OR IGNORE INTO permission (code, name) VALUES (?1, ?2)",
            rusqlite::params![code, name],
        )?;
    }

    let tenant_count: i64 = conn.query_row("SELECT count(*) FROM tenant", [], |r| r.get(0))?;
    if tenant_count > 0 {
        return Ok(());
    }

    // 密码不放配置文件：取环境变量；没有设置时生成随机密码并在日志里打印一次
    let from_env = std::env::var("CONTACT_ADMIN_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty());
    let (password, generated) = match from_env {
        Some(p) => (p, false),
        None => (auth::random_hex(8)?, true),
    };
    let password_hash = auth::hash_password(&password)?;

    // 默认租户由系统创建，没有操作人，所以不写审计日志
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let tenant_id =
        model::tenant::create_tenant(&tx, "default", default_tenant_name, &password_hash)?;
    tx.commit()?;
    tracing::info!("已创建默认租户 default（id={tenant_id}）及管理员账号 admin");
    if generated {
        tracing::warn!(
            "未设置环境变量 CONTACT_ADMIN_PASSWORD，已为管理员 admin 生成随机密码：{password}（只显示这一次，请登录后修改）"
        );
    }
    Ok(())
}
