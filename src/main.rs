mod auth;
mod config;
mod controller;
mod db;
mod error;
mod model;
mod sql_log;
mod view;

use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    // 日志初始化之前不能使用 tracing，这里的错误直接打印到标准错误
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config_path = arg_value("--config").unwrap_or_else(|| "config.toml".to_string());
    let config = match config::Config::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };

    let pool = match db::open(&config) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("数据库初始化失败：{e:?}");
            return ExitCode::from(1);
        }
    };

    let addr = format!("{}:{}", config.host, config.port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("监听 {addr} 失败：{e}");
            return ExitCode::from(1);
        }
    };
    tracing::info!("listening on {addr}");
    if let Err(e) = axum::serve(listener, controller::router(pool)).await {
        tracing::error!("服务异常退出：{e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// 取命令行里某个选项的值，如 --config config.toml。选项不存在时返回 None。
fn arg_value(option: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == option)
        .and_then(|i| args.get(i + 1).cloned())
}
