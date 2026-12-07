mod auth;
mod config;
mod controller;
mod db;
mod error;
mod model;
mod sql_log;
mod view;

use std::path::PathBuf;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    // 日志初始化之前不能使用 tracing，这里的错误直接打印到标准错误
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let backup_output = match parse_backup_output(&args) {
        Ok(output) => output,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };

    let config_path = arg_value("--config").unwrap_or_else(|| "config.toml".to_string());
    let config = match config::Config::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };

    if let Some(output) = backup_output {
        return match db::backup_to(&config, &output) {
            Ok(()) => {
                println!("备份完成：{}", output.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("备份失败：{e}");
                ExitCode::from(1)
            }
        };
    }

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

/// 解析 backup 子命令及其 --output；普通服务启动参数保持原有行为。
fn parse_backup_output(args: &[String]) -> Result<Option<PathBuf>, String> {
    const USAGE: &str = "用法：contact-server --config config.toml backup --output backup.db";
    let mut backup = false;
    let mut output = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            // --config 的值即使恰好叫 backup，也不能被当成子命令。
            "--config" => i += 2,
            "backup" if !backup => {
                backup = true;
                i += 1;
            }
            "--output" if backup => {
                if output.is_some() {
                    return Err(format!("--output 只能指定一次。{USAGE}"));
                }
                let value = args.get(i + 1).filter(|v| {
                    !v.is_empty() && v.as_str() != "--config" && v.as_str() != "--output"
                });
                let Some(value) = value else {
                    return Err(format!("backup 缺少 --output <备份文件路径>。{USAGE}"));
                };
                output = Some(PathBuf::from(value));
                i += 2;
            }
            arg if backup => {
                return Err(format!("backup 不支持参数 {arg}。{USAGE}"));
            }
            _ => i += 1,
        }
    }

    if backup {
        let Some(output) = output else {
            return Err(format!("backup 缺少 --output <备份文件路径>。{USAGE}"));
        };
        Ok(Some(output))
    } else {
        Ok(None)
    }
}

/// 取命令行里某个选项的值，如 --config config.toml。选项不存在时返回 None。
fn arg_value(option: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == option)
        .and_then(|i| args.get(i + 1).cloned())
}
