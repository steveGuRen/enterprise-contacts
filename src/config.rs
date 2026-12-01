use serde::Deserialize;
use std::path::PathBuf;

/// 服务配置，对应 config.toml。缺省的项使用 Default 里的值。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub db_path: PathBuf,
    pub pool_size: u32,
    /// 首次启动时创建的默认租户名称
    pub default_tenant_name: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host: "127.0.0.1".to_string(),
            port: 8080,
            db_path: PathBuf::from("data/contact.db"),
            pool_size: 5,
            default_tenant_name: "默认企业".to_string(),
        }
    }
}

impl Config {
    /// 读取配置文件。文件不存在时直接使用默认值；文件存在但格式错误时返回错误。
    pub fn load(path: &str) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("配置文件 {path} 格式错误：{e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("读取配置文件 {path} 失败：{e}")),
        }
    }
}
