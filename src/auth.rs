use crate::error::AppError;
use argon2::Argon2;
use argon2::password_hash::PasswordHasher;

/// 计算密码的 argon2 哈希，结果自带盐和参数，可直接存库。
pub fn hash_password(password: &str) -> Result<String, AppError> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| AppError::internal(format!("密码哈希失败：{e}")))?;
    Ok(hash.to_string())
}

/// 生成随机密码：n_bytes 字节随机数，输出为十六进制。
pub fn random_password(n_bytes: usize) -> Result<String, AppError> {
    let mut buf = vec![0u8; n_bytes];
    getrandom::fill(&mut buf).map_err(|e| AppError::internal(format!("生成随机数失败：{e}")))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_not_plaintext() {
        let hash = hash_password("Admin_123456").unwrap();
        assert!(hash.starts_with("$argon2"), "应保存为 argon2 哈希：{hash}");
        assert!(!hash.contains("Admin_123456"), "哈希里不能出现明文密码");
    }

    #[test]
    fn same_password_gets_different_hash() {
        // 每次哈希使用随机盐，所以同一密码的两份哈希不同
        let a = hash_password("abc").unwrap();
        let b = hash_password("abc").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn random_password_length() {
        let pw = random_password(8).unwrap();
        assert_eq!(pw.len(), 16);
        assert!(pw.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
