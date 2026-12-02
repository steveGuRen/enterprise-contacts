pub mod tenant;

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
