use crate::error::AppError;
use pinyin::ToPinyin;
use rusqlite::{Connection, OptionalExtension, params};

/// 新增或导入员工时由调用方提供的字段。拼音由姓名统一生成，不信任外部输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmployeeInput {
    pub emp_no: String,
    pub name: String,
    pub mobile: String,
    pub email: String,
    pub title: String,
    pub dept_id: i64,
}

/// 生成检索用拼音。汉字取全拼和首字母；ASCII 字母、数字转小写保留；
/// 空格、标点及其他没有拼音的字符跳过。
pub fn pinyin_fields(name: &str) -> (String, String) {
    let mut full = String::new();
    let mut abbr = String::new();
    for ch in name.chars() {
        if let Some(pinyin) = ch.to_pinyin() {
            let plain = pinyin.plain();
            full.push_str(plain);
            abbr.push_str(pinyin.first_letter());
        } else if ch.is_ascii_alphanumeric() {
            full.push(ch.to_ascii_lowercase());
            abbr.push(ch.to_ascii_lowercase());
        }
    }
    (full, abbr)
}

/// 部门必须存在且属于当前租户；不存在和跨租户统一返回 1004。
pub fn ensure_dept(conn: &Connection, tenant_id: i64, dept_id: i64) -> Result<(), AppError> {
    let exists: i64 = conn.query_row(
        "SELECT count(*) FROM dept WHERE id = ?1 AND tenant_id = ?2",
        params![dept_id, tenant_id],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Err(AppError::not_found("部门不存在或不属于当前租户"));
    }
    Ok(())
}

/// 同租户工号是否已被其他员工使用。exclude_id 在更新时排除自身，创建时传 None。
pub fn emp_no_exists(
    conn: &Connection,
    tenant_id: i64,
    emp_no: &str,
    exclude_id: Option<i64>,
) -> Result<bool, AppError> {
    let count: i64 = match exclude_id {
        Some(id) => conn.query_row(
            "SELECT count(*) FROM employee
             WHERE tenant_id = ?1 AND emp_no = ?2 AND id <> ?3",
            params![tenant_id, emp_no, id],
            |r| r.get(0),
        )?,
        None => conn.query_row(
            "SELECT count(*) FROM employee WHERE tenant_id = ?1 AND emp_no = ?2",
            params![tenant_id, emp_no],
            |r| r.get(0),
        )?,
    };
    Ok(count > 0)
}

/// 在当前租户插入在职员工，返回新员工 id。调用方负责事务和审计。
pub fn create(conn: &Connection, tenant_id: i64, input: &EmployeeInput) -> Result<i64, AppError> {
    let (pinyin_full, pinyin_abbr) = pinyin_fields(&input.name);
    conn.execute(
        "INSERT INTO employee
         (tenant_id, emp_no, name, pinyin_full, pinyin_abbr,
          mobile, email, title, dept_id, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1)",
        params![
            tenant_id,
            input.emp_no,
            input.name,
            pinyin_full,
            pinyin_abbr,
            input.mobile,
            input.email,
            input.title,
            input.dept_id,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// 按 id + 租户读取员工基础行；其他租户和不存在均返回 None。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Employee {
    pub id: i64,
    pub tenant_id: i64,
    pub emp_no: String,
    pub name: String,
    pub pinyin_full: String,
    pub pinyin_abbr: String,
    pub mobile: String,
    pub email: String,
    pub title: String,
    pub dept_id: i64,
    pub status: i64,
}

pub fn find(
    conn: &Connection,
    tenant_id: i64,
    employee_id: i64,
) -> Result<Option<Employee>, AppError> {
    let employee = conn
        .query_row(
            "SELECT id, tenant_id, emp_no, name, pinyin_full, pinyin_abbr,
                    mobile, email, title, dept_id, status
             FROM employee WHERE id = ?1 AND tenant_id = ?2",
            params![employee_id, tenant_id],
            map_employee,
        )
        .optional()?;
    Ok(employee)
}

/// 局部更新员工资料；pinyin_* 已由调用方按最终姓名计算。
/// 返回更新行数，调用方负责目标存在性、部门与工号校验以及审计事务。
#[allow(clippy::too_many_arguments)]
pub fn update_profile(
    conn: &Connection,
    tenant_id: i64,
    employee_id: i64,
    emp_no: &str,
    name: &str,
    pinyin_full: &str,
    pinyin_abbr: &str,
    mobile: &str,
    email: &str,
    title: &str,
    dept_id: i64,
) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE employee SET emp_no = ?3, name = ?4, pinyin_full = ?5, pinyin_abbr = ?6,
             mobile = ?7, email = ?8, title = ?9, dept_id = ?10,
             updated_at = datetime('now')
         WHERE id = ?1 AND tenant_id = ?2",
        params![
            employee_id,
            tenant_id,
            emp_no,
            name,
            pinyin_full,
            pinyin_abbr,
            mobile,
            email,
            title,
            dept_id,
        ],
    )?;
    Ok(updated)
}

/// 软删除：只把在职状态改为 0，不改 updated_at 或其他资料。
/// 已经离职的员工返回 0 行，供接口实现幂等删除且不重复写审计。
pub fn mark_left(conn: &Connection, tenant_id: i64, employee_id: i64) -> Result<usize, AppError> {
    let updated = conn.execute(
        "UPDATE employee SET status = 0
         WHERE id = ?1 AND tenant_id = ?2 AND status = 1",
        params![employee_id, tenant_id],
    )?;
    Ok(updated)
}

/// 当前用户拥有指定权限的授权部门数（不限 scope）。
/// 用于区分“完全没有该权限”（1003）与“有权限但目标不在可见范围”（1004）。
pub fn permission_grant_count(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
) -> Result<i64, AppError> {
    let count = conn.query_row(
        "SELECT count(*)
         FROM role_grant g
         JOIN role_permission rp ON rp.role_id = g.role_id
         JOIN dept d ON d.id = g.dept_id AND d.tenant_id = g.tenant_id
         WHERE g.tenant_id = ?1 AND g.user_id = ?2 AND rp.code = ?3",
        params![tenant_id, user_id, code],
        |r| r.get(0),
    )?;
    Ok(count)
}

/// 可见部门集合：scope=2 的授权部门及全部后代（递归 CTE 使用 UNION 去重，
/// 并限制后代属于当前租户），加上 scope=1 的授权部门；多条授权取并集。
/// 参数顺序固定为 tenant_id、user_id、code。
pub const VISIBLE_DEPTS_CTE: &str = "
WITH RECURSIVE sub(id) AS (
    SELECT g.dept_id
    FROM role_grant g
    JOIN role_permission rp ON rp.role_id = g.role_id
    JOIN dept d ON d.id = g.dept_id AND d.tenant_id = g.tenant_id
    WHERE g.tenant_id = ?1 AND g.user_id = ?2 AND rp.code = ?3 AND g.scope = 2
    UNION
    SELECT d.id
    FROM dept d
    JOIN sub s ON d.parent_id = s.id
    WHERE d.tenant_id = ?1
), visible_dept(id) AS (
    SELECT id FROM sub
    UNION
    SELECT g.dept_id
    FROM role_grant g
    JOIN role_permission rp ON rp.role_id = g.role_id
    JOIN dept d ON d.id = g.dept_id AND d.tenant_id = g.tenant_id
    WHERE g.tenant_id = ?1 AND g.user_id = ?2 AND rp.code = ?3 AND g.scope = 1
)";

/// 员工详情：按 id + 租户读取，并要求部门在指定权限的可见集合内。
/// 返回员工和部门名；范围外或不存在均为 None。
pub fn find_visible_with_dept(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    employee_id: i64,
) -> Result<Option<(Employee, String)>, AppError> {
    let sql = format!(
        "{VISIBLE_DEPTS_CTE}
         SELECT e.id, e.tenant_id, e.emp_no, e.name, e.pinyin_full, e.pinyin_abbr,
                e.mobile, e.email, e.title, e.dept_id, e.status, d.name
         FROM employee e
         JOIN dept d ON d.id = e.dept_id AND d.tenant_id = e.tenant_id
         JOIN visible_dept v ON v.id = e.dept_id
         WHERE e.id = ?4 AND e.tenant_id = ?1"
    );
    let result = conn
        .query_row(
            &sql,
            params![tenant_id, user_id, code, employee_id],
            |row| Ok((map_employee(row)?, row.get(11)?)),
        )
        .optional()?;
    Ok(result)
}

/// 部门是否在指定权限的可见集合内；调用方应先用 ensure_dept 限定本租户，
/// 从而把跨租户和范围外统一成 1004。
pub fn dept_visible(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    dept_id: i64,
) -> Result<bool, AppError> {
    let sql = format!("{VISIBLE_DEPTS_CTE} SELECT 1 FROM visible_dept WHERE id = ?4 LIMIT 1");
    let found: Option<i64> = conn
        .query_row(&sql, params![tenant_id, user_id, code, dept_id], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(found.is_some())
}

/// 统计某部门直接挂载的在职可见员工，不含子部门。
pub fn count_members(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    dept_id: i64,
) -> Result<i64, AppError> {
    let sql = format!(
        "{VISIBLE_DEPTS_CTE}
         SELECT count(*)
         FROM employee e
         JOIN visible_dept v ON v.id = e.dept_id
         WHERE e.tenant_id = ?1 AND e.dept_id = ?4 AND e.status = 1"
    );
    let count = conn.query_row(&sql, params![tenant_id, user_id, code, dept_id], |r| {
        r.get(0)
    })?;
    Ok(count)
}

/// 分页列出某部门直接挂载的在职可见员工，按 e.id 升序保证稳定顺序。
pub fn list_members(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    dept_id: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<(Employee, String)>, AppError> {
    let sql = format!(
        "{VISIBLE_DEPTS_CTE}
         SELECT e.id, e.tenant_id, e.emp_no, e.name, e.pinyin_full, e.pinyin_abbr,
                e.mobile, e.email, e.title, e.dept_id, e.status, d.name
         FROM employee e
         JOIN dept d ON d.id = e.dept_id AND d.tenant_id = e.tenant_id
         JOIN visible_dept v ON v.id = e.dept_id
         WHERE e.tenant_id = ?1 AND e.dept_id = ?4 AND e.status = 1
         ORDER BY e.id
         LIMIT ?5 OFFSET ?6"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![tenant_id, user_id, code, dept_id, limit, offset],
        |row| Ok((map_employee(row)?, row.get(11)?)),
    )?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }
    Ok(items)
}

/// 员工搜索条件。q 已 trim 并转小写；dept_id 若存在则精确匹配，不含子部门。
#[derive(Debug, Clone, Default)]
pub struct EmployeeFilter {
    pub q: String,
    pub dept_id: Option<i64>,
}

/// 搜索条件的公共部分：仅在职、可见部门，q 的各字段为 OR，dept_id 与 q 为 AND。
/// 使用 substr 做字面前缀比较，不把 q 中的 %、_ 当作 SQL 通配符。
const SEARCH_WHERE: &str = "
WHERE e.tenant_id = ?1 AND e.status = 1
  AND (?4 IS NULL OR e.dept_id = ?4)
  AND (?5 = ''
       OR substr(lower(e.name), 1, length(?5)) = ?5
       OR substr(e.pinyin_full, 1, length(?5)) = ?5
       OR substr(e.pinyin_abbr, 1, length(?5)) = ?5
       OR substr(e.mobile, -4) = ?5
       OR substr(lower(e.emp_no), 1, length(?5)) = ?5)";

/// 统计搜索过滤后、分页前的可见在职员工数。
pub fn count_search(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    filter: &EmployeeFilter,
) -> Result<i64, AppError> {
    let sql = format!(
        "{VISIBLE_DEPTS_CTE}
         SELECT count(*)
         FROM employee e
         JOIN visible_dept v ON v.id = e.dept_id
         {SEARCH_WHERE}"
    );
    let count = conn.query_row(
        &sql,
        params![tenant_id, user_id, code, filter.dept_id, filter.q],
        |r| r.get(0),
    )?;
    Ok(count)
}

/// 搜索可见在职员工并按 id 升序分页，同时返回部门名。
pub fn search(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
    filter: &EmployeeFilter,
    limit: i64,
    offset: i64,
) -> Result<Vec<(Employee, String)>, AppError> {
    let sql = format!(
        "{VISIBLE_DEPTS_CTE}
         SELECT e.id, e.tenant_id, e.emp_no, e.name, e.pinyin_full, e.pinyin_abbr,
                e.mobile, e.email, e.title, e.dept_id, e.status, d.name
         FROM employee e
         JOIN dept d ON d.id = e.dept_id AND d.tenant_id = e.tenant_id
         JOIN visible_dept v ON v.id = e.dept_id
         {SEARCH_WHERE}
         ORDER BY e.id
         LIMIT ?6 OFFSET ?7"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        params![
            tenant_id,
            user_id,
            code,
            filter.dept_id,
            filter.q,
            limit,
            offset
        ],
        |row| Ok((map_employee(row)?, row.get(11)?)),
    )?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }
    Ok(items)
}

/// 导入前批量读取本租户部门 id，避免每行都查一次数据库。
pub fn department_ids(conn: &Connection, tenant_id: i64) -> Result<Vec<i64>, AppError> {
    let mut stmt = conn.prepare("SELECT id FROM dept WHERE tenant_id = ?1")?;
    let rows = stmt.query_map(params![tenant_id], |r| r.get(0))?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(row?);
    }
    Ok(ids)
}

/// 读取当前租户全部工号，供导入在 Immediate 事务内做重复校验。
pub fn existing_emp_nos(conn: &Connection, tenant_id: i64) -> Result<Vec<String>, AppError> {
    let mut stmt = conn.prepare("SELECT emp_no FROM employee WHERE tenant_id = ?1")?;
    let rows = stmt.query_map(params![tenant_id], |r| r.get(0))?;
    let mut numbers = Vec::new();
    for row in rows {
        numbers.push(row?);
    }
    Ok(numbers)
}

/// 不分页导出指定权限可见的全部在职员工，按 id 升序保证稳定输出。
pub fn export_visible(
    conn: &Connection,
    tenant_id: i64,
    user_id: i64,
    code: &str,
) -> Result<Vec<Employee>, AppError> {
    let sql = format!(
        "{VISIBLE_DEPTS_CTE}
         SELECT e.id, e.tenant_id, e.emp_no, e.name, e.pinyin_full, e.pinyin_abbr,
                e.mobile, e.email, e.title, e.dept_id, e.status
         FROM employee e
         JOIN visible_dept v ON v.id = e.dept_id
         WHERE e.tenant_id = ?1 AND e.status = 1
         ORDER BY e.id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![tenant_id, user_id, code], map_employee)?;
    let mut employees = Vec::new();
    for row in rows {
        employees.push(row?);
    }
    Ok(employees)
}

pub fn map_employee(row: &rusqlite::Row<'_>) -> rusqlite::Result<Employee> {
    Ok(Employee {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        emp_no: row.get(2)?,
        name: row.get(3)?,
        pinyin_full: row.get(4)?,
        pinyin_abbr: row.get(5)?,
        mobile: row.get(6)?,
        email: row.get(7)?,
        title: row.get(8)?,
        dept_id: row.get(9)?,
        status: row.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_support as ts;

    #[test]
    fn generates_full_and_initial_pinyin_and_keeps_ascii() {
        assert_eq!(pinyin_fields("张三"), ("zhangsan".into(), "zs".into()));
        assert_eq!(
            pinyin_fields("  Alice-123 "),
            ("alice123".into(), "alice123".into())
        );
        assert_eq!(pinyin_fields("欧阳娜"), ("ouyangna".into(), "oyn".into()));
    }

    #[test]
    fn creates_employee_only_in_given_tenant() {
        let mut conn = ts::fresh_db();
        let a = ts::create_tenant(&mut conn, "a", "甲");
        let b = ts::create_tenant(&mut conn, "b", "乙");
        let root_a = crate::model::tenant::root_dept_id(&conn, a).unwrap();
        let root_b = crate::model::tenant::root_dept_id(&conn, b).unwrap();
        let input = EmployeeInput {
            emp_no: "E001".into(),
            name: "张三".into(),
            mobile: "13800000000".into(),
            email: "".into(),
            title: "工程师".into(),
            dept_id: root_a,
        };

        ensure_dept(&conn, a, root_a).unwrap();
        assert!(matches!(
            ensure_dept(&conn, a, root_b),
            Err(AppError::NotFound(_))
        ));
        let id = create(&conn, a, &input).unwrap();
        assert_eq!(find(&conn, a, id).unwrap().unwrap().pinyin_full, "zhangsan");
        assert!(find(&conn, b, id).unwrap().is_none());
        assert!(emp_no_exists(&conn, a, "E001", None).unwrap());
        assert!(!emp_no_exists(&conn, b, "E001", None).unwrap());
        assert!(!emp_no_exists(&conn, a, "E001", Some(id)).unwrap());
    }
}
