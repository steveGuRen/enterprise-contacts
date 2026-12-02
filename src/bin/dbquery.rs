//! 测试用的小工具：对 SQLite 文件执行一条 SQL，供 test/*.sh 核对数据和准备测试数据。
//! 用法：dbquery <数据库文件> "<SQL>"
//! 输出：有结果集时（如 SELECT），每行一条记录，列之间用 | 分隔，空值显示为 NULL；
//! 没有结果集的语句（如 INSERT）只执行，不输出。SQL 出错时退出码为 1。
use rusqlite::Connection;
use rusqlite::types::ValueRef;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("用法：dbquery <数据库文件> \"<SQL>\"");
        std::process::exit(2);
    }
    if let Err(e) = run(&args[1], &args[2]) {
        eprintln!("查询失败：{e}");
        std::process::exit(1);
    }
}

fn run(db_path: &str, sql: &str) -> rusqlite::Result<()> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(sql)?;
    let ncols = stmt.column_count();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let mut cells = Vec::with_capacity(ncols);
        for i in 0..ncols {
            let cell = match row.get_ref(i)? {
                ValueRef::Null => "NULL".to_string(),
                ValueRef::Integer(n) => n.to_string(),
                ValueRef::Real(f) => f.to_string(),
                ValueRef::Text(t) => String::from_utf8_lossy(t).to_string(),
                ValueRef::Blob(b) => format!("<blob {} 字节>", b.len()),
            };
            cells.push(cell);
        }
        println!("{}", cells.join("|"));
    }
    Ok(())
}
