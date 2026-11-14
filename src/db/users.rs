use rusqlite::{params, Connection, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct UserRecord {
    pub id: i64,
    pub username: String,
    pub full_name: String,
    pub department: String,
    pub role: String,
    pub bound_ip: Option<String>,
    pub password_hash: String,
    pub is_active: bool,
    pub created_at: String,
}

/// Inserts a new active user and returns their ID.
pub fn create_user(
    conn: &Connection,
    username: &str,
    full_name: &str,
    department: &str,
    role: &str,
    bound_ip: Option<&str>,
    password_hash: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO users (username, full_name, department, role, bound_ip, password_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            username,
            full_name,
            department,
            role,
            bound_ip,
            password_hash
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn count_users(conn: &Connection) -> Result<i64> {
    conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
}

fn map_user_row(row: &rusqlite::Row) -> Result<UserRecord> {
    Ok(UserRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        full_name: row.get(2)?,
        department: row.get(3)?,
        role: row.get(4)?,
        bound_ip: row.get(5)?,
        password_hash: row.get(6)?,
        is_active: row.get::<_, i64>(7)? == 1,
        created_at: row.get(8)?,
    })
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Result<Option<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users WHERE username = ?1",
    )?;
    let mut rows = stmt.query_map(params![username], map_user_row)?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

pub fn get_user_by_id(conn: &Connection, user_id: i64) -> Result<Option<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users WHERE id = ?1",
    )?;
    let mut rows = stmt.query_map(params![user_id], map_user_row)?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

pub fn list_users(conn: &Connection) -> Result<Vec<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_user_row)?;
    rows.collect()
}

pub fn list_active_users(conn: &Connection) -> Result<Vec<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users WHERE is_active = 1 ORDER BY full_name ASC",
    )?;
    let rows = stmt.query_map([], map_user_row)?;
    rows.collect()
}

pub fn set_user_active(conn: &Connection, user_id: i64, is_active: bool) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE users SET is_active = ?1 WHERE id = ?2",
        params![if is_active { 1 } else { 0 }, user_id],
    )?;
    Ok(changed > 0)
}

pub fn parse_departments(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split([',', '\u{060C}']) {
        let trimmed = part.trim();
        let trimmed_lower = trimmed.to_lowercase();
        if !trimmed.is_empty() && !out.iter().any(|d: &String| d.to_lowercase() == trimmed_lower) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn normalize_departments(raw: &str) -> String {
    parse_departments(raw).join(", ")
}

pub fn update_user(
    conn: &Connection,
    user_id: i64,
    full_name: &str,
    department: &str,
    role: &str,
    bound_ip: Option<&str>,
    new_password_hash: Option<&str>,
) -> Result<bool> {
    let changed = if let Some(pw_hash) = new_password_hash {
        conn.execute(
            "UPDATE users
             SET full_name = ?1, department = ?2, role = ?3, bound_ip = ?4, password_hash = ?5
             WHERE id = ?6",
            params![full_name, department, role, bound_ip, pw_hash, user_id],
        )?
    } else {
        conn.execute(
            "UPDATE users
             SET full_name = ?1, department = ?2, role = ?3, bound_ip = ?4
             WHERE id = ?5",
            params![full_name, department, role, bound_ip, user_id],
        )?
    };
    Ok(changed > 0)
}

pub fn list_departments(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT department FROM users WHERE TRIM(department) != ''")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut depts = Vec::new();
    for row in rows {
        for d in parse_departments(&row?) {
            let d_lower = d.to_lowercase();
            if !depts.iter().any(|existing: &String| existing.to_lowercase() == d_lower) {
                depts.push(d);
            }
        }
    }
    depts.sort_by_key(|d| d.to_lowercase());
    Ok(depts)
}
