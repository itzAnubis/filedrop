use rusqlite::{Connection, Result, params};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct UserRecord {
    pub id: i64,
    pub username: String,
    pub full_name: String,
    pub department: String,
    pub role: String,
    pub bound_ip: Option<String>,
    pub last_ip: Option<String>,
    pub mac_address: Option<String>,
    pub password_hash: String,
    pub session_epoch: i64,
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
    create_user_with_mac(
        conn,
        username,
        full_name,
        department,
        role,
        bound_ip,
        None,
        password_hash,
    )
}

/// Inserts a new active user (with optional MAC address) and returns their ID.
#[allow(clippy::too_many_arguments)]
pub fn create_user_with_mac(
    conn: &Connection,
    username: &str,
    full_name: &str,
    department: &str,
    role: &str,
    bound_ip: Option<&str>,
    mac_address: Option<&str>,
    password_hash: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO users (username, full_name, department, role, bound_ip, mac_address, password_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            username,
            full_name,
            department,
            role,
            bound_ip,
            mac_address,
            password_hash
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

#[derive(Debug, Clone, Serialize)]
pub struct DepartmentInfo {
    pub name: String,
    pub user_count: usize,
}

pub fn count_users(conn: &Connection) -> Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM users WHERE deleted_at IS NULL",
        [],
        |r| r.get(0),
    )
}

pub fn count_active_admins(conn: &Connection) -> Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND deleted_at IS NULL",
        [],
        |r| r.get(0),
    )
}

fn map_user_row(row: &rusqlite::Row) -> Result<UserRecord> {
    Ok(UserRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        full_name: row.get(2)?,
        department: row.get(3)?,
        role: row.get(4)?,
        bound_ip: row.get(5)?,
        last_ip: row.get(6)?,
        mac_address: row.get(7)?,
        password_hash: row.get(8)?,
        session_epoch: row.get(9)?,
        is_active: row.get::<_, i64>(10)? == 1,
        created_at: row.get(11)?,
    })
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Result<Option<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, last_ip, mac_address, password_hash, session_epoch, is_active, created_at
         FROM users WHERE username = ?1 AND deleted_at IS NULL",
    )?;
    let mut rows = stmt.query_map(params![username], map_user_row)?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

pub fn get_user_by_id(conn: &Connection, user_id: i64) -> Result<Option<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, last_ip, mac_address, password_hash, session_epoch, is_active, created_at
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
        "SELECT id, username, full_name, department, role, bound_ip, last_ip, mac_address, password_hash, session_epoch, is_active, created_at
         FROM users WHERE deleted_at IS NULL ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_user_row)?;
    rows.collect()
}

pub fn list_active_users(conn: &Connection) -> Result<Vec<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, last_ip, mac_address, password_hash, session_epoch, is_active, created_at
         FROM users WHERE is_active = 1 AND deleted_at IS NULL ORDER BY full_name ASC",
    )?;
    let rows = stmt.query_map([], map_user_row)?;
    rows.collect()
}

pub fn set_user_active(conn: &Connection, user_id: i64, is_active: bool) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE users SET is_active = ?1 WHERE id = ?2 AND deleted_at IS NULL",
        params![if is_active { 1 } else { 0 }, user_id],
    )?;
    Ok(changed > 0)
}

pub fn update_user_password(
    conn: &Connection,
    user_id: i64,
    new_password_hash: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE users SET password_hash = ?1, session_epoch = session_epoch + 1 WHERE id = ?2 AND deleted_at IS NULL",
        params![new_password_hash, user_id],
    )?;
    Ok(changed > 0)
}

/// Soft-deletes a user (preserving foreign keys and audit logs) and frees up their username.
pub fn soft_delete_user(
    conn: &Connection,
    target_id: i64,
    actor_id: i64,
    actor_ip: &str,
) -> Result<bool> {
    let Some(target) = get_user_by_id(conn, target_id)? else {
        return Ok(false);
    };
    let archived_username = format!("{}__deleted_{}", target.username, target.id);
    let changed = conn.execute(
        "UPDATE users
         SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             is_active = 0,
             username = ?1
         WHERE id = ?2 AND deleted_at IS NULL",
        params![archived_username, target_id],
    )?;
    if changed > 0 {
        let _ = crate::db::log_audit_event(
            conn,
            &format!("USER:{}", target_id),
            Some(actor_id),
            actor_ip,
            "SOFT_DELETED",
            &format!(
                "Soft-deleted user '{}' ({})",
                target.username, target.full_name
            ),
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Deletes a department and either soft-deletes all its members (`delete_all_members = true`)
/// or strips the department from multi-department users and soft-deletes sole-department members.
/// Never deletes `actor_id` or the last remaining active admin.
/// Returns `(deleted_users_count, updated_users_count)`.
pub fn delete_department_and_users(
    conn: &Connection,
    dept_name: &str,
    delete_all_members: bool,
    actor_id: i64,
    actor_ip: &str,
) -> Result<(usize, usize)> {
    let target_lower = dept_name.trim().to_lowercase();
    if target_lower.is_empty() {
        return Ok((0, 0));
    }

    let users = list_users(conn)?;
    let mut deleted_count = 0usize;
    let mut updated_count = 0usize;

    for u in users {
        let depts = parse_departments(&u.department);
        if !depts.iter().any(|d| d.to_lowercase() == target_lower) {
            continue;
        }

        let remaining: Vec<String> = depts
            .into_iter()
            .filter(|d| d.to_lowercase() != target_lower)
            .collect();

        let is_protected = u.id == actor_id
            || (u.role == "admin" && u.is_active && count_active_admins(conn).unwrap_or(0) <= 1);

        if delete_all_members && !is_protected {
            if soft_delete_user(conn, u.id, actor_id, actor_ip)? {
                deleted_count += 1;
            }
        } else if !remaining.is_empty() {
            let new_dept = remaining.join(", ");
            conn.execute(
                "UPDATE users SET department = ?1 WHERE id = ?2",
                params![new_dept, u.id],
            )?;
            updated_count += 1;
        } else if !is_protected && soft_delete_user(conn, u.id, actor_id, actor_ip)? {
            deleted_count += 1;
        }
    }

    // Remove department access grants from shared drives
    let _ = conn.execute(
        "DELETE FROM shared_drive_access WHERE subject_type = 'department' AND LOWER(subject_id) = ?1",
        params![target_lower],
    );

    let _ = crate::db::log_audit_event(
        conn,
        &format!("DEPT:{}", dept_name.trim()),
        Some(actor_id),
        actor_ip,
        "SOFT_DELETED",
        &format!(
            "Deleted department '{}' (deleted {} user(s), updated {} user(s))",
            dept_name.trim(),
            deleted_count,
            updated_count
        ),
    );

    Ok((deleted_count, updated_count))
}

pub fn parse_departments(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split([',', '\u{060C}']) {
        let trimmed = part.trim();
        let trimmed_lower = trimmed.to_lowercase();
        if !trimmed.is_empty()
            && !out
                .iter()
                .any(|d: &String| d.to_lowercase() == trimmed_lower)
        {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn normalize_departments(raw: &str) -> String {
    parse_departments(raw).join(", ")
}

#[allow(clippy::too_many_arguments)]
pub fn update_user_with_mac(
    conn: &Connection,
    user_id: i64,
    full_name: &str,
    department: &str,
    role: &str,
    bound_ip: Option<&str>,
    mac_address: Option<&str>,
    new_password_hash: Option<&str>,
) -> Result<bool> {
    let changed = if let Some(pw_hash) = new_password_hash {
        conn.execute(
            "UPDATE users
             SET full_name = ?1, department = ?2, role = ?3, bound_ip = ?4, mac_address = ?5,
                 password_hash = ?6, session_epoch = session_epoch + 1
             WHERE id = ?7",
            params![
                full_name,
                department,
                role,
                bound_ip,
                mac_address,
                pw_hash,
                user_id
            ],
        )?
    } else {
        conn.execute(
            "UPDATE users
             SET full_name = ?1, department = ?2, role = ?3, bound_ip = ?4, mac_address = ?5
             WHERE id = ?6",
            params![full_name, department, role, bound_ip, mac_address, user_id],
        )?
    };
    Ok(changed > 0)
}

/// Saves the user's client IP (prioritizing `1.55.2.*` or `192.168.1.*` subnets) and MAC address.
/// If the user already has a saved `1.55.2.*` or `192.168.1.*` IP in `last_ip` and a subsequent
/// request comes from a non-preferred IP (such as loopback), the saved preferred IP is kept.
pub fn record_user_network_info(
    conn: &Connection,
    user_id: i64,
    client_ip: &str,
    mac_address: Option<&str>,
) -> Result<()> {
    let trimmed_ip = client_ip.trim();
    if trimmed_ip.is_empty() || trimmed_ip == "SYSTEM" {
        return Ok(());
    }

    let existing: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT last_ip, mac_address FROM users WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();

    let (old_ip, old_mac) = existing.unwrap_or((None, None));
    let new_is_preferred = crate::auth::is_preferred_lan_ip(trimmed_ip);
    let old_is_preferred = old_ip
        .as_deref()
        .map(crate::auth::is_preferred_lan_ip)
        .unwrap_or(false);

    let chosen_ip: Option<&str> = if new_is_preferred || !old_is_preferred {
        Some(trimmed_ip)
    } else {
        old_ip.as_deref()
    };

    let chosen_mac: Option<&str> = mac_address
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .or(old_mac.as_deref());

    if chosen_ip != old_ip.as_deref() || chosen_mac != old_mac.as_deref() {
        conn.execute(
            "UPDATE users SET last_ip = ?1, mac_address = ?2 WHERE id = ?3",
            params![chosen_ip, chosen_mac, user_id],
        )?;
    }
    Ok(())
}

pub fn list_departments(conn: &Connection) -> Result<Vec<String>> {
    Ok(list_departments_with_counts(conn)?
        .into_iter()
        .map(|d| d.name)
        .collect())
}

pub fn list_departments_with_counts(conn: &Connection) -> Result<Vec<DepartmentInfo>> {
    let mut stmt = conn.prepare(
        "SELECT department FROM users WHERE deleted_at IS NULL AND TRIM(department) != ''",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut map: std::collections::BTreeMap<String, DepartmentInfo> =
        std::collections::BTreeMap::new();
    for row in rows {
        for d in parse_departments(&row?) {
            let key = d.to_lowercase();
            map.entry(key)
                .and_modify(|info| info.user_count += 1)
                .or_insert(DepartmentInfo {
                    name: d,
                    user_count: 1,
                });
        }
    }
    Ok(map.into_values().collect())
}
