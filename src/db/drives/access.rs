use super::*;

#[allow(clippy::too_many_arguments)]
pub fn create_shared_drive(
    conn: &Connection,
    drive_id: &str,
    name: &str,
    description: &str,
    created_by: i64,
    password_hash: Option<&str>,
    preview_only: bool,
    department_roles: &[(String, DriveRole)],
) -> Result<()> {
    conn.execute(
        "INSERT INTO shared_drives (id, name, description, created_by, password_hash, preview_only)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            drive_id,
            name.trim(),
            description.trim(),
            created_by,
            password_hash,
            if preview_only { 1 } else { 0 },
        ],
    )?;

    for (dept, role) in department_roles {
        let trimmed = dept.trim();
        if !trimmed.is_empty() {
            conn.execute(
                "INSERT OR REPLACE INTO shared_drive_access (drive_id, subject_type, subject_id, role)
                 VALUES (?1, 'department', ?2, ?3)",
                params![drive_id, trimmed, role.as_str()],
            )?;
        }
    }

    // Ensure creator always has manager access
    conn.execute(
        "INSERT OR REPLACE INTO shared_drive_access (drive_id, subject_type, subject_id, role)
         VALUES (?1, 'user', ?2, 'manager')",
        params![drive_id, created_by.to_string()],
    )?;

    log_drive_event(
        conn,
        drive_id,
        1,
        None,
        None,
        None,
        created_by,
        "DRIVE_CREATED",
        &format!("Created shared drive '{}'", name.trim()),
    )?;

    Ok(())
}

pub fn resolve_user_drive_role(
    conn: &Connection,
    drive_id: &str,
    user: &UserRecord,
) -> Result<Option<DriveRole>> {
    if user.role == "admin" {
        return Ok(Some(DriveRole::Manager));
    }

    let user_depts = crate::db::parse_departments(&user.department);
    let mut stmt = conn.prepare(
        "SELECT subject_type, subject_id, role FROM shared_drive_access WHERE drive_id = ?1",
    )?;

    let rows = stmt.query_map(params![drive_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;

    let uid_str = user.id.to_string();
    let mut best: Option<DriveRole> = None;
    for item in rows.flatten() {
        let (subj_type, subj_id, role_str) = item;
        let matches = match subj_type.as_str() {
            "user" => subj_id == uid_str,
            "department" => {
                let subj_lower = subj_id.to_lowercase();
                user_depts.iter().any(|d| d.to_lowercase() == subj_lower)
            }
            _ => false,
        };
        if matches && let Some(parsed) = DriveRole::from_str(&role_str) {
            best = Some(match best {
                Some(prev) if prev >= parsed => prev,
                _ => parsed,
            });
        }
    }
    Ok(best)
}

pub fn get_drive_by_id(conn: &Connection, drive_id: &str) -> Result<Option<SharedDriveRecord>> {
    conn.query_row(
        "SELECT id, name, previous_name, description, created_by, password_hash, preview_only,
                quota_bytes, current_revision, failed_unlock_attempts, is_locked, is_archived, created_at
         FROM shared_drives
         WHERE id = ?1 AND is_archived = 0",
        params![drive_id],
        |row| {
            Ok(SharedDriveRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                previous_name: row.get(2)?,
                description: row.get(3)?,
                created_by: row.get(4)?,
                password_hash: row.get(5)?,
                preview_only: row.get::<_, i64>(6)? != 0,
                quota_bytes: row.get(7)?,
                current_revision: row.get(8)?,
                failed_unlock_attempts: row.get(9)?,
                is_locked: row.get::<_, i64>(10)? != 0,
                is_archived: row.get::<_, i64>(11)? != 0,
                created_at: row.get(12)?,
            })
        },
    )
    .optional()
}

pub fn list_accessible_drives(
    conn: &Connection,
    user: &UserRecord,
) -> Result<Vec<SharedDriveSummary>> {
    let mut stmt = conn.prepare(
        "SELECT d.id, d.name, d.previous_name, d.description, d.password_hash IS NOT NULL,
                d.preview_only, d.current_revision, d.is_locked, d.created_at,
                COALESCE((
                    SELECT COUNT(*) FROM drive_files f
                    WHERE f.drive_id = d.id AND f.deleted_at IS NULL
                ), 0) AS file_count,
                COALESCE((
                    SELECT SUM(v.file_size_bytes)
                    FROM drive_files f
                    JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
                    WHERE f.drive_id = d.id AND f.deleted_at IS NULL
                ), 0) AS total_bytes,
                COALESCE((
                    SELECT GROUP_CONCAT(subject_id || ' (' || role || ')', ', ')
                    FROM shared_drive_access a
                    WHERE a.drive_id = d.id AND a.subject_type = 'department'
                ), '') AS depts_summary
         FROM shared_drives d
         WHERE d.is_archived = 0
         ORDER BY d.created_at DESC",
    )?;

    let candidates = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, i64>(4)? != 0,
            row.get::<_, i64>(5)? != 0,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)? != 0,
            row.get::<_, String>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?,
            row.get::<_, String>(11)?,
        ))
    })?;

    let mut out = Vec::new();
    for item in candidates {
        let (
            id,
            name,
            previous_name,
            description,
            has_password,
            preview_only,
            current_revision,
            is_locked,
            created_at,
            file_count,
            total_bytes,
            departments_summary,
        ) = item?;

        if let Some(role) = resolve_user_drive_role(conn, &id, user)? {
            out.push(SharedDriveSummary {
                id,
                name,
                previous_name,
                description,
                has_password,
                preview_only,
                current_revision,
                is_locked,
                file_count,
                total_bytes,
                departments_summary,
                user_role: role.as_str().to_string(),
                created_at,
            });
        }
    }
    Ok(out)
}

pub fn record_drive_unlock_attempt(
    conn: &Connection,
    drive_id: &str,
    user_id: i64,
    success: bool,
) -> Result<()> {
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;

    if success {
        conn.execute(
            "UPDATE shared_drives SET failed_unlock_attempts = 0 WHERE id = ?1",
            params![drive_id],
        )?;
        log_drive_event(
            conn,
            drive_id,
            rev,
            None,
            None,
            None,
            user_id,
            "UNLOCK_OK",
            "Drive unlocked with password",
        )?;
    } else {
        conn.execute(
            "UPDATE shared_drives
             SET failed_unlock_attempts = failed_unlock_attempts + 1,
                 is_locked = CASE WHEN failed_unlock_attempts + 1 >= 5 THEN 1 ELSE is_locked END
             WHERE id = ?1",
            params![drive_id],
        )?;
        log_drive_event(
            conn,
            drive_id,
            rev,
            None,
            None,
            None,
            user_id,
            "UNLOCK_FAIL",
            "Invalid drive password attempt",
        )?;
    }
    Ok(())
}

pub fn reset_drive_lock(conn: &Connection, drive_id: &str, actor_user_id: i64) -> Result<()> {
    conn.execute(
        "UPDATE shared_drives SET failed_unlock_attempts = 0, is_locked = 0 WHERE id = ?1",
        params![drive_id],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        None,
        None,
        actor_user_id,
        "UNLOCK_OK",
        "Manager reset brute-force drive lock",
    )?;
    Ok(())
}

pub fn record_folder_unlock_attempt(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    folder_name: &str,
    user_id: i64,
    success: bool,
) -> Result<()> {
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    let (action, detail) = if success {
        (
            "UNLOCK_OK",
            format!("Unlocked folder '{}' with PIN", folder_name),
        )
    } else {
        (
            "UNLOCK_FAIL",
            format!("Invalid PIN attempt for folder '{}'", folder_name),
        )
    };
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        user_id,
        action,
        &detail,
    )
}
