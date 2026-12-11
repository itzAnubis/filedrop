use super::*;

/// Global search across all accessible shared drive files for `user`.
pub fn search_accessible_drive_files(
    conn: &Connection,
    user: &UserRecord,
    query: &str,
    limit: usize,
) -> Result<Vec<GlobalDriveHit>> {
    let term = query.trim().to_lowercase();
    if term.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = format!("%{}%", term);
    let mut stmt = conn.prepare(
        "SELECT d.id, d.name, f.id, f.folder_id, f.name, v.file_size_bytes, u.full_name, f.updated_at
         FROM drive_files f
         JOIN shared_drives d ON d.id = f.drive_id
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         JOIN users u ON u.id = v.uploaded_by
         WHERE d.is_archived = 0
           AND f.deleted_at IS NULL
           AND (LOWER(f.name) LIKE ?1 OR LOWER(d.name) LIKE ?1 OR LOWER(u.full_name) LIKE ?1)
         ORDER BY f.updated_at DESC
         LIMIT 200",
    )?;
    let rows = stmt.query_map(params![pattern], |r| {
        Ok(GlobalDriveHit {
            drive_id: r.get(0)?,
            drive_name: r.get(1)?,
            file_id: r.get(2)?,
            folder_id: r.get(3)?,
            file_name: r.get(4)?,
            file_size_bytes: r.get(5)?,
            uploaded_by_name: r.get(6)?,
            updated_at: r.get(7)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        let hit = row?;
        if resolve_user_drive_role(conn, &hit.drive_id, user)?.is_some() {
            out.push(hit);
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

/// Returns an O(1) monotonic state version for shared drives (or a specific drive) using indexed event IDs.
pub fn get_drives_state_version(conn: &Connection, drive_id: Option<&str>) -> i64 {
    match drive_id {
        Some(did) => conn
            .query_row(
                "SELECT COALESCE(MAX(id), 0) FROM drive_events WHERE drive_id = ?1",
                params![did],
                |r| r.get(0),
            )
            .unwrap_or(0),
        None => conn
            .query_row("SELECT COALESCE(MAX(id), 0) FROM drive_events", [], |r| {
                r.get(0)
            })
            .unwrap_or(0),
    }
}
