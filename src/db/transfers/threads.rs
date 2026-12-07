use super::*;


/// Lists all non-deleted transfers belonging to a thread (chronological order, like an email chain)
/// that the given user is authorized to see.
pub fn list_thread_transfers(
    conn: &Connection,
    thread_id: &str,
    user_id: i64,
    user_department: &str,
    is_admin: bool,
) -> Result<Vec<ThreadTransferItem>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.parent_transfer_id, t.sender_id, u.full_name, u.username,
                t.original_filename, t.mime_type, t.file_size_bytes, t.note,
                (t.pin_hash IS NOT NULL) AS has_pin,
                t.is_quarantined, t.security_status,
                CASE
                    WHEN t.revoked_at IS NOT NULL THEN 'REVOKED'
                    WHEN t.archived_at IS NOT NULL THEN 'ARCHIVED'
                    ELSE 'ACTIVE'
                END AS status,
                t.created_at,
                t.visibility_mode, t.target_department
         FROM transfers t
         JOIN users u ON u.id = t.sender_id
         WHERE COALESCE(t.thread_id, t.id) = ?1
           AND t.deleted_at IS NULL
         ORDER BY t.created_at ASC, t.rowid ASC",
    )?;

    let rows = stmt.query_map(params![thread_id], |r| {
        Ok((
            ThreadTransferItem {
                id: r.get(0)?,
                parent_transfer_id: r.get(1)?,
                sender_id: r.get(2)?,
                sender_name: r.get(3)?,
                sender_username: r.get(4)?,
                original_filename: r.get(5)?,
                mime_type: r.get(6)?,
                file_size_bytes: r.get(7)?,
                note: r.get(8)?,
                has_pin: r.get::<_, i64>(9)? == 1,
                is_quarantined: r.get::<_, i64>(10)? == 1,
                security_status: r.get(11)?,
                status: r.get(12)?,
                created_at: r.get(13)?,
            },
            r.get::<_, String>(14)?,
            r.get::<_, Option<String>>(15)?,
        ))
    })?;

    let mut out = Vec::new();
    for item in rows {
        let (entry, vis_mode, target_dept) = item?;
        let allowed = is_admin
            || entry.sender_id == user_id
            || match vis_mode.as_str() {
                "link_only" => true,
                "department" => department_matches(target_dept.as_deref(), user_department),
                "specific_users" => is_explicit_recipient(conn, &entry.id, user_id),
                _ => false,
            };
        if allowed {
            out.push(entry);
        }
    }
    Ok(out)
}
