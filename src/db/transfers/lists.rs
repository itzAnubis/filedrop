use super::*;


pub fn list_recipient_inbox(
    conn: &Connection,
    user_id: i64,
    user_department: &str,
) -> Result<Vec<TransferSummary>> {
    list_recipient_inbox_page(conn, user_id, user_department, -1, 0)
}


pub fn list_recipient_inbox_page(
    conn: &Connection,
    user_id: i64,
    user_department: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<TransferSummary>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT
            t.id, t.sender_id, t.original_filename, t.mime_type, t.file_size_bytes,
            t.visibility_mode, t.target_department, t.is_sanitized,
            t.is_quarantined, t.security_status, t.security_flags,
            (t.pin_hash IS NOT NULL) AS has_pin,
            t.download_count, t.max_downloads, t.expires_at, t.created_at,
            t.parent_transfer_id, COALESCE(t.thread_id, t.id) AS eff_thread,
            (SELECT COUNT(*) FROM transfers t2 WHERE COALESCE(t2.thread_id, t2.id) = COALESCE(t.thread_id, t.id) AND t2.deleted_at IS NULL) AS thread_count,
            su.full_name, su.department
         FROM transfers t
         JOIN users su ON su.id = t.sender_id
         LEFT JOIN transfer_recipients tr ON tr.transfer_id = t.id
         WHERE t.deleted_at IS NULL
           AND t.revoked_at IS NULL
           AND t.archived_at IS NULL
           AND t.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           AND (t.max_downloads IS NULL OR t.recipient_downloads < t.max_downloads)
           AND (
               (t.visibility_mode = 'specific_users' AND tr.user_id = ?1 AND tr.is_explicit = 1)
               OR t.visibility_mode = 'department'
           )
         ORDER BY t.created_at DESC
         LIMIT ?2 OFFSET ?3",
    )?;

    let rows = stmt.query_map(params![user_id, limit, offset], |row| {
        Ok(TransferSummary {
            id: row.get(0)?,
            sender_id: row.get(1)?,
            original_filename: row.get(2)?,
            mime_type: row.get(3)?,
            file_size_bytes: row.get(4)?,
            visibility_mode: row.get(5)?,
            target_department: row.get(6)?,
            is_sanitized: row.get::<_, i64>(7)? == 1,
            is_quarantined: row.get::<_, i64>(8)? == 1,
            security_status: row.get(9)?,
            security_flags: row.get(10)?,
            has_pin: row.get::<_, i64>(11)? == 1,
            download_count: row.get(12)?,
            max_downloads: row.get(13)?,
            expires_at: row.get(14)?,
            status: "ACTIVE".to_string(),
            created_at: row.get(15)?,
            parent_transfer_id: row.get(16)?,
            thread_id: row.get(17)?,
            thread_count: row.get(18)?,
            sender_name: row.get(19)?,
            sender_department: row.get(20)?,
        })
    })?;

    let mut out = Vec::new();
    for item in rows {
        let t = item?;
        if t.visibility_mode == "department"
            && !department_matches(t.target_department.as_deref(), user_department)
        {
            continue;
        }
        out.push(t);
    }
    Ok(out)
}


pub fn list_sender_vault(conn: &Connection, sender_id: i64) -> Result<Vec<TransferSummary>> {
    list_sender_vault_page(conn, sender_id, -1, 0)
}


pub fn list_sender_vault_page(
    conn: &Connection,
    sender_id: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<TransferSummary>> {
    let mut stmt = conn.prepare(
        "SELECT
            id, sender_id, original_filename, mime_type, file_size_bytes,
            visibility_mode, target_department, is_sanitized,
            is_quarantined, security_status, security_flags,
            (pin_hash IS NOT NULL) AS has_pin,
            download_count, max_downloads, expires_at,
            CASE
                WHEN revoked_at IS NOT NULL THEN 'REVOKED'
                WHEN archived_at IS NOT NULL
                  OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                  OR (max_downloads IS NOT NULL AND recipient_downloads >= max_downloads)
                THEN 'ARCHIVED'
                ELSE 'ACTIVE'
            END AS status,
            created_at,
            parent_transfer_id,
            COALESCE(thread_id, id) AS eff_thread,
            (SELECT COUNT(*) FROM transfers t2 WHERE COALESCE(t2.thread_id, t2.id) = COALESCE(transfers.thread_id, transfers.id) AND t2.deleted_at IS NULL) AS thread_count,
            (SELECT full_name FROM users WHERE id = sender_id),
            (SELECT department FROM users WHERE id = sender_id)
         FROM transfers
         WHERE sender_id = ?1
           AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?2 OFFSET ?3",
    )?;

    let rows = stmt.query_map(params![sender_id, limit, offset], |row| {
        Ok(TransferSummary {
            id: row.get(0)?,
            sender_id: row.get(1)?,
            original_filename: row.get(2)?,
            mime_type: row.get(3)?,
            file_size_bytes: row.get(4)?,
            visibility_mode: row.get(5)?,
            target_department: row.get(6)?,
            is_sanitized: row.get::<_, i64>(7)? == 1,
            is_quarantined: row.get::<_, i64>(8)? == 1,
            security_status: row.get(9)?,
            security_flags: row.get(10)?,
            has_pin: row.get::<_, i64>(11)? == 1,
            download_count: row.get(12)?,
            max_downloads: row.get(13)?,
            expires_at: row.get(14)?,
            status: row.get(15)?,
            created_at: row.get(16)?,
            parent_transfer_id: row.get(17)?,
            thread_id: row.get(18)?,
            thread_count: row.get(19)?,
            sender_name: row.get(20)?,
            sender_department: row.get(21)?,
        })
    })?;

    rows.collect()
}
