use super::*;


pub fn get_transfer_gate_info(
    conn: &Connection,
    transfer_id: &str,
) -> Result<Option<TransferGateInfo>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.sender_id, u.full_name, t.sender_ip, COALESCE(t.sender_mac, u.mac_address),
                t.original_filename, t.mime_type,
                t.file_size_bytes, t.sha256_hash, t.note,
                t.is_quarantined, t.security_status, t.security_flags,
                t.visibility_mode, t.target_department,
                (t.pin_hash IS NOT NULL) AS has_pin, t.is_locked,
                t.download_count, t.max_downloads, t.expires_at,
                t.archived_at, t.revoked_at, t.deleted_at,
                t.parent_transfer_id, COALESCE(t.thread_id, t.id), t.created_at
         FROM transfers t
         JOIN users u ON u.id = t.sender_id
         WHERE t.id = ?1",
    )?;
    let mut rows = stmt.query_map(params![transfer_id], |r| {
        Ok(TransferGateInfo {
            id: r.get(0)?,
            sender_id: r.get(1)?,
            sender_name: r.get(2)?,
            sender_ip: r.get(3)?,
            sender_mac: r.get(4)?,
            original_filename: r.get(5)?,
            mime_type: r.get(6)?,
            file_size_bytes: r.get(7)?,
            sha256_hash: r.get(8)?,
            note: r.get(9)?,
            is_quarantined: r.get::<_, i64>(10)? == 1,
            security_status: r.get(11)?,
            security_flags: r.get(12)?,
            visibility_mode: r.get(13)?,
            target_department: r.get(14)?,
            has_pin: r.get::<_, i64>(15)? == 1,
            is_locked: r.get::<_, i64>(16)? == 1,
            download_count: r.get(17)?,
            max_downloads: r.get(18)?,
            expires_at: r.get(19)?,
            archived_at: r.get(20)?,
            revoked_at: r.get(21)?,
            deleted_at: r.get(22)?,
            parent_transfer_id: r.get(23)?,
            thread_id: r.get(24)?,
            created_at: r.get(25)?,
        })
    })?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}


pub fn record_recipient_view(
    conn: &Connection,
    transfer_id: &str,
    user_id: i64,
    actor_ip: &str,
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO transfer_recipients (transfer_id, user_id, is_explicit) VALUES (?1, ?2, 0)",
        params![transfer_id, user_id],
    )?;
    let changed = conn.execute(
        "UPDATE transfer_recipients
         SET first_viewed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE transfer_id = ?1 AND user_id = ?2 AND first_viewed_at IS NULL",
        params![transfer_id, user_id],
    )?;
    if changed > 0 {
        let _ = log_audit_event(
            conn,
            transfer_id,
            Some(user_id),
            actor_ip,
            "VIEW",
            "Recipient opened drop gate",
        );
    }
    Ok(())
}


pub fn record_recipient_download(
    conn: &Connection,
    transfer_id: &str,
    user_id: i64,
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO transfer_recipients (transfer_id, user_id, is_explicit) VALUES (?1, ?2, 0)",
        params![transfer_id, user_id],
    )?;
    conn.execute(
        "UPDATE transfer_recipients
         SET first_viewed_at = COALESCE(first_viewed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
             downloaded_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             download_count = download_count + 1
         WHERE transfer_id = ?1 AND user_id = ?2",
        params![transfer_id, user_id],
    )?;
    Ok(())
}


pub fn list_transfer_recipients(
    conn: &Connection,
    transfer_id: &str,
) -> Result<Vec<RecipientActivity>> {
    let mut stmt = conn.prepare(
        "SELECT tr.user_id, u.username, u.full_name, u.department,
                tr.first_viewed_at, tr.downloaded_at, tr.download_count
         FROM transfer_recipients tr
         JOIN users u ON u.id = tr.user_id
         WHERE tr.transfer_id = ?1
         ORDER BY u.full_name ASC",
    )?;
    let rows = stmt.query_map(params![transfer_id], |r| {
        Ok(RecipientActivity {
            user_id: r.get(0)?,
            username: r.get(1)?,
            full_name: r.get(2)?,
            department: r.get(3)?,
            first_viewed_at: r.get(4)?,
            downloaded_at: r.get(5)?,
            download_count: r.get(6)?,
        })
    })?;
    rows.collect()
}


pub fn is_explicit_recipient(conn: &Connection, transfer_id: &str, user_id: i64) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM transfer_recipients WHERE transfer_id = ?1 AND user_id = ?2 AND is_explicit = 1",
        params![transfer_id, user_id],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}
