use super::*;

/// Creates a transfer record, attaches explicit recipients (if any), and logs the UPLOAD event.
pub fn create_transfer(conn: &Connection, input: &NewTransfer) -> Result<()> {
    let sender_mac = crate::auth::resolve_mac_for_ip(input.sender_ip).or_else(|| {
        conn.query_row(
            "SELECT mac_address FROM users WHERE id = ?1",
            params![input.sender_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
    });

    let effective_thread_id = input.thread_id.unwrap_or(input.id);

    conn.execute(
        "INSERT INTO transfers (
            id, sender_id, sender_ip, sender_mac, original_filename, mime_type,
            file_size_bytes, stored_blob_name, sha256_hash, nonce_hex,
            is_sanitized, is_quarantined, security_status, security_flags,
            visibility_mode, target_department, pin_hash,
            max_downloads, note, expires_at, parent_transfer_id, thread_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
        params![
            input.id,
            input.sender_id,
            input.sender_ip,
            sender_mac,
            input.original_filename,
            input.mime_type,
            input.file_size_bytes,
            input.stored_blob_name,
            input.sha256_hash,
            input.nonce_hex,
            if input.is_sanitized { 1 } else { 0 },
            if input.is_quarantined { 1 } else { 0 },
            input.security_status,
            input.security_flags,
            input.visibility_mode,
            input.target_department,
            input.pin_hash,
            input.max_downloads,
            input.note,
            input.expires_at,
            input.parent_transfer_id,
            effective_thread_id,
        ],
    )?;

    for &uid in input.recipient_user_ids {
        conn.execute(
            "INSERT OR IGNORE INTO transfer_recipients (transfer_id, user_id, is_explicit) VALUES (?1, ?2, 1)",
            params![input.id, uid],
        )?;
    }

    let sec_note = if input.security_flags.is_empty() {
        String::new()
    } else {
        format!(" [{} : {}]", input.security_status, input.security_flags)
    };
    log_audit_event(
        conn,
        input.id,
        Some(input.sender_id),
        input.sender_ip,
        "UPLOAD",
        &format!(
            "Uploaded '{}' ({} bytes){}",
            input.original_filename, input.file_size_bytes, sec_note
        ),
    )?;

    Ok(())
}


/// Marks any expired or download-exhausted transfers as ARCHIVED for recipients.
pub fn sync_archived_transfers(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare(
        "SELECT id FROM transfers
         WHERE archived_at IS NULL
           AND deleted_at IS NULL
           AND (
               expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
               OR (max_downloads IS NOT NULL AND recipient_downloads >= max_downloads)
           )",
    )?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<_>>>()?;

    if ids.is_empty() {
        return Ok(0);
    }

    let updated = conn.execute(
        "UPDATE transfers
         SET archived_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE archived_at IS NULL
           AND deleted_at IS NULL
           AND (
               expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
               OR (max_downloads IS NOT NULL AND recipient_downloads >= max_downloads)
           )",
        [],
    )?;

    for tid in &ids {
        let _ = log_audit_event(
            conn,
            tid,
            None,
            "127.0.0.1",
            "ARCHIVED_FOR_RECIPIENT",
            "Transfer expired or reached max downloads; archived for recipients",
        );
    }

    Ok(updated)
}


pub fn revoke_transfer(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: i64,
    actor_ip: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE transfers
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?1 AND sender_id = ?2 AND revoked_at IS NULL AND deleted_at IS NULL",
        params![transfer_id, actor_user_id],
    )?;

    if changed > 0 {
        log_audit_event(
            conn,
            transfer_id,
            Some(actor_user_id),
            actor_ip,
            "REVOKED",
            "Sender revoked transfer access",
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}


pub fn archive_transfer(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: i64,
    actor_ip: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE transfers
         SET archived_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?1 AND sender_id = ?2
           AND archived_at IS NULL AND revoked_at IS NULL AND deleted_at IS NULL",
        params![transfer_id, actor_user_id],
    )?;

    if changed > 0 {
        log_audit_event(
            conn,
            transfer_id,
            Some(actor_user_id),
            actor_ip,
            "ARCHIVED_FOR_RECIPIENT",
            "Sender manually archived transfer",
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}


pub fn restore_transfer(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: i64,
    actor_ip: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE transfers
         SET archived_at = NULL,
             is_locked = 0,
             failed_pin_attempts = 0,
             expires_at = CASE
                 WHEN expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 THEN strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+24 hours')
                 ELSE expires_at
             END,
             max_downloads = CASE
                 WHEN max_downloads IS NOT NULL AND recipient_downloads >= max_downloads
                 THEN recipient_downloads + 1
                 ELSE max_downloads
             END
         WHERE id = ?1 AND sender_id = ?2
           AND (archived_at IS NOT NULL OR is_locked = 1)
           AND revoked_at IS NULL AND deleted_at IS NULL",
        params![transfer_id, actor_user_id],
    )?;

    if changed > 0 {
        log_audit_event(
            conn,
            transfer_id,
            Some(actor_user_id),
            actor_ip,
            "UPLOAD",
            "Sender restored archived transfer",
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}


/// Lists transfers soft-deleted by their sender (the transfer recycle bin).
pub fn list_deleted_transfers(
    conn: &Connection,
    sender_id: i64,
) -> Result<Vec<TrashTransferItem>> {
    let mut stmt = conn.prepare(
        "SELECT id, original_filename, mime_type, file_size_bytes, deleted_at, expires_at,
                download_count, max_downloads
         FROM transfers
         WHERE sender_id = ?1 AND deleted_at IS NOT NULL
         ORDER BY deleted_at DESC",
    )?;
    let rows = stmt.query_map(params![sender_id], |row| {
        Ok(TrashTransferItem {
            id: row.get(0)?,
            original_filename: row.get(1)?,
            mime_type: row.get(2)?,
            file_size_bytes: row.get(3)?,
            deleted_at: row.get(4)?,
            expires_at: row.get(5)?,
            download_count: row.get(6)?,
            max_downloads: row.get(7)?,
        })
    })?;
    rows.collect()
}


/// Restores a soft-deleted transfer from the recycle bin.
pub fn restore_deleted_transfer(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: i64,
    actor_ip: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE transfers
         SET deleted_at = NULL, deleted_by = NULL
         WHERE id = ?1 AND sender_id = ?2 AND deleted_at IS NOT NULL",
        params![transfer_id, actor_user_id],
    )?;

    if changed > 0 {
        log_audit_event(
            conn,
            transfer_id,
            Some(actor_user_id),
            actor_ip,
            "UPLOAD",
            "Sender restored transfer from recycle bin",
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}


pub fn soft_delete_transfer(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: i64,
    actor_ip: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE transfers
         SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             deleted_by = ?2
         WHERE id = ?1 AND deleted_at IS NULL",
        params![transfer_id, actor_user_id],
    )?;

    if changed > 0 {
        log_audit_event(
            conn,
            transfer_id,
            Some(actor_user_id),
            actor_ip,
            "SOFT_DELETED",
            "Transfer soft-deleted from user views (preserved in audit vault)",
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}
