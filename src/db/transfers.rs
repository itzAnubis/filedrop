use super::audit::log_audit_event;
use rusqlite::{params, Connection, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TransferSummary {
    pub id: String,
    pub sender_id: i64,
    pub original_filename: String,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub visibility_mode: String,
    pub target_department: Option<String>,
    pub is_sanitized: bool,
    pub is_quarantined: bool,
    pub security_status: String,
    pub security_flags: String,
    pub has_pin: bool,
    pub download_count: i64,
    pub max_downloads: Option<i64>,
    pub expires_at: String,
    pub status: String, // "ACTIVE" | "ARCHIVED" | "REVOKED"
    pub created_at: String,
    pub parent_transfer_id: Option<String>,
    pub thread_id: Option<String>,
    pub thread_count: i64,
}

pub fn format_size(bytes: i64, is_rtl: bool) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= MB {
        if is_rtl {
            format!("{:.2} م.ب", b / MB)
        } else {
            format!("{:.2} MB", b / MB)
        }
    } else {
        let kb = (b / KB).max(0.1);
        if is_rtl {
            format!("{:.1} ك.ب", kb)
        } else {
            format!("{:.1} KB", kb)
        }
    }
}

impl TransferSummary {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        format_size(self.file_size_bytes, *is_rtl)
    }

    pub fn display_security_flags(&self, is_rtl: &bool) -> String {
        crate::crypto::localize_security_flags(&self.security_flags, *is_rtl)
    }
}

pub fn department_matches(target_department: Option<&str>, user_dept: &str) -> bool {
    let Some(raw) = target_department else {
        return false;
    };
    let user_depts = crate::db::parse_departments(user_dept);
    raw.split([',', '\u{060C}'])
        .map(str::trim)
        .any(|target| {
            let target_lower = target.to_lowercase();
            !target.is_empty()
                && user_depts
                    .iter()
                    .any(|ud| ud.to_lowercase() == target_lower)
        })
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferGateInfo {
    pub id: String,
    pub sender_id: i64,
    pub sender_name: String,
    pub sender_ip: String,
    pub sender_mac: Option<String>,
    pub original_filename: String,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub sha256_hash: String,
    pub note: Option<String>,
    pub is_quarantined: bool,
    pub security_status: String,
    pub security_flags: String,
    pub visibility_mode: String,
    pub target_department: Option<String>,
    pub has_pin: bool,
    pub is_locked: bool,
    pub download_count: i64,
    pub max_downloads: Option<i64>,
    pub expires_at: String,
    pub archived_at: Option<String>,
    pub revoked_at: Option<String>,
    pub deleted_at: Option<String>,
    pub parent_transfer_id: Option<String>,
    pub thread_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadTransferItem {
    pub id: String,
    pub parent_transfer_id: Option<String>,
    pub sender_id: i64,
    pub sender_name: String,
    pub sender_username: String,
    pub original_filename: String,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub note: Option<String>,
    pub has_pin: bool,
    pub is_quarantined: bool,
    pub security_status: String,
    pub status: String, // "ACTIVE" | "ARCHIVED" | "REVOKED"
    pub created_at: String,
}

impl ThreadTransferItem {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        format_size(self.file_size_bytes, *is_rtl)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StorageBreakdown {
    pub disk_total_bytes: i64,
    pub disk_file_count: usize,
    pub active_count: i64,
    pub active_bytes: i64,
    pub archived_count: i64,
    pub archived_bytes: i64,
    pub deleted_count: i64,
    pub deleted_bytes: i64,
    pub purged_count: i64,
    pub drive_bytes: i64,
    pub program_bytes: i64,
    pub purgeable_count: i64,
    pub purgeable_bytes: i64,
}

impl StorageBreakdown {
    pub fn display_bytes(&self, bytes: &i64, is_rtl: &bool) -> String {
        if *bytes <= 0 {
            return if *is_rtl { "0 ك.ب".to_string() } else { "0 KB".to_string() };
        }
        format_size(*bytes, *is_rtl)
    }
}

impl TransferGateInfo {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        format_size(self.file_size_bytes, *is_rtl)
    }

    pub fn display_security_flags(&self, is_rtl: &bool) -> String {
        crate::crypto::localize_security_flags(&self.security_flags, *is_rtl)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RecipientActivity {
    pub user_id: i64,
    pub username: String,
    pub full_name: String,
    pub department: String,
    pub first_viewed_at: Option<String>,
    pub downloaded_at: Option<String>,
    pub download_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandStats {
    pub total_transfers: i64,
    pub active_transfers: i64,
    pub archived_transfers: i64,
    pub revoked_transfers: i64,
    pub total_downloads: i64,
    pub blocked_malicious: i64,
    pub total_bytes: i64,
}

impl CommandStats {
    pub fn display_total_size(&self, is_rtl: &bool) -> String {
        format_size(self.total_bytes, *is_rtl)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TopSenderStat {
    pub username: String,
    pub full_name: String,
    pub department: String,
    pub files_sent: i64,
    pub total_bytes: i64,
    pub total_downloads: i64,
}

impl TopSenderStat {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        format_size(self.total_bytes, *is_rtl)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DepartmentStat {
    pub department: String,
    pub user_count: i64,
    pub files_sent: i64,
    pub total_downloads: i64,
}

pub struct NewTransfer<'a> {
    pub id: &'a str,
    pub sender_id: i64,
    pub sender_ip: &'a str,
    pub original_filename: &'a str,
    pub mime_type: &'a str,
    pub file_size_bytes: i64,
    pub stored_blob_name: &'a str,
    pub sha256_hash: &'a str,
    pub nonce_hex: &'a str,
    pub is_sanitized: bool,
    pub is_quarantined: bool,
    pub security_status: &'a str,
    pub security_flags: &'a str,
    pub visibility_mode: &'a str,
    pub target_department: Option<&'a str>,
    pub pin_hash: Option<&'a str>,
    pub max_downloads: Option<i64>,
    pub note: Option<&'a str>,
    pub expires_at: &'a str,
    pub recipient_user_ids: &'a [i64],
    pub parent_transfer_id: Option<&'a str>,
    pub thread_id: Option<&'a str>,
}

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

pub fn get_transfer_gate_info(
    conn: &Connection,
    transfer_id: &str,
) -> Result<Option<TransferGateInfo>> {
    sync_archived_transfers(conn)?;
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

pub fn list_recipient_inbox(
    conn: &Connection,
    user_id: i64,
    user_department: &str,
) -> Result<Vec<TransferSummary>> {
    sync_archived_transfers(conn)?;

    let mut stmt = conn.prepare(
        "SELECT DISTINCT
            t.id, t.sender_id, t.original_filename, t.mime_type, t.file_size_bytes,
            t.visibility_mode, t.target_department, t.is_sanitized,
            t.is_quarantined, t.security_status, t.security_flags,
            (t.pin_hash IS NOT NULL) AS has_pin,
            t.download_count, t.max_downloads, t.expires_at, t.created_at,
            t.parent_transfer_id, COALESCE(t.thread_id, t.id) AS eff_thread,
            (SELECT COUNT(*) FROM transfers t2 WHERE COALESCE(t2.thread_id, t2.id) = COALESCE(t.thread_id, t.id) AND t2.deleted_at IS NULL) AS thread_count
         FROM transfers t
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
         ORDER BY t.created_at DESC",
    )?;

    let rows = stmt.query_map(params![user_id], |row| {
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
    sync_archived_transfers(conn)?;

    let mut stmt = conn.prepare(
        "SELECT
            id, sender_id, original_filename, mime_type, file_size_bytes,
            visibility_mode, target_department, is_sanitized,
            is_quarantined, security_status, security_flags,
            (pin_hash IS NOT NULL) AS has_pin,
            download_count, max_downloads, expires_at,
            CASE
                WHEN revoked_at IS NOT NULL THEN 'REVOKED'
                WHEN archived_at IS NOT NULL THEN 'ARCHIVED'
                ELSE 'ACTIVE'
            END AS status,
            created_at,
            parent_transfer_id,
            COALESCE(thread_id, id) AS eff_thread,
            (SELECT COUNT(*) FROM transfers t2 WHERE COALESCE(t2.thread_id, t2.id) = COALESCE(transfers.thread_id, transfers.id) AND t2.deleted_at IS NULL) AS thread_count
         FROM transfers
         WHERE sender_id = ?1
           AND deleted_at IS NULL
         ORDER BY created_at DESC",
    )?;

    let rows = stmt.query_map(params![sender_id], |row| {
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
        })
    })?;

    rows.collect()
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

pub fn get_command_stats(conn: &Connection) -> Result<CommandStats> {
    sync_archived_transfers(conn)?;
    let (total_transfers, active_transfers, archived_transfers, revoked_transfers, total_downloads, total_bytes) =
        conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND archived_at IS NULL AND deleted_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN archived_at IS NOT NULL AND revoked_at IS NULL AND deleted_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL AND deleted_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(download_count), 0),
                COALESCE(SUM(file_size_bytes), 0)
             FROM transfers",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;

    let blocked_malicious: i64 = conn.query_row(
        "SELECT COUNT(*) FROM transfer_audit_logs WHERE action = 'BLOCKED_MALICIOUS'",
        [],
        |r| r.get(0),
    )?;

    Ok(CommandStats {
        total_transfers,
        active_transfers,
        archived_transfers,
        revoked_transfers,
        total_downloads,
        blocked_malicious,
        total_bytes,
    })
}

pub fn list_top_senders(conn: &Connection, limit: i64) -> Result<Vec<TopSenderStat>> {
    let mut stmt = conn.prepare(
        "SELECT u.username, u.full_name, u.department,
                COUNT(t.id) AS files_sent,
                COALESCE(SUM(t.file_size_bytes), 0) AS total_bytes,
                COALESCE(SUM(t.download_count), 0) AS total_downloads
         FROM users u
         LEFT JOIN transfers t ON t.sender_id = u.id
         GROUP BY u.id
         HAVING files_sent > 0
         ORDER BY files_sent DESC, total_downloads DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |r| {
        Ok(TopSenderStat {
            username: r.get(0)?,
            full_name: r.get(1)?,
            department: r.get(2)?,
            files_sent: r.get(3)?,
            total_bytes: r.get(4)?,
            total_downloads: r.get(5)?,
        })
    })?;
    rows.collect()
}

pub fn list_department_stats(conn: &Connection) -> Result<Vec<DepartmentStat>> {
    let mut stmt = conn.prepare(
        "SELECT u.id, u.department,
                COUNT(t.id) AS files_sent,
                COALESCE(SUM(t.download_count), 0) AS total_downloads
         FROM users u
         LEFT JOIN transfers t ON t.sender_id = u.id
         GROUP BY u.id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;

    let mut agg: BTreeMap<String, (String, HashSet<i64>, i64, i64)> = BTreeMap::new();
    for item in rows {
        let (uid, raw_dept, files_sent, total_downloads) = item?;
        for dept in crate::db::parse_departments(&raw_dept) {
            let key = dept.to_lowercase();
            let entry = agg
                .entry(key)
                .or_insert_with(|| (dept, HashSet::new(), 0, 0));
            entry.1.insert(uid);
            entry.2 += files_sent;
            entry.3 += total_downloads;
        }
    }

    let mut out: Vec<DepartmentStat> = agg
        .into_values()
        .map(|(department, users, files_sent, total_downloads)| DepartmentStat {
            department,
            user_count: users.len() as i64,
            files_sent,
            total_downloads,
        })
        .collect();
    out.sort_by(|a, b| {
        b.files_sent
            .cmp(&a.files_sent)
            .then_with(|| b.user_count.cmp(&a.user_count))
            .then_with(|| a.department.cmp(&b.department))
    });
    Ok(out)
}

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

/// Computes disk usage & breakdown across active, archived, and soft-deleted/revoked transfers.
pub fn get_storage_breakdown(conn: &Connection, blob_dir: &Path) -> Result<StorageBreakdown> {
    sync_archived_transfers(conn)?;

    let (
        active_count,
        active_bytes,
        archived_count,
        archived_bytes,
        deleted_count,
        deleted_bytes,
        purged_count,
        purgeable_count,
        purgeable_bytes,
    ) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NULL AND blob_purged_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NULL AND blob_purged_at IS NULL THEN file_size_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NOT NULL AND blob_purged_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NOT NULL AND blob_purged_at IS NULL THEN file_size_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (deleted_at IS NOT NULL OR revoked_at IS NOT NULL) AND blob_purged_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (deleted_at IS NOT NULL OR revoked_at IS NOT NULL) AND blob_purged_at IS NULL THEN file_size_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN blob_purged_at IS NOT NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN blob_purged_at IS NULL AND (deleted_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN blob_purged_at IS NULL AND (deleted_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) THEN file_size_bytes ELSE 0 END), 0)
         FROM transfers",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        },
    )?;

    let drive_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(v.file_size_bytes), 0)
             FROM drive_file_versions v
             JOIN drive_files f ON f.id = v.file_id
             WHERE f.deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let program_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(file_size_bytes), 0) FROM programs WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut disk_total_bytes: i64 = 0;
    let mut disk_file_count: usize = 0;
    if let Ok(entries) = fs::read_dir(blob_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
            {
                disk_file_count += 1;
                disk_total_bytes += meta.len() as i64;
            }
        }
    }

    Ok(StorageBreakdown {
        disk_total_bytes,
        disk_file_count,
        active_count,
        active_bytes,
        archived_count,
        archived_bytes,
        deleted_count,
        deleted_bytes,
        purged_count,
        drive_bytes,
        program_bytes,
        purgeable_count,
        purgeable_bytes,
    })
}

/// Removes encrypted blob files from disk for soft-deleted/revoked (and optionally expired) transfers
/// older than `older_than_days`, while preserving all DB records and audit logs.
/// Returns `(purged_files_count, freed_bytes)`.
pub fn purge_old_blobs(
    conn: &Connection,
    blob_dir: &Path,
    older_than_days: i64,
    include_expired: bool,
) -> Result<(usize, i64)> {
    sync_archived_transfers(conn)?;
    let days = older_than_days.clamp(0, 3650);
    let cutoff_modifier = format!("-{} days", days);

    let sql = if include_expired {
        "SELECT id, stored_blob_name, file_size_bytes
         FROM transfers
         WHERE blob_purged_at IS NULL
           AND (
               deleted_at IS NOT NULL
               OR revoked_at IS NOT NULL
               OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           )
           AND COALESCE(deleted_at, revoked_at, expires_at) <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)"
    } else {
        "SELECT id, stored_blob_name, file_size_bytes
         FROM transfers
         WHERE blob_purged_at IS NULL
           AND (deleted_at IS NOT NULL OR revoked_at IS NOT NULL)
           AND COALESCE(deleted_at, revoked_at) <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)"
    };

    let mut stmt = conn.prepare(sql)?;
    let candidates: Vec<(String, String, i64)> = stmt
        .query_map(params![cutoff_modifier], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<Result<Vec<_>>>()?;

    let mut purged_count = 0usize;
    let mut freed_bytes = 0i64;

    for (tid, blob_name, recorded_size) in candidates {
        let path = blob_dir.join(&blob_name);
        let disk_size = fs::metadata(&path).map(|m| m.len() as i64).unwrap_or(recorded_size);
        let removed_ok = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if removed_ok {
            conn.execute(
                "UPDATE transfers SET blob_purged_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?1",
                params![tid],
            )?;
            purged_count += 1;
            freed_bytes += disk_size;
        }
    }

    Ok((purged_count, freed_bytes))
}

/// Returns an O(1) monotonic state version for transfer tables based on the audit log tail.
pub fn get_transfers_state_version(conn: &Connection) -> i64 {
    let _ = sync_archived_transfers(conn);
    conn.query_row(
        "SELECT COALESCE(MAX(id), 0) FROM transfer_audit_logs",
        [],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{audit::verify_audit_chain, open_db, users::create_user};

    #[test]
    fn test_archive_on_expiry_hides_from_recipient_but_keeps_for_sender() {
        let conn = open_db(":memory:").unwrap();

        let sender_id = create_user(&conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", Some("1.55.2.10"), "hash1").unwrap();
        let recipient_id = create_user(&conn, "youssef", "Youssef Ahmed", "Logistics", "user", Some("1.55.2.20"), "hash2").unwrap();

        create_transfer(
            &conn,
            &NewTransfer {
                id: "drop_active",
                sender_id,
                sender_ip: "1.55.2.10",
                original_filename: "active_orders.pdf",
                mime_type: "application/pdf",
                file_size_bytes: 2048,
                stored_blob_name: "blob_active.enc",
                sha256_hash: "aaa111",
                nonce_hex: "nonce1",
                is_sanitized: true,
                is_quarantined: false,
                security_status: "CLEAN",
                security_flags: "",
                visibility_mode: "specific_users",
                target_department: None,
                pin_hash: Some("pin_hash_1"),
                max_downloads: Some(3),
                note: None,
                expires_at: "2099-01-01T00:00:00.000Z",
                recipient_user_ids: &[recipient_id],
                parent_transfer_id: None,
                thread_id: None,
            },
        ).unwrap();

        create_transfer(
            &conn,
            &NewTransfer {
                id: "drop_expired",
                sender_id,
                sender_ip: "1.55.2.10",
                original_filename: "old_roster.pdf",
                mime_type: "application/pdf",
                file_size_bytes: 4096,
                stored_blob_name: "blob_expired.enc",
                sha256_hash: "bbb222",
                nonce_hex: "nonce2",
                is_sanitized: false,
                is_quarantined: false,
                security_status: "CLEAN",
                security_flags: "",
                visibility_mode: "specific_users",
                target_department: None,
                pin_hash: None,
                max_downloads: None,
                note: None,
                expires_at: "2020-01-01T00:00:00.000Z",
                recipient_user_ids: &[recipient_id],
                parent_transfer_id: None,
                thread_id: None,
            },
        ).unwrap();

        let inbox = list_recipient_inbox(&conn, recipient_id, "Logistics").unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].id, "drop_active");

        let sent = list_sender_vault(&conn, sender_id).unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent.iter().find(|t| t.id == "drop_expired").unwrap().status, "ARCHIVED");
    }

    #[test]
    fn test_soft_delete_and_hard_delete_blocks() {
        let conn = open_db(":memory:").unwrap();
        let sender_id = create_user(&conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", None, "hash1").unwrap();

        create_transfer(
            &conn,
            &NewTransfer {
                id: "drop_soft",
                sender_id,
                sender_ip: "1.55.2.10",
                original_filename: "memo.pdf",
                mime_type: "application/pdf",
                file_size_bytes: 1024,
                stored_blob_name: "blob_soft.enc",
                sha256_hash: "ccc333",
                nonce_hex: "nonce3",
                is_sanitized: false,
                is_quarantined: false,
                security_status: "CLEAN",
                security_flags: "",
                visibility_mode: "department",
                target_department: Some("Logistics"),
                pin_hash: None,
                max_downloads: None,
                note: None,
                expires_at: "2099-01-01T00:00:00.000Z",
                recipient_user_ids: &[],
                parent_transfer_id: None,
                thread_id: None,
            },
        ).unwrap();

        assert!(conn.execute("DELETE FROM transfers WHERE id = 'drop_soft'", []).is_err());
        assert!(conn.execute("DELETE FROM users WHERE id = ?1", params![sender_id]).is_err());

        assert!(soft_delete_transfer(&conn, "drop_soft", sender_id, "1.55.2.10").unwrap());
        assert_eq!(list_sender_vault(&conn, sender_id).unwrap().len(), 0);

        let raw_count: i64 = conn.query_row("SELECT COUNT(*) FROM transfers WHERE id = 'drop_soft'", [], |r| r.get(0)).unwrap();
        assert_eq!(raw_count, 1);
        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2));
    }
}
