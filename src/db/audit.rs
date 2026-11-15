use rusqlite::{params, Connection, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub transfer_id: String,
    pub actor_user_id: Option<i64>,
    pub actor_username: Option<String>,
    pub actor_ip: String,
    pub actor_mac: Option<String>,
    pub action: String,
    pub details: String,
    pub prev_hash: String,
    pub row_hash: String,
    pub created_at: String,
}

/// Appends a new SHA-256 hash-chained event to `transfer_audit_logs`.
pub fn log_audit_event(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: Option<i64>,
    actor_ip: &str,
    action: &str,
    details: &str,
) -> Result<String> {
    let resolved_mac = crate::auth::resolve_mac_for_ip(actor_ip).or_else(|| {
        actor_user_id.and_then(|uid| {
            conn.query_row(
                "SELECT mac_address FROM users WHERE id = ?1",
                params![uid],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
        })
    });

    if let Some(uid) = actor_user_id {
        let _ = crate::db::record_user_network_info(conn, uid, actor_ip, resolved_mac.as_deref());
    }

    let prev_hash: String = conn
        .query_row(
            "SELECT row_hash FROM transfer_audit_logs ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| "0".repeat(64));

    let timestamp: String =
        conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |row| {
            row.get(0)
        })?;

    let row_hash = compute_audit_hash(
        &prev_hash,
        transfer_id,
        actor_user_id,
        actor_ip,
        action,
        details,
        &timestamp,
    );

    conn.execute(
        "INSERT INTO transfer_audit_logs
         (transfer_id, actor_user_id, actor_ip, actor_mac, action, details, prev_hash, row_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            transfer_id,
            actor_user_id,
            actor_ip,
            resolved_mac,
            action,
            details,
            prev_hash,
            row_hash,
            timestamp
        ],
    )?;

    Ok(row_hash)
}

fn compute_audit_hash(
    prev_hash: &str,
    transfer_id: &str,
    actor_user_id: Option<i64>,
    actor_ip: &str,
    action: &str,
    details: &str,
    created_at: &str,
) -> String {
    let mut hasher = Sha256::new();
    let actor_str = actor_user_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| "ANON".to_string());
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        prev_hash, transfer_id, actor_str, actor_ip, action, details, created_at
    );
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verifies that no row in `transfer_audit_logs` has been altered or deleted.
pub fn verify_audit_chain(conn: &Connection) -> Result<std::result::Result<usize, i64>> {
    let mut stmt = conn.prepare(
        "SELECT id, transfer_id, actor_user_id, actor_ip, action, details, prev_hash, row_hash, created_at
         FROM transfer_audit_logs ORDER BY id ASC",
    )?;

    let mut rows = stmt.query([])?;
    let mut expected_prev = "0".repeat(64);
    let mut count = 0usize;

    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let transfer_id: String = row.get(1)?;
        let actor_user_id: Option<i64> = row.get(2)?;
        let actor_ip: String = row.get(3)?;
        let action: String = row.get(4)?;
        let details: String = row.get(5)?;
        let prev_hash: String = row.get(6)?;
        let stored_hash: String = row.get(7)?;
        let created_at: String = row.get(8)?;

        if prev_hash != expected_prev {
            return Ok(Err(id));
        }

        let recomputed = compute_audit_hash(
            &prev_hash,
            &transfer_id,
            actor_user_id,
            &actor_ip,
            &action,
            &details,
            &created_at,
        );

        if recomputed != stored_hash {
            return Ok(Err(id));
        }

        expected_prev = stored_hash;
        count += 1;
    }

    Ok(Ok(count))
}

/// Lists recent audit log entries (newest first) with optional username join.
pub fn list_audit_logs(conn: &Connection, limit: i64) -> Result<Vec<AuditLogEntry>> {
    let mut stmt = conn.prepare(
        "SELECT a.id, a.transfer_id, a.actor_user_id, u.username, a.actor_ip,
                COALESCE(a.actor_mac, u.mac_address), a.action, a.details, a.prev_hash, a.row_hash, a.created_at
         FROM transfer_audit_logs a
         LEFT JOIN users u ON u.id = a.actor_user_id
         ORDER BY a.id DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |r| {
        Ok(AuditLogEntry {
            id: r.get(0)?,
            transfer_id: r.get(1)?,
            actor_user_id: r.get(2)?,
            actor_username: r.get(3)?,
            actor_ip: r.get(4)?,
            actor_mac: r.get(5)?,
            action: r.get(6)?,
            details: r.get(7)?,
            prev_hash: r.get(8)?,
            row_hash: r.get(9)?,
            created_at: r.get(10)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_db;

    #[test]
    fn test_audit_log_append_only_triggers_and_chain_integrity() {
        let conn = open_db(":memory:").unwrap();
        log_audit_event(&conn, "t1", Some(1), "10.0.0.5", "UPLOAD", "First event").unwrap();
        log_audit_event(&conn, "t1", Some(2), "10.0.0.6", "DOWNLOAD_OK", "Second event").unwrap();

        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2));

        assert!(
            conn.execute("UPDATE transfer_audit_logs SET details = 'tampered' WHERE id = 1", [])
                .is_err()
        );
        assert!(
            conn.execute("DELETE FROM transfer_audit_logs WHERE id = 1", [])
                .is_err()
        );
    }
}
