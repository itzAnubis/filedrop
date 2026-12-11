use rusqlite::{Connection, Result, params};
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
        1,
    );

    conn.execute(
        "INSERT INTO transfer_audit_logs
         (transfer_id, actor_user_id, actor_ip, actor_mac, action, details, prev_hash, row_hash, hmac_version, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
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

    crate::events::notify();
    Ok(row_hash)
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    prev_hash: &str,
    transfer_id: &str,
    actor_user_id: Option<i64>,
    actor_ip: &str,
    action: &str,
    details: &str,
    created_at: &str,
    hmac_version: i64,
) -> String {
    let actor_str = actor_user_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| "ANON".to_string());
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        prev_hash, transfer_id, actor_str, actor_ip, action, details, created_at
    );

    if hmac_version >= 1 {
        return crate::crypto::keyed_sha256(&crate::crypto::audit_key(), canonical.as_bytes());
    }

    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verifies that no row in `transfer_audit_logs` has been altered or deleted.
pub fn verify_audit_chain(conn: &Connection) -> Result<std::result::Result<usize, i64>> {
    let mut stmt = conn.prepare(
        "SELECT id, transfer_id, actor_user_id, actor_ip, action, details, prev_hash, row_hash, created_at, hmac_version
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
        let hmac_version: i64 = row.get(9)?;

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
            hmac_version,
        );

        if recomputed != stored_hash {
            return Ok(Err(id));
        }

        expected_prev = stored_hash;
        count += 1;
    }

    Ok(Ok(count))
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub action: Option<String>,
    pub q: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// Lists recent audit log entries (newest first) with optional username join.
#[cfg(test)]
pub fn list_audit_logs(conn: &Connection, limit: i64) -> Result<Vec<AuditLogEntry>> {
    let (logs, _) = query_audit_logs(conn, &AuditFilter::default(), limit.max(1), 0)?;
    Ok(logs)
}

/// Queries audit logs with action, text search (user/IP/MAC/transfer/details), date range, and pagination.
/// Returns `(page_rows, total_matching_count)`.
pub fn query_audit_logs(
    conn: &Connection,
    filter: &AuditFilter,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AuditLogEntry>, usize)> {
    let mut clauses: Vec<String> = Vec::new();
    let mut param_vals: Vec<String> = Vec::new();

    if let Some(ref action) = filter.action {
        let a = action.trim();
        if !a.is_empty() {
            param_vals.push(a.to_string());
            clauses.push(format!("a.action = ?{}", param_vals.len()));
        }
    }

    if let Some(ref q) = filter.q {
        let term = q.trim();
        if !term.is_empty() {
            param_vals.push(format!("%{}%", term.to_lowercase()));
            let idx = param_vals.len();
            clauses.push(format!(
                "(LOWER(COALESCE(u.username, 'system')) LIKE ?{i} \
                  OR LOWER(COALESCE(u.full_name, '')) LIKE ?{i} \
                  OR LOWER(a.actor_ip) LIKE ?{i} \
                  OR LOWER(COALESCE(a.actor_mac, u.mac_address, '')) LIKE ?{i} \
                  OR LOWER(a.transfer_id) LIKE ?{i} \
                  OR LOWER(a.details) LIKE ?{i} \
                  OR LOWER(a.action) LIKE ?{i})",
                i = idx
            ));
        }
    }

    if let Some(ref from) = filter.from {
        let f = from.trim();
        if !f.is_empty() {
            let from_iso = if f.len() == 10 {
                format!("{}T00:00:00.000Z", f)
            } else {
                f.to_string()
            };
            param_vals.push(from_iso);
            clauses.push(format!("a.created_at >= ?{}", param_vals.len()));
        }
    }

    if let Some(ref to) = filter.to {
        let t = to.trim();
        if !t.is_empty() {
            let to_iso = if t.len() == 10 {
                format!("{}T23:59:59.999Z", t)
            } else {
                t.to_string()
            };
            param_vals.push(to_iso);
            clauses.push(format!("a.created_at <= ?{}", param_vals.len()));
        }
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let count_sql = format!(
        "SELECT COUNT(*)
         FROM transfer_audit_logs a
         LEFT JOIN users u ON u.id = a.actor_user_id
         {}",
        where_sql
    );
    let count_params: Vec<&dyn rusqlite::ToSql> = param_vals
        .iter()
        .map(|s| s as &dyn rusqlite::ToSql)
        .collect();
    let total_count: i64 = conn.query_row(&count_sql, count_params.as_slice(), |r| r.get(0))?;

    let limit_idx = param_vals.len() + 1;
    let offset_idx = param_vals.len() + 2;
    let data_sql = format!(
        "SELECT a.id, a.transfer_id, a.actor_user_id, u.username, a.actor_ip,
                COALESCE(a.actor_mac, u.mac_address), a.action, a.details, a.prev_hash, a.row_hash, a.created_at
         FROM transfer_audit_logs a
         LEFT JOIN users u ON u.id = a.actor_user_id
         {}
         ORDER BY a.id DESC
         LIMIT ?{} OFFSET ?{}",
        where_sql, limit_idx, offset_idx
    );

    let mut data_params: Vec<&dyn rusqlite::ToSql> = param_vals
        .iter()
        .map(|s| s as &dyn rusqlite::ToSql)
        .collect();
    let lim = limit.max(1);
    let off = offset.max(0);
    data_params.push(&lim);
    data_params.push(&off);

    let mut stmt = conn.prepare(&data_sql)?;
    let rows = stmt.query_map(data_params.as_slice(), |r| {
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

    let entries: Vec<AuditLogEntry> = rows.collect::<Result<Vec<_>>>()?;
    Ok((entries, total_count.max(0) as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_db;

    #[test]
    fn test_audit_log_append_only_triggers_and_chain_integrity() {
        let conn = open_db(":memory:").unwrap();
        log_audit_event(&conn, "t1", Some(1), "10.0.0.5", "UPLOAD", "First event").unwrap();
        log_audit_event(
            &conn,
            "t1",
            Some(2),
            "10.0.0.6",
            "DOWNLOAD_OK",
            "Second event",
        )
        .unwrap();

        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2));

        assert!(
            conn.execute(
                "UPDATE transfer_audit_logs SET details = 'tampered' WHERE id = 1",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute("DELETE FROM transfer_audit_logs WHERE id = 1", [])
                .is_err()
        );
    }

    #[test]
    fn test_legacy_chain_rows_still_verify_and_append() {
        let conn = open_db(":memory:").unwrap();
        let timestamp: String = conn
            .query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |row| {
                row.get(0)
            })
            .unwrap();
        let prev = "0".repeat(64);
        let legacy_hash = compute_audit_hash(
            &prev,
            "legacy",
            None,
            "1.2.3.4",
            "UPLOAD",
            "legacy event",
            &timestamp,
            0,
        );
        conn.execute(
            "INSERT INTO transfer_audit_logs
             (transfer_id, actor_user_id, actor_ip, action, details, prev_hash, row_hash, hmac_version, created_at)
             VALUES ('legacy', NULL, '1.2.3.4', 'UPLOAD', 'legacy event', ?1, ?2, 0, ?3)",
            params![prev, legacy_hash, timestamp],
        )
        .unwrap();

        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(1));

        log_audit_event(&conn, "t1", Some(1), "10.0.0.5", "UPLOAD", "new event").unwrap();
        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2));
    }
}
