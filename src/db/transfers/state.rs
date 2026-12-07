use super::*;


/// Returns an O(1) monotonic state version for transfer tables based on the audit log tail.
pub fn get_transfers_state_version(conn: &Connection) -> i64 {
    conn.query_row(
        "SELECT COALESCE(MAX(id), 0) FROM transfer_audit_logs",
        [],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

