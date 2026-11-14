use rusqlite::{Connection, Result, params};
use sha2::{Digest, Sha256};
use serde::Serialize;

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
    pub has_pin: bool,
    pub download_count: i64,
    pub max_downloads: Option<i64>,
    pub expires_at: String,
    pub status: String, // "ACTIVE" | "ARCHIVED" | "REVOKED"
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRecord {
    pub id: i64,
    pub username: String,
    pub full_name: String,
    pub department: String,
    pub role: String,
    pub bound_ip: Option<String>,
    pub password_hash: String,
    pub is_active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferGateInfo {
    pub id: String,
    pub sender_id: i64,
    pub sender_name: String,
    pub original_filename: String,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub sha256_hash: String,
    pub note: Option<String>,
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
pub struct AuditLogEntry {
    pub id: i64,
    pub transfer_id: String,
    pub actor_user_id: Option<i64>,
    pub actor_username: Option<String>,
    pub actor_ip: String,
    pub action: String,
    pub details: String,
    pub prev_hash: String,
    pub row_hash: String,
    pub created_at: String,
}

/// Opens a hardened SQLite connection (file path or ":memory:" for unit tests).
pub fn open_db(path: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;

    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA secure_delete = ON;
        PRAGMA busy_timeout = 5000;
        PRAGMA temp_store = MEMORY;
        ",
    )?;

    init_schema(&conn)?;
    Ok(conn)
}

/// Creates STRICT tables, constraints, indexes, and zero-hard-delete triggers.
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        -- 1. USERS (Soft-deactivated via is_active = 0; never hard-deleted)
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT NOT NULL UNIQUE,
            full_name       TEXT NOT NULL,
            department      TEXT NOT NULL,
            role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'officer', 'admin')),
            bound_ip        TEXT,
            password_hash   TEXT NOT NULL,
            is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
            created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        -- 2. TRANSFERS (Encrypted blobs remain in vault; archived for recipients on expiry)
        CREATE TABLE IF NOT EXISTS transfers (
            id                  TEXT PRIMARY KEY,
            sender_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            sender_ip           TEXT NOT NULL,
            original_filename   TEXT NOT NULL,
            mime_type           TEXT NOT NULL,
            file_size_bytes     INTEGER NOT NULL CHECK (file_size_bytes > 0),
            stored_blob_name    TEXT NOT NULL UNIQUE,
            sha256_hash         TEXT NOT NULL,
            nonce_hex           TEXT NOT NULL,
            is_sanitized        INTEGER NOT NULL DEFAULT 0 CHECK (is_sanitized IN (0, 1)),

            -- Access Control & PIN Lock
            visibility_mode     TEXT NOT NULL CHECK (visibility_mode IN ('specific_users', 'department', 'link_only')),
            target_department   TEXT,
            pin_hash            TEXT,
            failed_pin_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_pin_attempts >= 0),
            is_locked           INTEGER NOT NULL DEFAULT 0 CHECK (is_locked IN (0, 1)),

            -- Lifecycle: Active -> Archived for Recipients (Sender still sees it) -> Soft-Deleted
            max_downloads       INTEGER CHECK (max_downloads IS NULL OR max_downloads > 0),
            download_count      INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
            note                TEXT,
            expires_at          TEXT NOT NULL,
            archived_at         TEXT,
            revoked_at          TEXT,
            deleted_at          TEXT,
            deleted_by          INTEGER REFERENCES users(id) ON DELETE RESTRICT,

            created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            CHECK (visibility_mode != 'department' OR target_department IS NOT NULL)
        ) STRICT;

        -- 3. EXPLICIT RECIPIENT ALLOW-LIST & PER-USER ACTIVITY
        CREATE TABLE IF NOT EXISTS transfer_recipients (
            transfer_id     TEXT NOT NULL REFERENCES transfers(id) ON DELETE RESTRICT,
            user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            first_viewed_at TEXT,
            downloaded_at   TEXT,
            download_count  INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
            PRIMARY KEY (transfer_id, user_id)
        ) STRICT;

        -- 4. APPEND-ONLY TAMPER-EVIDENT AUDIT LOGS
        CREATE TABLE IF NOT EXISTS transfer_audit_logs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            transfer_id     TEXT NOT NULL,
            actor_user_id   INTEGER,
            actor_ip        TEXT NOT NULL,
            action          TEXT NOT NULL CHECK (action IN (
                'UPLOAD', 'VIEW', 'DOWNLOAD_OK', 'DOWNLOAD_FAIL_PW',
                'LOCKED_BRUTE_FORCE', 'ARCHIVED_FOR_RECIPIENT', 'REVOKED',
                'SOFT_DELETED', 'BLOCKED_MALICIOUS'
            )),
            details         TEXT NOT NULL DEFAULT '',
            prev_hash       TEXT NOT NULL,
            row_hash        TEXT NOT NULL,
            created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        -- ZERO HARD-DELETE TRIGGERS (Enforced at the SQLite Engine Level)
        CREATE TRIGGER IF NOT EXISTS trg_users_no_delete
        BEFORE DELETE ON users
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Hard deletes on users are disabled; set is_active = 0');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_transfers_no_delete
        BEFORE DELETE ON transfers
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Hard deletes on transfers are disabled; use soft delete');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_recipients_no_delete
        BEFORE DELETE ON transfer_recipients
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Recipient allow-list records cannot be hard-deleted');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
        BEFORE UPDATE ON transfer_audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Audit logs are append-only and cannot be updated');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
        BEFORE DELETE ON transfer_audit_logs
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Audit logs are append-only and cannot be deleted');
        END;

        -- Performance Indexes
        CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender_id, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_transfers_dept ON transfers(target_department, expires_at);
        CREATE INDEX IF NOT EXISTS idx_audit_transfer ON transfer_audit_logs(transfer_id);
        ",
    )?;

    // Safe forward migrations for existing databases
    let _ = conn.execute(
        "ALTER TABLE transfer_recipients ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute("ALTER TABLE transfers ADD COLUMN note TEXT", []);

    Ok(())
}

/// Inserts a new active user and returns their ID.
pub fn create_user(
    conn: &Connection,
    username: &str,
    full_name: &str,
    department: &str,
    role: &str,
    bound_ip: Option<&str>,
    password_hash: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO users (username, full_name, department, role, bound_ip, password_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            username,
            full_name,
            department,
            role,
            bound_ip,
            password_hash
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn count_users(conn: &Connection) -> Result<i64> {
    conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
}

fn map_user_row(row: &rusqlite::Row) -> Result<UserRecord> {
    Ok(UserRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        full_name: row.get(2)?,
        department: row.get(3)?,
        role: row.get(4)?,
        bound_ip: row.get(5)?,
        password_hash: row.get(6)?,
        is_active: row.get::<_, i64>(7)? == 1,
        created_at: row.get(8)?,
    })
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Result<Option<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users WHERE username = ?1",
    )?;
    let mut rows = stmt.query_map(params![username], map_user_row)?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

pub fn get_user_by_id(conn: &Connection, user_id: i64) -> Result<Option<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users WHERE id = ?1",
    )?;
    let mut rows = stmt.query_map(params![user_id], map_user_row)?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

pub fn list_users(conn: &Connection) -> Result<Vec<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_user_row)?;
    rows.collect()
}

pub fn list_active_users(conn: &Connection) -> Result<Vec<UserRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, full_name, department, role, bound_ip, password_hash, is_active, created_at
         FROM users WHERE is_active = 1 ORDER BY full_name ASC",
    )?;
    let rows = stmt.query_map([], map_user_row)?;
    rows.collect()
}

pub fn set_user_active(conn: &Connection, user_id: i64, is_active: bool) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE users SET is_active = ?1 WHERE id = ?2",
        params![if is_active { 1 } else { 0 }, user_id],
    )?;
    Ok(changed > 0)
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
    pub visibility_mode: &'a str,
    pub target_department: Option<&'a str>,
    pub pin_hash: Option<&'a str>,
    pub max_downloads: Option<i64>,
    pub note: Option<&'a str>,
    pub expires_at: &'a str,
    pub recipient_user_ids: &'a [i64],
}

/// Creates a transfer record, attaches explicit recipients (if any), and logs the UPLOAD event.
pub fn create_transfer(conn: &Connection, input: &NewTransfer) -> Result<()> {
    conn.execute(
        "INSERT INTO transfers (
            id, sender_id, sender_ip, original_filename, mime_type,
            file_size_bytes, stored_blob_name, sha256_hash, nonce_hex,
            is_sanitized, visibility_mode, target_department, pin_hash,
            max_downloads, note, expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            input.id,
            input.sender_id,
            input.sender_ip,
            input.original_filename,
            input.mime_type,
            input.file_size_bytes,
            input.stored_blob_name,
            input.sha256_hash,
            input.nonce_hex,
            if input.is_sanitized { 1 } else { 0 },
            input.visibility_mode,
            input.target_department,
            input.pin_hash,
            input.max_downloads,
            input.note,
            input.expires_at,
        ],
    )?;

    for &uid in input.recipient_user_ids {
        conn.execute(
            "INSERT INTO transfer_recipients (transfer_id, user_id) VALUES (?1, ?2)",
            params![input.id, uid],
        )?;
    }

    log_audit_event(
        conn,
        input.id,
        Some(input.sender_id),
        input.sender_ip,
        "UPLOAD",
        &format!(
            "Uploaded '{}' ({} bytes)",
            input.original_filename, input.file_size_bytes
        ),
    )?;

    Ok(())
}

/// Marks any expired or download-exhausted transfers as ARCHIVED for recipients.
/// The encrypted blob stays intact and remains visible to the sender.
pub fn sync_archived_transfers(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare(
        "SELECT id FROM transfers
         WHERE archived_at IS NULL
           AND deleted_at IS NULL
           AND (
               expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
               OR (max_downloads IS NOT NULL AND download_count >= max_downloads)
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
               OR (max_downloads IS NOT NULL AND download_count >= max_downloads)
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

/// Revokes an active transfer (sender kill-switch).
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

pub fn get_transfer_gate_info(
    conn: &Connection,
    transfer_id: &str,
) -> Result<Option<TransferGateInfo>> {
    sync_archived_transfers(conn)?;
    let mut stmt = conn.prepare(
        "SELECT t.id, t.sender_id, u.full_name, t.original_filename, t.mime_type,
                t.file_size_bytes, t.sha256_hash, t.note, t.visibility_mode, t.target_department,
                (t.pin_hash IS NOT NULL) AS has_pin, t.is_locked,
                t.download_count, t.max_downloads, t.expires_at,
                t.archived_at, t.revoked_at, t.deleted_at
         FROM transfers t
         JOIN users u ON u.id = t.sender_id
         WHERE t.id = ?1",
    )?;
    let mut rows = stmt.query_map(params![transfer_id], |r| {
        Ok(TransferGateInfo {
            id: r.get(0)?,
            sender_id: r.get(1)?,
            sender_name: r.get(2)?,
            original_filename: r.get(3)?,
            mime_type: r.get(4)?,
            file_size_bytes: r.get(5)?,
            sha256_hash: r.get(6)?,
            note: r.get(7)?,
            visibility_mode: r.get(8)?,
            target_department: r.get(9)?,
            has_pin: r.get::<_, i64>(10)? == 1,
            is_locked: r.get::<_, i64>(11)? == 1,
            download_count: r.get(12)?,
            max_downloads: r.get(13)?,
            expires_at: r.get(14)?,
            archived_at: r.get(15)?,
            revoked_at: r.get(16)?,
            deleted_at: r.get(17)?,
        })
    })?;
    match rows.next() {
        Some(res) => Ok(Some(res?)),
        None => Ok(None),
    }
}

/// Records the first time a specific recipient opens/views a transfer.
pub fn record_recipient_view(
    conn: &Connection,
    transfer_id: &str,
    user_id: i64,
    actor_ip: &str,
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO transfer_recipients (transfer_id, user_id) VALUES (?1, ?2)",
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

/// Records a download by a specific recipient (increments per-user download_count & sets downloaded_at).
pub fn record_recipient_download(
    conn: &Connection,
    transfer_id: &str,
    user_id: i64,
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO transfer_recipients (transfer_id, user_id) VALUES (?1, ?2)",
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

/// Lists all recipients and their open/download activity for a given transfer.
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
        "SELECT COUNT(*) FROM transfer_recipients WHERE transfer_id = ?1 AND user_id = ?2",
        params![transfer_id, user_id],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}

/// Lists ONLY active, non-expired, non-archived transfers visible to a target recipient.
pub fn list_recipient_inbox(
    conn: &Connection,
    user_id: i64,
    user_department: &str,
) -> Result<Vec<TransferSummary>> {
    // Ensure newly expired items are transitioned before querying
    sync_archived_transfers(conn)?;

    let mut stmt = conn.prepare(
        "SELECT DISTINCT
            t.id, t.sender_id, t.original_filename, t.mime_type, t.file_size_bytes,
            t.visibility_mode, t.target_department, t.is_sanitized,
            (t.pin_hash IS NOT NULL) AS has_pin,
            t.download_count, t.max_downloads, t.expires_at, t.created_at
         FROM transfers t
         LEFT JOIN transfer_recipients tr ON tr.transfer_id = t.id
         WHERE t.deleted_at IS NULL
           AND t.revoked_at IS NULL
           AND t.archived_at IS NULL
           AND t.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           AND (t.max_downloads IS NULL OR t.download_count < t.max_downloads)
           AND (
               (t.visibility_mode = 'specific_users' AND tr.user_id = ?1)
               OR (t.visibility_mode = 'department' AND t.target_department = ?2)
           )
         ORDER BY t.created_at DESC",
    )?;

    let rows = stmt.query_map(params![user_id, user_department], |row| {
        Ok(TransferSummary {
            id: row.get(0)?,
            sender_id: row.get(1)?,
            original_filename: row.get(2)?,
            mime_type: row.get(3)?,
            file_size_bytes: row.get(4)?,
            visibility_mode: row.get(5)?,
            target_department: row.get(6)?,
            is_sanitized: row.get::<_, i64>(7)? == 1,
            has_pin: row.get::<_, i64>(8)? == 1,
            download_count: row.get(9)?,
            max_downloads: row.get(10)?,
            expires_at: row.get(11)?,
            status: "ACTIVE".to_string(),
            created_at: row.get(12)?,
        })
    })?;

    rows.collect()
}

/// Lists ALL non-soft-deleted transfers sent by `sender_id` — including ARCHIVED ones!
pub fn list_sender_vault(conn: &Connection, sender_id: i64) -> Result<Vec<TransferSummary>> {
    sync_archived_transfers(conn)?;

    let mut stmt = conn.prepare(
        "SELECT
            id, sender_id, original_filename, mime_type, file_size_bytes,
            visibility_mode, target_department, is_sanitized,
            (pin_hash IS NOT NULL) AS has_pin,
            download_count, max_downloads, expires_at,
            CASE
                WHEN revoked_at IS NOT NULL THEN 'REVOKED'
                WHEN archived_at IS NOT NULL THEN 'ARCHIVED'
                ELSE 'ACTIVE'
            END AS status,
            created_at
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
            has_pin: row.get::<_, i64>(8)? == 1,
            download_count: row.get(9)?,
            max_downloads: row.get(10)?,
            expires_at: row.get(11)?,
            status: row.get(12)?,
            created_at: row.get(13)?,
        })
    })?;

    rows.collect()
}

/// Soft-deletes a transfer (sets deleted_at + deleted_by; never removes the row or blob).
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

/// Appends a new SHA-256 hash-chained event to `transfer_audit_logs`.
pub fn log_audit_event(
    conn: &Connection,
    transfer_id: &str,
    actor_user_id: Option<i64>,
    actor_ip: &str,
    action: &str,
    details: &str,
) -> Result<String> {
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
         (transfer_id, actor_user_id, actor_ip, action, details, prev_hash, row_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            transfer_id,
            actor_user_id,
            actor_ip,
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
                a.action, a.details, a.prev_hash, a.row_hash, a.created_at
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
            action: r.get(5)?,
            details: r.get(6)?,
            prev_hash: r.get(7)?,
            row_hash: r.get(8)?,
            created_at: r.get(9)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_archive_on_expiry_hides_from_recipient_but_keeps_for_sender() {
        let conn = open_db(":memory:").unwrap();

        let sender_id = create_user(
            &conn,
            "ahmed",
            "Ahmed Sherif",
            "IT_Systems",
            "officer",
            Some("1.55.2.10"),
            "hash1",
        )
        .unwrap();
        let recipient_id = create_user(
            &conn,
            "youssef",
            "Youssef Ahmed",
            "Logistics",
            "user",
            Some("1.55.2.20"),
            "hash2",
        )
        .unwrap();

        // 1. Create an ACTIVE transfer (expires in the future: year 2099)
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
                visibility_mode: "specific_users",
                target_department: None,
                pin_hash: Some("pin_hash_1"),
                max_downloads: Some(3),
                note: None,
                expires_at: "2099-01-01T00:00:00.000Z",
                recipient_user_ids: &[recipient_id],
            },
        )
        .unwrap();

        // 2. Create an EXPIRED transfer (expired in the past: year 2020)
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
                visibility_mode: "specific_users",
                target_department: None,
                pin_hash: None,
                max_downloads: None,
                note: None,
                expires_at: "2020-01-01T00:00:00.000Z",
                recipient_user_ids: &[recipient_id],
            },
        )
        .unwrap();

        // Recipient should ONLY see 'drop_active' (expired drop is hidden/archived)
        let inbox = list_recipient_inbox(&conn, recipient_id, "Logistics").unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].id, "drop_active");

        // Sender should see BOTH drops in their vault ('drop_active' = ACTIVE, 'drop_expired' = ARCHIVED)
        let sent = list_sender_vault(&conn, sender_id).unwrap();
        assert_eq!(sent.len(), 2);

        let expired_item = sent.iter().find(|t| t.id == "drop_expired").unwrap();
        assert_eq!(expired_item.status, "ARCHIVED");
    }

    #[test]
    fn test_soft_delete_and_hard_delete_blocks() {
        let conn = open_db(":memory:").unwrap();

        let sender_id = create_user(
            &conn,
            "ahmed",
            "Ahmed Sherif",
            "IT_Systems",
            "officer",
            None,
            "hash1",
        )
        .unwrap();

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
                visibility_mode: "department",
                target_department: Some("Logistics"),
                pin_hash: None,
                max_downloads: None,
                note: None,
                expires_at: "2099-01-01T00:00:00.000Z",
                recipient_user_ids: &[],
            },
        )
        .unwrap();

        // 1. Hard-deleting a transfer or user MUST fail at the SQLite trigger level
        assert!(
            conn.execute("DELETE FROM transfers WHERE id = 'drop_soft'", [])
                .is_err()
        );
        assert!(
            conn.execute("DELETE FROM users WHERE id = ?1", params![sender_id])
                .is_err()
        );

        // 2. Soft-deleting hides it from the sender's normal vault list, but keeps the row in SQLite
        let deleted = soft_delete_transfer(&conn, "drop_soft", sender_id, "1.55.2.10").unwrap();
        assert!(deleted);

        let sent_after = list_sender_vault(&conn, sender_id).unwrap();
        assert_eq!(sent_after.len(), 0);

        let raw_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM transfers WHERE id = 'drop_soft'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_count, 1, "Row must still exist in DB after soft delete");

        // 3. Verify the tamper-evident audit hash chain is completely intact
        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2)); // UPLOAD + SOFT_DELETED
    }

    #[test]
    fn test_audit_log_append_only_triggers_and_chain_integrity() {
        let conn = open_db(":memory:").unwrap();
        log_audit_event(&conn, "t1", Some(1), "10.0.0.5", "UPLOAD", "First event").unwrap();
        log_audit_event(&conn, "t1", Some(2), "10.0.0.6", "DOWNLOAD_OK", "Second event").unwrap();

        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2));

        // UPDATE and DELETE on audit logs must be blocked by SQLite triggers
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
