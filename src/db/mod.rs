pub mod audit;
pub mod drives;
pub mod pool;
pub mod programs;
pub mod transfers;
pub mod users;

pub use pool::DbPool;

#[cfg(test)]
pub use audit::list_audit_logs;
pub use audit::{
    AuditFilter, AuditLogEntry, log_audit_event, query_audit_logs, verify_audit_chain,
};
pub use drives::{
    DriveBreadcrumb, DriveEventRecord, DriveFileBlobInfo, DriveFileVersionRecord,
    DriveFolderOption, DriveFolderRecord, DriveRole, DriveTrashFile, DriveTrashFolder,
    DriveZipEntry, GlobalDriveHit, SharedDriveRecord, checkin_drive_file, checkout_drive_file,
    collect_folder_zip_entries, collect_selected_zip_entries, create_shared_drive,
    create_subfolder, delete_drive_file, delete_shared_drive, delete_subfolder,
    ensure_subfolder_path, get_drive_by_id, get_drive_file_for_download,
    get_drive_file_version_for_download, get_drive_used_bytes, get_drives_state_version,
    get_folder_ancestors, get_subfolder_by_id, list_accessible_drives, list_all_drive_folders,
    list_drive_events, list_drive_file_versions, list_drive_trash, list_folder_contents,
    move_drive_file, record_drive_file_download, record_drive_file_preview,
    record_drive_unlock_attempt, record_folder_unlock_attempt, rename_shared_drive,
    rename_subfolder, reset_drive_lock, resolve_user_drive_role, restore_drive_file,
    restore_drive_folder, rollback_drive_file_version, search_accessible_drive_files,
    upload_drive_file_with_security,
};
pub use programs::{
    NewProgram, ProgramBreadcrumb, ProgramFolderOption, ProgramFolderRecord, ProgramRecord,
    create_program, create_program_folder, get_program_by_id, get_program_folder_breadcrumbs,
    get_program_folder_by_id, list_all_program_folder_options, list_program_categories,
    list_program_subfolders, list_programs_filtered, record_program_download, soft_delete_program,
    soft_delete_program_folder,
};
pub use transfers::{
    CommandStats, DepartmentStat, NewTransfer, RecipientActivity, StorageBreakdown,
    ThreadTransferItem, TopSenderStat, TransferGateInfo, TransferSummary, TrashTransferItem,
    archive_transfer, create_transfer, department_matches, get_command_stats,
    get_storage_breakdown, get_transfer_gate_info, get_transfers_state_version,
    is_explicit_recipient, list_deleted_transfers, list_department_stats, list_recipient_inbox,
    list_recipient_inbox_page, list_sender_vault, list_sender_vault_page, list_thread_transfers,
    list_top_senders, list_transfer_recipients, purge_old_blobs, record_recipient_download,
    record_recipient_view, restore_deleted_transfer, restore_transfer, revoke_transfer,
    soft_delete_transfer, sync_archived_transfers,
};
pub use users::{
    DepartmentInfo, UserRecord, count_active_admins, count_users, create_user,
    create_user_with_mac, delete_department_and_users, get_user_by_id, get_user_by_username,
    list_active_users, list_departments, list_departments_with_counts, list_users,
    normalize_departments, parse_departments, record_user_network_info, set_user_active,
    soft_delete_user, update_user_password, update_user_with_mac,
};

use rusqlite::{Connection, Result};

/// Opens a hardened SQLite connection (file path or ":memory:" for unit tests).
pub fn open_db(path: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;

    conn.execute_batch(
        "
        PRAGMA busy_timeout = 5000;
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA secure_delete = ON;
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
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT NOT NULL UNIQUE,
            full_name       TEXT NOT NULL,
            department      TEXT NOT NULL,
            role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'officer', 'admin')),
            bound_ip        TEXT,
            last_ip         TEXT,
            mac_address     TEXT,
            password_hash   TEXT NOT NULL,
            session_epoch   INTEGER NOT NULL DEFAULT 0,
            is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
            created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS transfers (
            id                  TEXT PRIMARY KEY,
            sender_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            sender_ip           TEXT NOT NULL,
            sender_mac          TEXT,
            original_filename   TEXT NOT NULL,
            mime_type           TEXT NOT NULL,
            file_size_bytes     INTEGER NOT NULL CHECK (file_size_bytes > 0),
            stored_blob_name    TEXT NOT NULL UNIQUE,
            sha256_hash         TEXT NOT NULL,
            nonce_hex           TEXT NOT NULL,
            is_sanitized        INTEGER NOT NULL DEFAULT 0 CHECK (is_sanitized IN (0, 1)),
            is_quarantined      INTEGER NOT NULL DEFAULT 0 CHECK (is_quarantined IN (0, 1)),
            security_status     TEXT NOT NULL DEFAULT 'CLEAN',
            security_flags      TEXT NOT NULL DEFAULT '',
            visibility_mode     TEXT NOT NULL CHECK (visibility_mode IN ('specific_users', 'department', 'link_only')),
            target_department   TEXT,
            pin_hash            TEXT,
            failed_pin_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_pin_attempts >= 0),
            is_locked           INTEGER NOT NULL DEFAULT 0 CHECK (is_locked IN (0, 1)),
            max_downloads       INTEGER CHECK (max_downloads IS NULL OR max_downloads > 0),
            download_count      INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
            recipient_downloads INTEGER NOT NULL DEFAULT 0 CHECK (recipient_downloads >= 0),
            note                TEXT,
            expires_at          TEXT NOT NULL,
            archived_at         TEXT,
            revoked_at          TEXT,
            deleted_at          TEXT,
            deleted_by          INTEGER REFERENCES users(id) ON DELETE RESTRICT,
            created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            CHECK (visibility_mode != 'department' OR target_department IS NOT NULL)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS transfer_recipients (
            transfer_id     TEXT NOT NULL REFERENCES transfers(id) ON DELETE RESTRICT,
            user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            first_viewed_at TEXT,
            downloaded_at   TEXT,
            download_count  INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
            is_explicit     INTEGER NOT NULL DEFAULT 1 CHECK (is_explicit IN (0, 1)),
            PRIMARY KEY (transfer_id, user_id)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS transfer_audit_logs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            transfer_id     TEXT NOT NULL,
            actor_user_id   INTEGER,
            actor_ip        TEXT NOT NULL,
            actor_mac       TEXT,
            action          TEXT NOT NULL CHECK (action IN (
                'UPLOAD', 'VIEW', 'DOWNLOAD_OK', 'DOWNLOAD_FAIL_PW',
                'LOCKED_BRUTE_FORCE', 'ARCHIVED_FOR_RECIPIENT', 'REVOKED',
                'SOFT_DELETED', 'BLOCKED_MALICIOUS'
            )),
            details         TEXT NOT NULL DEFAULT '',
            prev_hash       TEXT NOT NULL,
            row_hash        TEXT NOT NULL,
            hmac_version    INTEGER NOT NULL DEFAULT 0,
            created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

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

        CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender_id, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_transfers_dept ON transfers(target_department, expires_at);
        CREATE INDEX IF NOT EXISTS idx_audit_transfer ON transfer_audit_logs(transfer_id);
        CREATE INDEX IF NOT EXISTS idx_recipients_user ON transfer_recipients(user_id, is_explicit, transfer_id);
        CREATE INDEX IF NOT EXISTS idx_transfers_archive ON transfers(archived_at, deleted_at, expires_at);
        ",
    )?;

    let _ = conn.execute(
        "ALTER TABLE transfer_recipients ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE transfer_recipients ADD COLUMN is_explicit INTEGER NOT NULL DEFAULT 1",
        [],
    );
    let _ = conn.execute("ALTER TABLE transfers ADD COLUMN note TEXT", []);
    let _ = conn.execute(
        "ALTER TABLE transfers ADD COLUMN recipient_downloads INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute("ALTER TABLE users ADD COLUMN last_ip TEXT", []);
    let _ = conn.execute("ALTER TABLE users ADD COLUMN mac_address TEXT", []);
    let _ = conn.execute("ALTER TABLE users ADD COLUMN deleted_at TEXT", []);
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute("ALTER TABLE transfers ADD COLUMN sender_mac TEXT", []);
    let _ = conn.execute(
        "ALTER TABLE transfer_audit_logs ADD COLUMN actor_mac TEXT",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE transfer_audit_logs ADD COLUMN hmac_version INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE transfers ADD COLUMN is_quarantined INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE transfers ADD COLUMN security_status TEXT NOT NULL DEFAULT 'CLEAN'",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE transfers ADD COLUMN security_flags TEXT NOT NULL DEFAULT ''",
        [],
    );
    let _ = conn.execute("ALTER TABLE transfers ADD COLUMN blob_purged_at TEXT", []);
    let _ = conn.execute(
        "ALTER TABLE transfers ADD COLUMN parent_transfer_id TEXT",
        [],
    );
    let _ = conn.execute("ALTER TABLE transfers ADD COLUMN thread_id TEXT", []);
    let _ = conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_transfers_thread ON transfers(thread_id, created_at)",
        [],
    );

    drives::init_drive_schema(conn)?;
    programs::init_programs_schema(conn)?;

    Ok(())
}
