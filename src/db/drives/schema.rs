use super::*;

pub fn init_drive_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS shared_drives (
            id                     TEXT PRIMARY KEY,
            name                   TEXT NOT NULL,
            previous_name          TEXT,
            description            TEXT NOT NULL DEFAULT '',
            created_by             INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            password_hash          TEXT,
            preview_only           INTEGER NOT NULL DEFAULT 0 CHECK (preview_only IN (0, 1)),
            quota_bytes            INTEGER CHECK (quota_bytes IS NULL OR quota_bytes > 0),
            current_revision       INTEGER NOT NULL DEFAULT 1 CHECK (current_revision >= 1),
            failed_unlock_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_unlock_attempts >= 0),
            is_locked              INTEGER NOT NULL DEFAULT 0 CHECK (is_locked IN (0, 1)),
            is_archived            INTEGER NOT NULL DEFAULT 0 CHECK (is_archived IN (0, 1)),
            created_at             TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS shared_drive_access (
            drive_id      TEXT NOT NULL REFERENCES shared_drives(id) ON DELETE RESTRICT,
            subject_type  TEXT NOT NULL CHECK (subject_type IN ('department', 'user')),
            subject_id    TEXT NOT NULL,
            role          TEXT NOT NULL CHECK (role IN ('read_only', 'contribute', 'editor', 'manager')),
            PRIMARY KEY (drive_id, subject_type, subject_id)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS drive_folders (
            id            TEXT PRIMARY KEY,
            drive_id      TEXT NOT NULL REFERENCES shared_drives(id) ON DELETE RESTRICT,
            parent_id     TEXT REFERENCES drive_folders(id) ON DELETE RESTRICT,
            name          TEXT NOT NULL,
            previous_name TEXT,
            created_by    INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            password_hash TEXT,
            deleted_at    TEXT,
            deleted_by    INTEGER REFERENCES users(id) ON DELETE RESTRICT,
            created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS drive_files (
            id              TEXT PRIMARY KEY,
            drive_id        TEXT NOT NULL REFERENCES shared_drives(id) ON DELETE RESTRICT,
            folder_id       TEXT REFERENCES drive_folders(id) ON DELETE RESTRICT,
            name            TEXT NOT NULL,
            current_version INTEGER NOT NULL DEFAULT 1 CHECK (current_version >= 1),
            created_by      INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            deleted_at      TEXT,
            deleted_by      INTEGER REFERENCES users(id) ON DELETE RESTRICT,
            created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS drive_file_versions (
            id               TEXT PRIMARY KEY,
            file_id          TEXT NOT NULL REFERENCES drive_files(id) ON DELETE RESTRICT,
            version_num      INTEGER NOT NULL CHECK (version_num >= 1),
            uploaded_by      INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            mime_type        TEXT NOT NULL,
            file_size_bytes  INTEGER NOT NULL CHECK (file_size_bytes > 0),
            stored_blob_name TEXT NOT NULL UNIQUE,
            sha256_hash      TEXT NOT NULL,
            nonce_hex        TEXT NOT NULL,
            download_count   INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
            preview_count    INTEGER NOT NULL DEFAULT 0 CHECK (preview_count >= 0),
            is_quarantined   INTEGER NOT NULL DEFAULT 0 CHECK (is_quarantined IN (0, 1)),
            security_status  TEXT NOT NULL DEFAULT 'CLEAN',
            security_flags   TEXT NOT NULL DEFAULT '',
            created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            UNIQUE (file_id, version_num)
        ) STRICT;

        CREATE TABLE IF NOT EXISTS drive_events (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            drive_id      TEXT NOT NULL REFERENCES shared_drives(id) ON DELETE RESTRICT,
            revision_num  INTEGER NOT NULL,
            file_id       TEXT,
            folder_id     TEXT,
            version_num   INTEGER,
            actor_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            action        TEXT NOT NULL CHECK (action IN (
                'DRIVE_CREATED', 'MKDIR', 'UPLOAD', 'NEW_VERSION',
                'PREVIEW', 'DOWNLOAD', 'RENAME', 'MOVE',
                'DELETE', 'RESTORE', 'SNAPSHOT', 'ROLLBACK',
                'UNLOCK_OK', 'UNLOCK_FAIL'
            )),
            details       TEXT NOT NULL DEFAULT '',
            created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS drive_snapshots (
            id            TEXT PRIMARY KEY,
            drive_id      TEXT NOT NULL REFERENCES shared_drives(id) ON DELETE RESTRICT,
            revision_num  INTEGER NOT NULL,
            label         TEXT NOT NULL,
            created_by    INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            manifest_json TEXT NOT NULL,
            created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TRIGGER IF NOT EXISTS trg_shared_drives_no_delete
        BEFORE DELETE ON shared_drives
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Shared drives cannot be hard-deleted');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_drive_folders_no_delete
        BEFORE DELETE ON drive_folders
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Drive folders cannot be hard-deleted');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_drive_files_no_delete
        BEFORE DELETE ON drive_files
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Drive files cannot be hard-deleted');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_drive_events_no_update
        BEFORE UPDATE ON drive_events
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Drive events are append-only');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_drive_events_no_delete
        BEFORE DELETE ON drive_events
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY VIOLATION: Drive events are append-only');
        END;

        CREATE INDEX IF NOT EXISTS idx_drive_folders_parent ON drive_folders(drive_id, parent_id, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_drive_files_folder ON drive_files(drive_id, folder_id, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_drive_events_drive ON drive_events(drive_id, id DESC);
        ",
    )?;

    // Idempotent migrations for existing databases
    let _ = conn.execute(
        "ALTER TABLE shared_drives ADD COLUMN previous_name TEXT",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE drive_folders ADD COLUMN previous_name TEXT",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE drive_folders ADD COLUMN password_hash TEXT",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE drive_file_versions ADD COLUMN is_quarantined INTEGER NOT NULL DEFAULT 0",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE drive_file_versions ADD COLUMN security_status TEXT NOT NULL DEFAULT 'CLEAN'",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE drive_file_versions ADD COLUMN security_flags TEXT NOT NULL DEFAULT ''",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE drive_files ADD COLUMN checked_out_by INTEGER",
        [],
    );
    let _ = conn.execute("ALTER TABLE drive_files ADD COLUMN checked_out_at TEXT", []);
    Ok(())
}
