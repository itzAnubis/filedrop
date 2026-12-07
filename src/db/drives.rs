#![allow(dead_code)]
use crate::db::UserRecord;
use rusqlite::{params, Connection, OptionalExtension, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriveRole {
    ReadOnly = 1,
    Contribute = 2,
    Editor = 3,
    Manager = 4,
}

impl DriveRole {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read_only" => Some(Self::ReadOnly),
            "contribute" => Some(Self::Contribute),
            "editor" => Some(Self::Editor),
            "manager" => Some(Self::Manager),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Contribute => "contribute",
            Self::Editor => "editor",
            Self::Manager => "manager",
        }
    }

    pub fn can_upload(&self) -> bool {
        *self >= Self::Contribute
    }

    pub fn can_mkdir(&self) -> bool {
        *self >= Self::Contribute
    }

    pub fn can_edit(&self) -> bool {
        *self >= Self::Editor
    }

    pub fn can_manage(&self) -> bool {
        *self >= Self::Manager
    }
}

#[derive(Debug, Clone)]
pub struct SharedDriveRecord {
    pub id: String,
    pub name: String,
    pub previous_name: Option<String>,
    pub description: String,
    pub created_by: i64,
    pub password_hash: Option<String>,
    pub preview_only: bool,
    pub quota_bytes: Option<i64>,
    pub current_revision: i64,
    pub failed_unlock_attempts: i64,
    pub is_locked: bool,
    pub is_archived: bool,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct SharedDriveSummary {
    pub id: String,
    pub name: String,
    pub previous_name: Option<String>,
    pub description: String,
    pub has_password: bool,
    pub preview_only: bool,
    pub current_revision: i64,
    pub is_locked: bool,
    pub file_count: i64,
    pub total_bytes: i64,
    pub departments_summary: String,
    pub user_role: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct DriveBreadcrumb {
    pub id: String,
    pub name: String,
    pub previous_name: Option<String>,
    pub has_password: bool,
}

#[derive(Debug, Clone)]
pub struct DriveFolderRecord {
    pub id: String,
    pub drive_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub previous_name: Option<String>,
    pub has_password: bool,
    pub password_hash: Option<String>,
    pub created_by_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct DriveFileRecord {
    pub id: String,
    pub drive_id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub current_version: i64,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub download_count: i64,
    pub preview_count: i64,
    pub is_quarantined: bool,
    pub security_status: String,
    pub security_flags: String,
    pub uploaded_by_name: String,
    pub updated_at: String,
    pub checked_out_by: Option<i64>,
    pub checked_out_by_name: Option<String>,
    pub checked_out_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DriveFileVersionRecord {
    pub version_num: i64,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub sha256_hash: String,
    pub uploaded_by_name: String,
    pub download_count: i64,
    pub created_at: String,
    pub is_current: bool,
}

impl DriveFileVersionRecord {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        crate::db::transfers::format_size(self.file_size_bytes, *is_rtl)
    }
}

#[derive(Debug, Clone)]
pub struct DriveTrashFolder {
    pub id: String,
    pub name: String,
    pub deleted_at: String,
    pub deleted_by_name: String,
}

#[derive(Debug, Clone)]
pub struct DriveTrashFile {
    pub id: String,
    pub name: String,
    pub file_size_bytes: i64,
    pub deleted_at: String,
    pub deleted_by_name: String,
}

impl DriveTrashFile {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        crate::db::transfers::format_size(self.file_size_bytes, *is_rtl)
    }
}

#[derive(Debug, Clone)]
pub struct DriveFolderOption {
    pub id: String,
    pub path_label: String,
}

#[derive(Debug, Clone)]
pub struct DriveZipEntry {
    pub rel_path: String,
    pub stored_blob_name: String,
    pub nonce_hex: String,
}

#[derive(Debug, Clone)]
pub struct GlobalDriveHit {
    pub drive_id: String,
    pub drive_name: String,
    pub file_id: String,
    pub folder_id: Option<String>,
    pub file_name: String,
    pub file_size_bytes: i64,
    pub uploaded_by_name: String,
    pub updated_at: String,
}

impl GlobalDriveHit {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        crate::db::transfers::format_size(self.file_size_bytes, *is_rtl)
    }
}

#[derive(Debug, Clone)]
pub struct DriveFileBlobInfo {
    pub file_id: String,
    pub drive_id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub version_num: i64,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub stored_blob_name: String,
    pub nonce_hex: String,
    pub sha256_hash: String,
    pub is_quarantined: bool,
    pub security_status: String,
    pub security_flags: String,
    pub uploaded_by_name: String,
    pub created_at: String,
}

impl DriveFileBlobInfo {
    pub fn display_security_flags(&self, is_rtl: &bool) -> String {
        crate::crypto::localize_security_flags(&self.security_flags, *is_rtl)
    }
}

#[derive(Debug, Clone)]
pub struct DriveEventRecord {
    pub id: i64,
    pub revision_num: i64,
    pub action: String,
    pub actor_name: String,
    pub details: String,
    pub created_at: String,
}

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
    let _ = conn.execute("ALTER TABLE shared_drives ADD COLUMN previous_name TEXT", []);
    let _ = conn.execute("ALTER TABLE drive_folders ADD COLUMN previous_name TEXT", []);
    let _ = conn.execute("ALTER TABLE drive_folders ADD COLUMN password_hash TEXT", []);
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
    let _ = conn.execute("ALTER TABLE drive_files ADD COLUMN checked_out_by INTEGER", []);
    let _ = conn.execute("ALTER TABLE drive_files ADD COLUMN checked_out_at TEXT", []);
    Ok(())
}

fn next_drive_revision(conn: &Connection, drive_id: &str) -> Result<i64> {
    conn.execute(
        "UPDATE shared_drives SET current_revision = current_revision + 1 WHERE id = ?1",
        params![drive_id],
    )?;
    conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )
}

#[allow(clippy::too_many_arguments)]
fn log_drive_event(
    conn: &Connection,
    drive_id: &str,
    revision_num: i64,
    file_id: Option<&str>,
    folder_id: Option<&str>,
    version_num: Option<i64>,
    actor_user_id: i64,
    action: &str,
    details: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO drive_events (drive_id, revision_num, file_id, folder_id, version_num, actor_user_id, action, details)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            drive_id,
            revision_num,
            file_id,
            folder_id,
            version_num,
            actor_user_id,
            action,
            details
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn create_shared_drive(
    conn: &Connection,
    drive_id: &str,
    name: &str,
    description: &str,
    created_by: i64,
    password_hash: Option<&str>,
    preview_only: bool,
    department_roles: &[(String, DriveRole)],
) -> Result<()> {
    conn.execute(
        "INSERT INTO shared_drives (id, name, description, created_by, password_hash, preview_only)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            drive_id,
            name.trim(),
            description.trim(),
            created_by,
            password_hash,
            if preview_only { 1 } else { 0 },
        ],
    )?;

    for (dept, role) in department_roles {
        let trimmed = dept.trim();
        if !trimmed.is_empty() {
            conn.execute(
                "INSERT OR REPLACE INTO shared_drive_access (drive_id, subject_type, subject_id, role)
                 VALUES (?1, 'department', ?2, ?3)",
                params![drive_id, trimmed, role.as_str()],
            )?;
        }
    }

    // Ensure creator always has manager access
    conn.execute(
        "INSERT OR REPLACE INTO shared_drive_access (drive_id, subject_type, subject_id, role)
         VALUES (?1, 'user', ?2, 'manager')",
        params![drive_id, created_by.to_string()],
    )?;

    log_drive_event(
        conn,
        drive_id,
        1,
        None,
        None,
        None,
        created_by,
        "DRIVE_CREATED",
        &format!("Created shared drive '{}'", name.trim()),
    )?;

    Ok(())
}

pub fn resolve_user_drive_role(
    conn: &Connection,
    drive_id: &str,
    user: &UserRecord,
) -> Result<Option<DriveRole>> {
    if user.role == "admin" {
        return Ok(Some(DriveRole::Manager));
    }

    let user_depts = crate::db::parse_departments(&user.department);
    let mut stmt = conn.prepare(
        "SELECT subject_type, subject_id, role FROM shared_drive_access WHERE drive_id = ?1",
    )?;

    let rows = stmt.query_map(params![drive_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;

    let uid_str = user.id.to_string();
    let mut best: Option<DriveRole> = None;
    for item in rows.flatten() {
        let (subj_type, subj_id, role_str) = item;
        let matches = match subj_type.as_str() {
            "user" => subj_id == uid_str,
            "department" => {
                let subj_lower = subj_id.to_lowercase();
                user_depts.iter().any(|d| d.to_lowercase() == subj_lower)
            }
            _ => false,
        };
        if matches && let Some(parsed) = DriveRole::from_str(&role_str) {
            best = Some(match best {
                Some(prev) if prev >= parsed => prev,
                _ => parsed,
            });
        }
    }
    Ok(best)
}

pub fn get_drive_by_id(conn: &Connection, drive_id: &str) -> Result<Option<SharedDriveRecord>> {
    conn.query_row(
        "SELECT id, name, previous_name, description, created_by, password_hash, preview_only,
                quota_bytes, current_revision, failed_unlock_attempts, is_locked, is_archived, created_at
         FROM shared_drives
         WHERE id = ?1 AND is_archived = 0",
        params![drive_id],
        |row| {
            Ok(SharedDriveRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                previous_name: row.get(2)?,
                description: row.get(3)?,
                created_by: row.get(4)?,
                password_hash: row.get(5)?,
                preview_only: row.get::<_, i64>(6)? != 0,
                quota_bytes: row.get(7)?,
                current_revision: row.get(8)?,
                failed_unlock_attempts: row.get(9)?,
                is_locked: row.get::<_, i64>(10)? != 0,
                is_archived: row.get::<_, i64>(11)? != 0,
                created_at: row.get(12)?,
            })
        },
    )
    .optional()
}

pub fn list_accessible_drives(conn: &Connection, user: &UserRecord) -> Result<Vec<SharedDriveSummary>> {
    let mut stmt = conn.prepare(
        "SELECT d.id, d.name, d.previous_name, d.description, d.password_hash IS NOT NULL,
                d.preview_only, d.current_revision, d.is_locked, d.created_at,
                COALESCE((
                    SELECT COUNT(*) FROM drive_files f
                    WHERE f.drive_id = d.id AND f.deleted_at IS NULL
                ), 0) AS file_count,
                COALESCE((
                    SELECT SUM(v.file_size_bytes)
                    FROM drive_files f
                    JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
                    WHERE f.drive_id = d.id AND f.deleted_at IS NULL
                ), 0) AS total_bytes,
                COALESCE((
                    SELECT GROUP_CONCAT(subject_id || ' (' || role || ')', ', ')
                    FROM shared_drive_access a
                    WHERE a.drive_id = d.id AND a.subject_type = 'department'
                ), '') AS depts_summary
         FROM shared_drives d
         WHERE d.is_archived = 0
         ORDER BY d.created_at DESC",
    )?;

    let candidates = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, i64>(4)? != 0,
            row.get::<_, i64>(5)? != 0,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)? != 0,
            row.get::<_, String>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?,
            row.get::<_, String>(11)?,
        ))
    })?;

    let mut out = Vec::new();
    for item in candidates {
        let (
            id,
            name,
            previous_name,
            description,
            has_password,
            preview_only,
            current_revision,
            is_locked,
            created_at,
            file_count,
            total_bytes,
            departments_summary,
        ) = item?;

        if let Some(role) = resolve_user_drive_role(conn, &id, user)? {
            out.push(SharedDriveSummary {
                id,
                name,
                previous_name,
                description,
                has_password,
                preview_only,
                current_revision,
                is_locked,
                file_count,
                total_bytes,
                departments_summary,
                user_role: role.as_str().to_string(),
                created_at,
            });
        }
    }
    Ok(out)
}

pub fn record_drive_unlock_attempt(
    conn: &Connection,
    drive_id: &str,
    user_id: i64,
    success: bool,
) -> Result<()> {
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;

    if success {
        conn.execute(
            "UPDATE shared_drives SET failed_unlock_attempts = 0 WHERE id = ?1",
            params![drive_id],
        )?;
        log_drive_event(
            conn,
            drive_id,
            rev,
            None,
            None,
            None,
            user_id,
            "UNLOCK_OK",
            "Drive unlocked with password",
        )?;
    } else {
        conn.execute(
            "UPDATE shared_drives
             SET failed_unlock_attempts = failed_unlock_attempts + 1,
                 is_locked = CASE WHEN failed_unlock_attempts + 1 >= 5 THEN 1 ELSE is_locked END
             WHERE id = ?1",
            params![drive_id],
        )?;
        log_drive_event(
            conn,
            drive_id,
            rev,
            None,
            None,
            None,
            user_id,
            "UNLOCK_FAIL",
            "Invalid drive password attempt",
        )?;
    }
    Ok(())
}

pub fn reset_drive_lock(conn: &Connection, drive_id: &str, actor_user_id: i64) -> Result<()> {
    conn.execute(
        "UPDATE shared_drives SET failed_unlock_attempts = 0, is_locked = 0 WHERE id = ?1",
        params![drive_id],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        None,
        None,
        actor_user_id,
        "UNLOCK_OK",
        "Manager reset brute-force drive lock",
    )?;
    Ok(())
}

pub fn record_folder_unlock_attempt(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    folder_name: &str,
    user_id: i64,
    success: bool,
) -> Result<()> {
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    let (action, detail) = if success {
        ("UNLOCK_OK", format!("Unlocked folder '{}' with PIN", folder_name))
    } else {
        ("UNLOCK_FAIL", format!("Invalid PIN attempt for folder '{}'", folder_name))
    };
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        user_id,
        action,
        &detail,
    )
}

pub fn create_subfolder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    parent_id: Option<&str>,
    name: &str,
    password_hash: Option<&str>,
    actor_user_id: i64,
) -> Result<()> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(rusqlite::Error::InvalidParameterName("empty folder name".into()));
    }

    if let Some(pid) = parent_id {
        let valid_parent: Option<String> = conn
            .query_row(
                "SELECT id FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
                params![pid, drive_id],
                |row| row.get(0),
            )
            .optional()?;
        if valid_parent.is_none() {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
    }

    conn.execute(
        "INSERT INTO drive_folders (id, drive_id, parent_id, name, created_by, password_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            folder_id,
            drive_id,
            parent_id,
            clean_name,
            actor_user_id,
            password_hash
        ],
    )?;

    let rev = next_drive_revision(conn, drive_id)?;
    let detail = if password_hash.is_some() {
        format!("Created PIN-protected folder '{}'", clean_name)
    } else {
        format!("Created folder '{}'", clean_name)
    };
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        actor_user_id,
        "MKDIR",
        &detail,
    )?;
    Ok(())
}

pub fn get_subfolder_by_id(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
) -> Result<Option<DriveFolderRecord>> {
    conn.query_row(
        "SELECT f.id, f.drive_id, f.parent_id, f.name, f.previous_name,
                f.password_hash IS NOT NULL, f.password_hash, u.full_name, f.created_at
         FROM drive_folders f
         JOIN users u ON u.id = f.created_by
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
        params![folder_id, drive_id],
        |row| {
            Ok(DriveFolderRecord {
                id: row.get(0)?,
                drive_id: row.get(1)?,
                parent_id: row.get(2)?,
                name: row.get(3)?,
                previous_name: row.get(4)?,
                has_password: row.get::<_, i64>(5)? != 0,
                password_hash: row.get(6)?,
                created_by_name: row.get(7)?,
                created_at: row.get(8)?,
            })
        },
    )
    .optional()
}

pub fn get_folder_ancestors(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
) -> Result<Vec<DriveFolderRecord>> {
    let mut chain = Vec::new();
    let mut cursor = Some(folder_id.to_string());
    let mut guard = 0usize;
    while let Some(fid) = cursor {
        if guard > 32 {
            break;
        }
        guard += 1;
        if let Some(fld) = get_subfolder_by_id(conn, drive_id, &fid)? {
            cursor = fld.parent_id.clone();
            chain.push(fld);
        } else {
            break;
        }
    }
    chain.reverse();
    Ok(chain)
}

pub fn list_folder_contents(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
) -> Result<(Vec<DriveBreadcrumb>, Vec<DriveFolderRecord>, Vec<DriveFileRecord>)> {
    // 1. Build breadcrumbs from folder_id up to root
    let mut breadcrumbs = Vec::new();
    if let Some(fid) = folder_id {
        for anc in get_folder_ancestors(conn, drive_id, fid)? {
            breadcrumbs.push(DriveBreadcrumb {
                id: anc.id,
                name: anc.name,
                previous_name: anc.previous_name,
                has_password: anc.has_password,
            });
        }
    }

    // 2. List active subfolders in current folder
    let mut folders = Vec::new();
    let mut fstmt = conn.prepare(
        "SELECT f.id, f.drive_id, f.parent_id, f.name, f.previous_name,
                f.password_hash IS NOT NULL, f.password_hash, u.full_name, f.created_at
         FROM drive_folders f
         JOIN users u ON u.id = f.created_by
         WHERE f.drive_id = ?1
           AND f.deleted_at IS NULL
           AND ((?2 IS NULL AND f.parent_id IS NULL) OR f.parent_id = ?2)
         ORDER BY f.name COLLATE NOCASE ASC",
    )?;
    let frows = fstmt.query_map(params![drive_id, folder_id], |row| {
        Ok(DriveFolderRecord {
            id: row.get(0)?,
            drive_id: row.get(1)?,
            parent_id: row.get(2)?,
            name: row.get(3)?,
            previous_name: row.get(4)?,
            has_password: row.get::<_, i64>(5)? != 0,
            password_hash: row.get(6)?,
            created_by_name: row.get(7)?,
            created_at: row.get(8)?,
        })
    })?;
    for f in frows {
        folders.push(f?);
    }

    // 3. List active files in current folder
    let mut files = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT f.id, f.drive_id, f.folder_id, f.name, f.current_version,
                v.mime_type, v.file_size_bytes, v.download_count, v.preview_count,
                v.is_quarantined, v.security_status, v.security_flags,
                u.full_name, f.updated_at,
                f.checked_out_by, cu.full_name, f.checked_out_at
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         JOIN users u ON u.id = v.uploaded_by
         LEFT JOIN users cu ON cu.id = f.checked_out_by
         WHERE f.drive_id = ?1
           AND f.deleted_at IS NULL
           AND ((?2 IS NULL AND f.folder_id IS NULL) OR f.folder_id = ?2)
         ORDER BY f.name COLLATE NOCASE ASC",
    )?;
    let rows = stmt.query_map(params![drive_id, folder_id], |row| {
        Ok(DriveFileRecord {
            id: row.get(0)?,
            drive_id: row.get(1)?,
            folder_id: row.get(2)?,
            name: row.get(3)?,
            current_version: row.get(4)?,
            mime_type: row.get(5)?,
            file_size_bytes: row.get(6)?,
            download_count: row.get(7)?,
            preview_count: row.get(8)?,
            is_quarantined: row.get::<_, i64>(9)? != 0,
            security_status: row.get(10)?,
            security_flags: row.get(11)?,
            uploaded_by_name: row.get(12)?,
            updated_at: row.get(13)?,
            checked_out_by: row.get(14)?,
            checked_out_by_name: row.get(15)?,
            checked_out_at: row.get(16)?,
        })
    })?;
    for r in rows {
        files.push(r?);
    }

    Ok((breadcrumbs, folders, files))
}

#[allow(clippy::too_many_arguments)]
pub fn upload_drive_file(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    new_file_id: &str,
    new_version_id: &str,
    filename: &str,
    mime_type: &str,
    file_size_bytes: i64,
    stored_blob_name: &str,
    sha256_hash: &str,
    nonce_hex: &str,
    actor_user_id: i64,
) -> Result<(String, i64)> {
    upload_drive_file_with_security(
        conn,
        drive_id,
        folder_id,
        new_file_id,
        new_version_id,
        filename,
        mime_type,
        file_size_bytes,
        stored_blob_name,
        sha256_hash,
        nonce_hex,
        false,
        "CLEAN",
        "",
        actor_user_id,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn upload_drive_file_with_security(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    new_file_id: &str,
    new_version_id: &str,
    filename: &str,
    mime_type: &str,
    file_size_bytes: i64,
    stored_blob_name: &str,
    sha256_hash: &str,
    nonce_hex: &str,
    is_quarantined: bool,
    security_status: &str,
    security_flags: &str,
    actor_user_id: i64,
) -> Result<(String, i64)> {
    // Check if an active file with the same name already exists in this folder
    let existing: Option<(String, i64)> = conn
        .query_row(
            "SELECT id, current_version FROM drive_files
             WHERE drive_id = ?1
               AND deleted_at IS NULL
               AND ((?2 IS NULL AND folder_id IS NULL) OR folder_id = ?2)
               AND LOWER(name) = LOWER(?3)",
            params![drive_id, folder_id, filename],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let (file_id, version_num, action) = if let Some((eid, cur_ver)) = existing {
        let next_ver = cur_ver + 1;
        conn.execute(
            "UPDATE drive_files
             SET current_version = ?1, updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             WHERE id = ?2",
            params![next_ver, eid],
        )?;
        (eid, next_ver, "NEW_VERSION")
    } else {
        conn.execute(
            "INSERT INTO drive_files (id, drive_id, folder_id, name, current_version, created_by)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![new_file_id, drive_id, folder_id, filename, actor_user_id],
        )?;
        (new_file_id.to_string(), 1, "UPLOAD")
    };

    conn.execute(
        "INSERT INTO drive_file_versions (
            id, file_id, version_num, uploaded_by, mime_type, file_size_bytes,
            stored_blob_name, sha256_hash, nonce_hex,
            is_quarantined, security_status, security_flags
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            new_version_id,
            file_id,
            version_num,
            actor_user_id,
            mime_type,
            file_size_bytes,
            stored_blob_name,
            sha256_hash,
            nonce_hex,
            if is_quarantined { 1 } else { 0 },
            security_status,
            security_flags,
        ],
    )?;

    let rev = next_drive_revision(conn, drive_id)?;
    let sec_note = if security_flags.is_empty() {
        String::new()
    } else {
        format!(" [{} : {}]", security_status, security_flags)
    };
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(&file_id),
        folder_id,
        Some(version_num),
        actor_user_id,
        action,
        &format!("{} (v{}){}", filename, version_num, sec_note),
    )?;

    Ok((file_id, version_num))
}

pub fn get_drive_file_for_download(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
) -> Result<Option<DriveFileBlobInfo>> {
    conn.query_row(
        "SELECT f.id, f.drive_id, f.folder_id, f.name, f.current_version, v.mime_type,
                v.file_size_bytes, v.stored_blob_name, v.nonce_hex, v.sha256_hash,
                v.is_quarantined, v.security_status, v.security_flags,
                u.full_name, v.created_at
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         JOIN users u ON u.id = v.uploaded_by
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
        params![file_id, drive_id],
        |row| {
            Ok(DriveFileBlobInfo {
                file_id: row.get(0)?,
                drive_id: row.get(1)?,
                folder_id: row.get(2)?,
                name: row.get(3)?,
                version_num: row.get(4)?,
                mime_type: row.get(5)?,
                file_size_bytes: row.get(6)?,
                stored_blob_name: row.get(7)?,
                nonce_hex: row.get(8)?,
                sha256_hash: row.get(9)?,
                is_quarantined: row.get::<_, i64>(10)? != 0,
                security_status: row.get(11)?,
                security_flags: row.get(12)?,
                uploaded_by_name: row.get(13)?,
                created_at: row.get(14)?,
            })
        },
    )
    .optional()
}

pub fn record_drive_file_download(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    version_num: i64,
    filename: &str,
    actor_user_id: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE drive_file_versions SET download_count = download_count + 1
         WHERE file_id = ?1 AND version_num = ?2",
        params![file_id, version_num],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        None,
        Some(version_num),
        actor_user_id,
        "DOWNLOAD",
        &format!("Downloaded {} (v{})", filename, version_num),
    )?;
    Ok(())
}

pub fn record_drive_file_preview(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    version_num: i64,
    filename: &str,
    actor_user_id: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE drive_file_versions SET preview_count = preview_count + 1
         WHERE file_id = ?1 AND version_num = ?2",
        params![file_id, version_num],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        None,
        Some(version_num),
        actor_user_id,
        "PREVIEW",
        &format!("Previewed {} (v{})", filename, version_num),
    )?;
    Ok(())
}

pub fn rename_shared_drive(
    conn: &Connection,
    drive_id: &str,
    new_name: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let clean = new_name.trim();
    if clean.is_empty() || clean.chars().count() > 80 {
        return Ok(false);
    }
    let old_name: Option<String> = conn
        .query_row(
            "SELECT name FROM shared_drives WHERE id = ?1 AND is_archived = 0",
            params![drive_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(old_name) = old_name else {
        return Ok(false);
    };
    if old_name == clean {
        return Ok(true);
    }

    conn.execute(
        "UPDATE shared_drives SET previous_name = name, name = ?1 WHERE id = ?2 AND is_archived = 0",
        params![clean, drive_id],
    )?;
    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        None,
        None,
        actor_user_id,
        "RENAME",
        &format!("Renamed shared drive '{}' -> '{}'", old_name, clean),
    )?;
    Ok(true)
}

pub fn delete_shared_drive(
    conn: &Connection,
    drive_id: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let old_name: Option<String> = conn
        .query_row(
            "SELECT name FROM shared_drives WHERE id = ?1 AND is_archived = 0",
            params![drive_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(old_name) = old_name else {
        return Ok(false);
    };

    let rows = conn.execute(
        "UPDATE shared_drives SET is_archived = 1 WHERE id = ?1 AND is_archived = 0",
        params![drive_id],
    )?;
    if rows == 0 {
        return Ok(false);
    }
    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        None,
        None,
        actor_user_id,
        "DELETE",
        &format!("Deleted shared drive '{}'", old_name),
    )?;
    Ok(true)
}

pub fn rename_subfolder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    new_name: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let clean = new_name.trim();
    if clean.is_empty() || clean.chars().count() > 80 {
        return Ok(false);
    }
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT name, parent_id FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![folder_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((old_name, parent_id)) = row else {
        return Ok(false);
    };
    if old_name == clean {
        return Ok(true);
    }

    let dup_exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM drive_folders
         WHERE drive_id = ?1
           AND deleted_at IS NULL
           AND id != ?2
           AND ((?3 IS NULL AND parent_id IS NULL) OR parent_id = ?3)
           AND LOWER(name) = LOWER(?4)",
        params![drive_id, folder_id, parent_id, clean],
        |r| r.get(0),
    )?;
    if dup_exists > 0 {
        return Ok(false);
    }

    conn.execute(
        "UPDATE drive_folders SET previous_name = name, name = ?1 WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![clean, folder_id, drive_id],
    )?;
    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        actor_user_id,
        "RENAME",
        &format!("Renamed folder '{}' -> '{}'", old_name, clean),
    )?;
    Ok(true)
}

pub fn delete_subfolder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    actor_user_id: i64,
) -> Result<Option<Option<String>>> {
    let root_info: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT name, parent_id FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![folder_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((folder_name, parent_id)) = root_info else {
        return Ok(None);
    };

    let mut all_folder_ids = Vec::new();
    let mut queue = vec![folder_id.to_string()];
    while let Some(curr) = queue.pop() {
        let mut stmt = conn.prepare(
            "SELECT id FROM drive_folders WHERE drive_id = ?1 AND parent_id = ?2 AND deleted_at IS NULL",
        )?;
        let children: Vec<String> = stmt
            .query_map(params![drive_id, curr], |r| r.get(0))?
            .flatten()
            .collect();
        queue.extend(children);
        all_folder_ids.push(curr);
    }

    for fid in &all_folder_ids {
        conn.execute(
            "UPDATE drive_files
             SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), deleted_by = ?1
             WHERE drive_id = ?2 AND folder_id = ?3 AND deleted_at IS NULL",
            params![actor_user_id, drive_id, fid],
        )?;
        conn.execute(
            "UPDATE drive_folders
             SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), deleted_by = ?1
             WHERE drive_id = ?2 AND id = ?3 AND deleted_at IS NULL",
            params![actor_user_id, drive_id, fid],
        )?;
    }

    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        actor_user_id,
        "DELETE",
        &format!("Deleted folder '{}' ({} subfolder(s))", folder_name, all_folder_ids.len()),
    )?;
    Ok(Some(parent_id))
}

pub fn delete_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
) -> Result<Option<Option<String>>> {
    let info: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT name, folder_id FROM drive_files WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![file_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((file_name, folder_id)) = info else {
        return Ok(None);
    };

    let rows = conn.execute(
        "UPDATE drive_files
         SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), deleted_by = ?1
         WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![actor_user_id, file_id, drive_id],
    )?;
    if rows == 0 {
        return Ok(None);
    }

    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        folder_id.as_deref(),
        None,
        actor_user_id,
        "DELETE",
        &format!("Deleted file '{}'", file_name),
    )?;
    Ok(Some(folder_id))
}

pub fn list_drive_events(
    conn: &Connection,
    drive_id: &str,
    limit: i64,
) -> Result<Vec<DriveEventRecord>> {
    let mut stmt = conn.prepare(
        "SELECT e.id, e.revision_num, e.action, u.full_name, e.details, e.created_at
         FROM drive_events e
         JOIN users u ON u.id = e.actor_user_id
         WHERE e.drive_id = ?1
         ORDER BY e.id DESC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![drive_id, limit], |row| {
        Ok(DriveEventRecord {
            id: row.get(0)?,
            revision_num: row.get(1)?,
            action: row.get(2)?,
            actor_name: row.get(3)?,
            details: row.get(4)?,
            created_at: row.get(5)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Lists all versions of a file in a shared drive (newest first).
pub fn list_drive_file_versions(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
) -> Result<Option<(String, Option<String>, Vec<DriveFileVersionRecord>)>> {
    let meta: Option<(String, Option<String>, i64)> = conn
        .query_row(
            "SELECT name, folder_id, current_version FROM drive_files WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![file_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((file_name, folder_id, current_ver)) = meta else {
        return Ok(None);
    };

    let mut stmt = conn.prepare(
        "SELECT v.version_num, v.mime_type, v.file_size_bytes, v.sha256_hash,
                u.full_name, v.download_count, v.created_at
         FROM drive_file_versions v
         JOIN users u ON u.id = v.uploaded_by
         WHERE v.file_id = ?1
         ORDER BY v.version_num DESC",
    )?;
    let rows = stmt.query_map(params![file_id], |r| {
        let ver: i64 = r.get(0)?;
        Ok(DriveFileVersionRecord {
            version_num: ver,
            mime_type: r.get(1)?,
            file_size_bytes: r.get(2)?,
            sha256_hash: r.get(3)?,
            uploaded_by_name: r.get(4)?,
            download_count: r.get(5)?,
            created_at: r.get(6)?,
            is_current: ver == current_ver,
        })
    })?;
    let versions: Vec<DriveFileVersionRecord> = rows.collect::<Result<Vec<_>>>()?;
    Ok(Some((file_name, folder_id, versions)))
}

/// Loads blob info for a specific historical version of a drive file.
pub fn get_drive_file_version_for_download(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    version_num: i64,
) -> Result<Option<DriveFileBlobInfo>> {
    conn.query_row(
        "SELECT f.id, f.drive_id, f.folder_id, f.name, v.version_num, v.mime_type,
                v.file_size_bytes, v.stored_blob_name, v.sha256_hash, v.nonce_hex,
                v.is_quarantined, v.security_status, v.security_flags,
                u.full_name, v.created_at
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = ?3
         JOIN users u ON u.id = v.uploaded_by
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
        params![file_id, drive_id, version_num],
        |row| {
            Ok(DriveFileBlobInfo {
                file_id: row.get(0)?,
                drive_id: row.get(1)?,
                folder_id: row.get(2)?,
                name: row.get(3)?,
                version_num: row.get(4)?,
                mime_type: row.get(5)?,
                file_size_bytes: row.get(6)?,
                stored_blob_name: row.get(7)?,
                sha256_hash: row.get(8)?,
                nonce_hex: row.get(9)?,
                is_quarantined: row.get::<_, i64>(10)? != 0,
                security_status: row.get(11)?,
                security_flags: row.get(12)?,
                uploaded_by_name: row.get(13)?,
                created_at: row.get(14)?,
            })
        },
    )
    .optional()
}

/// Rolls back `drive_files.current_version` to an existing version number and logs a ROLLBACK event.
pub fn rollback_drive_file_version(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    target_version: i64,
    actor_user_id: i64,
) -> Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM drive_file_versions v
         JOIN drive_files f ON f.id = v.file_id
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL AND v.version_num = ?3",
        params![file_id, drive_id, target_version],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(false);
    }

    let changed = conn.execute(
        "UPDATE drive_files
         SET current_version = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![target_version, file_id, drive_id],
    )?;
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            None,
            Some(target_version),
            actor_user_id,
            "ROLLBACK",
            &format!("Rolled back file to v{}", target_version),
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Checks out (locks) a drive file for editing by `actor_user_id`.
/// Returns `Ok(Ok(()))` if checked out, or `Ok(Err(holder_name))` if locked by another user.
pub fn checkout_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
) -> Result<std::result::Result<(), String>> {
    let existing: Option<(Option<i64>, Option<String>)> = conn
        .query_row(
            "SELECT f.checked_out_by, u.full_name
             FROM drive_files f
             LEFT JOIN users u ON u.id = f.checked_out_by
             WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
            params![file_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((holder_id, holder_name)) = existing else {
        return Ok(Err("File not found".to_string()));
    };
    if let Some(hid) = holder_id
        && hid != actor_user_id
    {
        return Ok(Err(holder_name.unwrap_or_else(|| "another user".to_string())));
    }

    conn.execute(
        "UPDATE drive_files
         SET checked_out_by = ?1, checked_out_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?2 AND drive_id = ?3",
        params![actor_user_id, file_id, drive_id],
    )?;
    let rev = next_drive_revision(conn, drive_id)?;
    let _ = log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        None,
        None,
        actor_user_id,
        "RENAME",
        "Checked out file for editing",
    );
    Ok(Ok(()))
}

/// Releases a file checkout lock (allowed for the lock holder or a drive manager/admin).
pub fn checkin_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
    is_manager: bool,
) -> Result<bool> {
    let changed = if is_manager {
        conn.execute(
            "UPDATE drive_files SET checked_out_by = NULL, checked_out_at = NULL
             WHERE id = ?1 AND drive_id = ?2 AND checked_out_by IS NOT NULL",
            params![file_id, drive_id],
        )?
    } else {
        conn.execute(
            "UPDATE drive_files SET checked_out_by = NULL, checked_out_at = NULL
             WHERE id = ?1 AND drive_id = ?2 AND checked_out_by = ?3",
            params![file_id, drive_id, actor_user_id],
        )?
    };
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            None,
            None,
            actor_user_id,
            "RESTORE",
            "Checked in (unlocked) file",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Moves a drive file to another folder (`dest_folder_id = None` moves to drive root).
pub fn move_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    dest_folder_id: Option<&str>,
    actor_user_id: i64,
) -> Result<bool> {
    if let Some(dfid) = dest_folder_id {
        let exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![dfid, drive_id],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Ok(false);
        }
    }

    let changed = conn.execute(
        "UPDATE drive_files
         SET folder_id = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![dest_folder_id, file_id, drive_id],
    )?;
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            dest_folder_id,
            None,
            actor_user_id,
            "MOVE",
            "Moved file to another folder",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Lists all active folders in a drive with full path labels (for Move-to-Folder dropdown).
pub fn list_all_drive_folders(conn: &Connection, drive_id: &str) -> Result<Vec<DriveFolderOption>> {
    let mut stmt = conn.prepare(
        "SELECT id, parent_id, name FROM drive_folders
         WHERE drive_id = ?1 AND deleted_at IS NULL
         ORDER BY name COLLATE NOCASE ASC",
    )?;
    let rows: Vec<(String, Option<String>, String)> = stmt
        .query_map(params![drive_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>>>()?;

    let by_id: std::collections::HashMap<String, (Option<String>, String)> = rows
        .iter()
        .map(|(id, pid, name)| (id.clone(), (pid.clone(), name.clone())))
        .collect();

    let mut out = Vec::with_capacity(rows.len());
    for (id, _, _) in rows {
        let mut parts = Vec::new();
        let mut cur = Some(id.clone());
        let mut guard = 0;
        while let Some(cid) = cur {
            if guard > 32 {
                break;
            }
            guard += 1;
            if let Some((pid, name)) = by_id.get(&cid) {
                parts.push(name.clone());
                cur = pid.clone();
            } else {
                break;
            }
        }
        parts.reverse();
        out.push(DriveFolderOption {
            id,
            path_label: parts.join(" / "),
        });
    }
    out.sort_by(|a, b| a.path_label.to_lowercase().cmp(&b.path_label.to_lowercase()));
    Ok(out)
}

/// Lists soft-deleted folders and files in a drive (Recycle Bin).
pub fn list_drive_trash(
    conn: &Connection,
    drive_id: &str,
) -> Result<(Vec<DriveTrashFolder>, Vec<DriveTrashFile>)> {
    let mut fstmt = conn.prepare(
        "SELECT f.id, f.name, f.deleted_at, COALESCE(u.full_name, 'Admin')
         FROM drive_folders f
         LEFT JOIN users u ON u.id = f.deleted_by
         WHERE f.drive_id = ?1 AND f.deleted_at IS NOT NULL
         ORDER BY f.deleted_at DESC",
    )?;
    let folders: Vec<DriveTrashFolder> = fstmt
        .query_map(params![drive_id], |r| {
            Ok(DriveTrashFolder {
                id: r.get(0)?,
                name: r.get(1)?,
                deleted_at: r.get(2)?,
                deleted_by_name: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;

    let mut stmt = conn.prepare(
        "SELECT f.id, f.name, v.file_size_bytes, f.deleted_at, COALESCE(u.full_name, 'Admin')
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         LEFT JOIN users u ON u.id = f.deleted_by
         WHERE f.drive_id = ?1 AND f.deleted_at IS NOT NULL
         ORDER BY f.deleted_at DESC",
    )?;
    let files: Vec<DriveTrashFile> = stmt
        .query_map(params![drive_id], |r| {
            Ok(DriveTrashFile {
                id: r.get(0)?,
                name: r.get(1)?,
                file_size_bytes: r.get(2)?,
                deleted_at: r.get(3)?,
                deleted_by_name: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;

    Ok((folders, files))
}

pub fn restore_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
) -> Result<bool> {
    // If the parent folder is still deleted, restore the file to drive root so it's immediately visible
    let parent_deleted: bool = conn
        .query_row(
            "SELECT CASE WHEN f.folder_id IS NOT NULL AND EXISTS(
                SELECT 1 FROM drive_folders d WHERE d.id = f.folder_id AND d.deleted_at IS NOT NULL
            ) THEN 1 ELSE 0 END
             FROM drive_files f WHERE f.id = ?1 AND f.drive_id = ?2",
            params![file_id, drive_id],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .unwrap_or(false);

    let changed = if parent_deleted {
        conn.execute(
            "UPDATE drive_files SET deleted_at = NULL, deleted_by = NULL, folder_id = NULL
             WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
            params![file_id, drive_id],
        )?
    } else {
        conn.execute(
            "UPDATE drive_files SET deleted_at = NULL, deleted_by = NULL
             WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
            params![file_id, drive_id],
        )?
    };
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            None,
            None,
            actor_user_id,
            "RESTORE",
            "Restored file from Recycle Bin",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn restore_drive_folder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE drive_folders SET deleted_at = NULL, deleted_by = NULL
         WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
        params![folder_id, drive_id],
    )?;
    if changed > 0 {
        let _ = conn.execute(
            "UPDATE drive_files SET deleted_at = NULL, deleted_by = NULL
             WHERE folder_id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
            params![folder_id, drive_id],
        );
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            None,
            Some(folder_id),
            None,
            actor_user_id,
            "RESTORE",
            "Restored folder from Recycle Bin",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Returns total active bytes stored in a shared drive (for quota enforcement & progress bar).
pub fn get_drive_used_bytes(conn: &Connection, drive_id: &str) -> Result<i64> {
    conn.query_row(
        "SELECT COALESCE(SUM(v.file_size_bytes), 0)
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id
         WHERE f.drive_id = ?1 AND f.deleted_at IS NULL",
        params![drive_id],
        |r| r.get(0),
    )
}

/// Ensures nested subfolders exist for a whole-folder upload (e.g. `["Project", "Docs"]`),
/// returning the leaf folder ID.
pub fn ensure_subfolder_path(
    conn: &Connection,
    drive_id: &str,
    base_folder_id: Option<&str>,
    rel_dirs: &[&str],
    actor_user_id: i64,
) -> Result<Option<String>> {
    let mut current: Option<String> = base_folder_id.map(String::from);
    for raw_dir in rel_dirs {
        let clean = raw_dir.trim();
        if clean.is_empty() || clean == "." || clean == ".." {
            continue;
        }
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM drive_folders
                 WHERE drive_id = ?1 AND deleted_at IS NULL
                   AND ((?2 IS NULL AND parent_id IS NULL) OR parent_id = ?2)
                   AND LOWER(name) = LOWER(?3)
                 LIMIT 1",
                params![drive_id, current.as_deref(), clean],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(fid) = existing {
            current = Some(fid);
        } else {
            let new_id = crate::crypto::generate_short_code(8);
            create_subfolder(conn, drive_id, &new_id, current.as_deref(), clean, None, actor_user_id)?;
            current = Some(new_id);
        }
    }
    Ok(current)
}

/// Recursively collects all non-deleted files in a folder (or entire drive if `folder_id` is None)
/// for ZIP download, skipping password-locked subfolders.
pub fn collect_folder_zip_entries(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    prefix: &str,
) -> Result<Vec<DriveZipEntry>> {
    let mut out = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT f.name, v.stored_blob_name, v.nonce_hex
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         WHERE f.drive_id = ?1 AND f.deleted_at IS NULL
           AND ((?2 IS NULL AND f.folder_id IS NULL) OR f.folder_id = ?2)
         ORDER BY f.name COLLATE NOCASE ASC",
    )?;
    let frows = stmt.query_map(params![drive_id, folder_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in frows {
        let (name, blob, nonce) = row?;
        let rel_path = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        out.push(DriveZipEntry {
            rel_path,
            stored_blob_name: blob,
            nonce_hex: nonce,
        });
    }

    let mut dstmt = conn.prepare(
        "SELECT id, name FROM drive_folders
         WHERE drive_id = ?1 AND deleted_at IS NULL AND password_hash IS NULL
           AND ((?2 IS NULL AND parent_id IS NULL) OR parent_id = ?2)
         ORDER BY name COLLATE NOCASE ASC",
    )?;
    let subdirs: Vec<(String, String)> = dstmt
        .query_map(params![drive_id, folder_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>>>()?;

    for (sub_id, sub_name) in subdirs {
        let next_prefix = if prefix.is_empty() {
            sub_name
        } else {
            format!("{}/{}", prefix, sub_name)
        };
        let mut child_entries = collect_folder_zip_entries(conn, drive_id, Some(&sub_id), &next_prefix)?;
        out.append(&mut child_entries);
    }

    Ok(out)
}

/// Collects blob info for a list of explicitly selected file IDs in a drive (for multi-select ZIP download).
pub fn collect_selected_zip_entries(
    conn: &Connection,
    drive_id: &str,
    file_ids: &[String],
) -> Result<Vec<DriveZipEntry>> {
    let mut out = Vec::new();
    for fid in file_ids {
        if let Some(info) = get_drive_file_for_download(conn, drive_id, fid)? {
            out.push(DriveZipEntry {
                rel_path: info.name,
                stored_blob_name: info.stored_blob_name,
                nonce_hex: info.nonce_hex,
            });
        }
    }
    Ok(out)
}

/// Global search across all accessible shared drive files for `user`.
pub fn search_accessible_drive_files(
    conn: &Connection,
    user: &UserRecord,
    query: &str,
    limit: usize,
) -> Result<Vec<GlobalDriveHit>> {
    let term = query.trim().to_lowercase();
    if term.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = format!("%{}%", term);
    let mut stmt = conn.prepare(
        "SELECT d.id, d.name, f.id, f.folder_id, f.name, v.file_size_bytes, u.full_name, f.updated_at
         FROM drive_files f
         JOIN shared_drives d ON d.id = f.drive_id
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         JOIN users u ON u.id = v.uploaded_by
         WHERE d.is_archived = 0
           AND f.deleted_at IS NULL
           AND (LOWER(f.name) LIKE ?1 OR LOWER(d.name) LIKE ?1 OR LOWER(u.full_name) LIKE ?1)
         ORDER BY f.updated_at DESC
         LIMIT 200",
    )?;
    let rows = stmt.query_map(params![pattern], |r| {
        Ok(GlobalDriveHit {
            drive_id: r.get(0)?,
            drive_name: r.get(1)?,
            file_id: r.get(2)?,
            folder_id: r.get(3)?,
            file_name: r.get(4)?,
            file_size_bytes: r.get(5)?,
            uploaded_by_name: r.get(6)?,
            updated_at: r.get(7)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        let hit = row?;
        if resolve_user_drive_role(conn, &hit.drive_id, user)?.is_some() {
            out.push(hit);
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

/// Returns an O(1) monotonic state version for shared drives (or a specific drive) using indexed event IDs.
pub fn get_drives_state_version(conn: &Connection, drive_id: Option<&str>) -> i64 {
    match drive_id {
        Some(did) => conn
            .query_row(
                "SELECT COALESCE(MAX(id), 0) FROM drive_events WHERE drive_id = ?1",
                params![did],
                |r| r.get(0),
            )
            .unwrap_or(0),
        None => conn
            .query_row("SELECT COALESCE(MAX(id), 0) FROM drive_events", [], |r| r.get(0))
            .unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{create_user, get_user_by_username, open_db};

    #[test]
    fn test_drive_roles_subfolders_and_versioning() {
        let conn = open_db(":memory:").unwrap();
        create_user(&conn, "officer1", "Officer One", "IT_Systems", "officer", None, "h").unwrap();
        create_user(&conn, "log1", "Logistics User", "Logistics", "user", None, "h").unwrap();
        create_user(&conn, "fin1", "Finance User", "Finance", "user", None, "h").unwrap();

        let officer = get_user_by_username(&conn, "officer1").unwrap().unwrap();
        let log_user = get_user_by_username(&conn, "log1").unwrap().unwrap();
        let fin_user = get_user_by_username(&conn, "fin1").unwrap().unwrap();

        create_shared_drive(
            &conn,
            "drv1001",
            "Joint Ops",
            "Shared workspace",
            officer.id,
            None,
            false,
            &[
                ("IT_Systems".to_string(), DriveRole::Editor),
                ("Logistics".to_string(), DriveRole::ReadOnly),
            ],
        )
        .unwrap();

        assert_eq!(resolve_user_drive_role(&conn, "drv1001", &officer).unwrap(), Some(DriveRole::Manager));
        assert_eq!(resolve_user_drive_role(&conn, "drv1001", &log_user).unwrap(), Some(DriveRole::ReadOnly));
        assert_eq!(resolve_user_drive_role(&conn, "drv1001", &fin_user).unwrap(), None);

        create_subfolder(&conn, "drv1001", "fld1", None, "2026", None, officer.id).unwrap();
        create_subfolder(&conn, "drv1001", "fld2", Some("fld1"), "Manifests", None, officer.id).unwrap();

        let (f_id1, v1) = upload_drive_file(
            &conn,
            "drv1001",
            Some("fld2"),
            "fil1",
            "ver1",
            "report.pdf",
            "application/pdf",
            1024,
            "blob_1",
            "sha1",
            "nonce1",
            officer.id,
        )
        .unwrap();
        assert_eq!(v1, 1);

        // Uploading same filename in same folder auto-creates v2
        let (f_id2, v2) = upload_drive_file(
            &conn,
            "drv1001",
            Some("fld2"),
            "fil2",
            "ver2",
            "report.pdf",
            "application/pdf",
            2048,
            "blob_2",
            "sha2",
            "nonce2",
            officer.id,
        )
        .unwrap();
        assert_eq!(f_id1, f_id2);
        assert_eq!(v2, 2);

        let (breadcrumbs, folders, files) = list_folder_contents(&conn, "drv1001", Some("fld2")).unwrap();
        assert_eq!(breadcrumbs.len(), 2);
        assert_eq!(breadcrumbs[0].name, "2026");
        assert_eq!(breadcrumbs[1].name, "Manifests");
        assert!(folders.is_empty());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].current_version, 2);
        assert_eq!(files[0].file_size_bytes, 2048);

        let events = list_drive_events(&conn, "drv1001", 10).unwrap();
        assert_eq!(events[0].action, "NEW_VERSION");
    }

    #[test]
    fn test_drive_unlock_lockout() {
        let conn = open_db(":memory:").unwrap();
        create_user(&conn, "admin1", "Admin", "IT", "admin", None, "h").unwrap();
        let admin = get_user_by_username(&conn, "admin1").unwrap().unwrap();

        create_shared_drive(&conn, "drvlock", "Locked Drive", "", admin.id, Some("hash"), false, &[]).unwrap();
        for _ in 0..4 {
            record_drive_unlock_attempt(&conn, "drvlock", admin.id, false).unwrap();
        }
        assert!(!get_drive_by_id(&conn, "drvlock").unwrap().unwrap().is_locked);

        record_drive_unlock_attempt(&conn, "drvlock", admin.id, false).unwrap();
        assert!(get_drive_by_id(&conn, "drvlock").unwrap().unwrap().is_locked);
    }
}
