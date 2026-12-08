#![allow(dead_code)]
pub(crate) use crate::db::UserRecord;
pub(crate) use rusqlite::{params, Connection, OptionalExtension, Result};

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


mod access;
mod drive_admin;
mod files;
mod folders;
mod schema;
mod search;
mod trash;
mod versions;
mod zip;

#[cfg(test)]
mod tests;

pub use access::*;
pub use drive_admin::*;
pub use files::*;
pub use folders::*;
pub use schema::*;
pub use search::*;
pub use trash::*;
pub use versions::*;
pub use zip::*;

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
    crate::events::notify();
    Ok(())
}
