pub(crate) use super::audit::log_audit_event;
pub(crate) use rusqlite::{Connection, Result, params};
pub(crate) use serde::Serialize;
pub(crate) use std::collections::{BTreeMap, HashSet};
pub(crate) use std::fs;
pub(crate) use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TransferSummary {
    pub id: String,
    pub sender_id: i64,
    pub sender_name: String,
    pub sender_department: String,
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

#[derive(Debug, Clone, Serialize)]
pub struct TrashTransferItem {
    pub id: String,
    pub original_filename: String,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub deleted_at: String,
    pub expires_at: String,
    pub download_count: i64,
    pub max_downloads: Option<i64>,
}

impl TrashTransferItem {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        format_size(self.file_size_bytes, *is_rtl)
    }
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
    raw.split([',', '\u{060C}']).map(str::trim).any(|target| {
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
            return if *is_rtl {
                "0 ك.ب".to_string()
            } else {
                "0 KB".to_string()
            };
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

mod access;
mod lifecycle;
mod lists;
mod state;
mod stats;
mod threads;

#[cfg(test)]
mod tests;

pub use access::*;
pub use lifecycle::*;
pub use lists::*;
pub use state::*;
pub use stats::*;
pub use threads::*;
