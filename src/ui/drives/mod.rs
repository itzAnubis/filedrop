#![allow(dead_code)]
pub(crate) use crate::{
    auth::{extract_auth_user, extract_client_ip, get_cookie, is_rtl_request},
    crypto,
    db::{self, DriveRole},
    state::AppState,
    ui::{render_html, translate_flash},
};
pub(crate) use askama::Template;
pub(crate) use axum::{
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
pub(crate) use chrono::{Duration, Utc};
pub(crate) use serde::Deserialize;
pub(crate) use std::{fs, net::SocketAddr};
pub(crate) use uuid::Uuid;

#[derive(Deserialize, Default)]
pub struct DriveQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateDriveForm {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub departments: String,
    #[serde(default)]
    pub department_role: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub preview_only: Option<String>,
    #[serde(default)]
    pub quota_mb: Option<String>,
}

#[derive(Deserialize)]
pub struct MoveFileForm {
    #[serde(default)]
    pub dest_folder_id: String,
    #[serde(default)]
    pub return_to: String,
}

#[derive(Deserialize)]
pub struct ZipSelectedForm {
    #[serde(default)]
    pub file_ids: String,
}

#[derive(Deserialize)]
pub struct ReturnToForm {
    #[serde(default)]
    pub return_to: String,
}

#[derive(Deserialize)]
pub struct UnlockDriveForm {
    pub password: String,
    #[serde(default)]
    pub return_to: String,
}

#[derive(Deserialize)]
pub struct MkdirForm {
    pub name: String,
    #[serde(default)]
    pub parent_id: String,
    #[serde(default)]
    pub folder_password: String,
}

#[derive(Deserialize)]
pub struct RenameForm {
    pub name: String,
    #[serde(default)]
    pub return_to: String,
}

pub struct DriveSummaryView {
    pub id: String,
    pub name: String,
    pub previous_name: Option<String>,
    pub description: String,
    pub has_password: bool,
    pub preview_only: bool,
    pub current_revision: i64,
    pub is_locked: bool,
    pub file_count: i64,
    pub size_display: String,
    pub departments_summary: String,
    pub user_role: String,
}

pub struct DriveFileView {
    pub id: String,
    pub name: String,
    pub current_version: i64,
    pub mime_type: String,
    pub size_display: String,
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

impl DriveFileView {
    pub fn display_security_flags(&self, is_rtl: &bool) -> String {
        crypto::localize_security_flags(&self.security_flags, *is_rtl)
    }
}

/// Renders the shared drives directory listing page.
#[derive(Template)]
#[template(path = "drives.html")]
pub struct DrivesListTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub drives: Vec<DriveSummaryView>,
    pub departments: Vec<String>,
    pub can_create: bool,
    pub state_ver: i64,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

/// Renders the drive or subfolder password/PIN unlock prompt.
#[derive(Template)]
#[template(path = "drive_unlock.html")]
pub struct DriveUnlockTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub drive: db::SharedDriveRecord,
    pub is_folder_unlock: bool,
    pub target_name: String,
    pub target_previous_name: Option<String>,
    pub unlock_action_url: String,
    pub back_url: String,
    pub return_to: String,
    pub is_brute_force_locked: bool,
    pub can_manage: bool,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

/// Renders the contents of a shared drive or subfolder.
#[derive(Template)]
#[template(path = "drive_view.html")]
pub struct DriveViewTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub drive: db::SharedDriveRecord,
    pub max_upload_mb: usize,
    pub user_role: String,
    pub can_upload: bool,
    pub can_mkdir: bool,
    pub can_edit: bool,
    pub can_manage: bool,
    pub can_download: bool,
    pub current_folder_id: String,
    pub current_folder: Option<db::DriveFolderRecord>,
    pub breadcrumbs: Vec<db::DriveBreadcrumb>,
    pub folders: Vec<db::DriveFolderRecord>,
    pub all_folders: Vec<db::DriveFolderOption>,
    pub files: Vec<DriveFileView>,
    pub events: Vec<db::DriveEventRecord>,
    pub used_size_display: String,
    pub quota_size_display: Option<String>,
    pub quota_pct: i64,
    pub trash_count: usize,
    pub current_user_id: i64,
    pub state_ver: i64,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "drive_versions.html")]
pub struct DriveVersionsTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub drive: db::SharedDriveRecord,
    pub file_id: String,
    pub file_name: String,
    pub back_url: String,
    pub can_edit: bool,
    pub can_download: bool,
    pub versions: Vec<db::DriveFileVersionRecord>,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "drive_trash.html")]
pub struct DriveTrashTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub drive: db::SharedDriveRecord,
    pub trash_folders: Vec<db::DriveTrashFolder>,
    pub trash_files: Vec<db::DriveTrashFile>,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

/// Renders the in-browser preview page for a shared drive file.
#[derive(Template)]
#[template(path = "drive_preview.html")]
pub struct DrivePreviewTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub drive: db::SharedDriveRecord,
    pub file: db::DriveFileBlobInfo,
    pub size_display: String,
    pub preview_kind: String,
    pub preview_text: String,
    pub preview_truncated: bool,
    pub can_download: bool,
    pub breadcrumbs: Vec<db::DriveBreadcrumb>,
    pub back_url: String,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

pub fn format_bytes(bytes: i64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn drive_cookie_name(drive_id: &str) -> String {
    format!("filedrop_drive_{}", drive_id)
}

fn folder_cookie_name(folder_id: &str) -> String {
    format!("filedrop_folder_{}", folder_id)
}

fn is_drive_unlocked(
    drive: &db::SharedDriveRecord,
    user_id: i64,
    headers: &HeaderMap,
    master_key: &[u8; 32],
) -> bool {
    if drive.password_hash.is_none() {
        return true;
    }
    let cookie_name = drive_cookie_name(&drive.id);
    if let Some(token) = get_cookie(headers, &cookie_name) {
        let now = Utc::now().timestamp();
        return crypto::verify_drive_unlock_token(&token, &drive.id, user_id, now, master_key);
    }
    false
}

fn is_folder_unlocked(
    folder: &db::DriveFolderRecord,
    user_id: i64,
    headers: &HeaderMap,
    master_key: &[u8; 32],
) -> bool {
    if !folder.has_password {
        return true;
    }
    let cookie_name = folder_cookie_name(&folder.id);
    if let Some(token) = get_cookie(headers, &cookie_name) {
        let now = Utc::now().timestamp();
        let scope = format!("fld:{}", folder.id);
        return crypto::verify_drive_unlock_token(&token, &scope, user_id, now, master_key);
    }
    false
}

fn find_locked_ancestor_folder(
    conn: &rusqlite::Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    user_id: i64,
    headers: &HeaderMap,
    master_key: &[u8; 32],
) -> Option<db::DriveFolderRecord> {
    let fid = folder_id.map(str::trim).filter(|s| !s.is_empty())?;
    let ancestors = db::get_folder_ancestors(conn, drive_id, fid).ok()?;
    ancestors
        .into_iter()
        .find(|fld| !is_folder_unlocked(fld, user_id, headers, master_key))
}

fn drive_target_url(drive_id: &str, folder_id: Option<&str>) -> String {
    match folder_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(fid) => format!("/drives/{}/folder/{}", drive_id, fid),
        None => format!("/drives/{}", drive_id),
    }
}

fn sanitize_return_to(raw: &str, drive_id: &str, fallback: &str) -> String {
    let candidate = raw.trim().split('?').next().unwrap_or("").trim();
    let expected_prefix = format!("/drives/{}", drive_id);
    if candidate == "/drives"
        || candidate == expected_prefix
        || (candidate.starts_with(&format!("{}/", expected_prefix))
            && !candidate.contains('\r')
            && !candidate.contains('\n')
            && !candidate.contains("//"))
    {
        candidate.to_string()
    } else {
        fallback.to_string()
    }
}

fn append_query(url: &str, key: &str, val: &str) -> String {
    let base = url.split('?').next().unwrap_or(url);
    format!("{}?{}={}", base, key, val)
}

#[allow(clippy::too_many_arguments)]
fn render_unlock_prompt(
    is_rtl: bool,
    client_ip: String,
    user: db::UserRecord,
    drive: db::SharedDriveRecord,
    can_manage: bool,
    locked_folder: Option<db::DriveFolderRecord>,
    return_to: String,
    q: DriveQuery,
) -> Response {
    let (is_folder_unlock, target_name, target_previous_name, unlock_action_url, back_url, is_brute_force_locked) =
        match locked_folder {
            Some(fld) => {
                let back = drive_target_url(&drive.id, fld.parent_id.as_deref());
                let action = format!("/drives/{}/folder/{}/unlock", drive.id, fld.id);
                (true, fld.name, fld.previous_name, action, back, false)
            }
            None => {
                let action = format!("/drives/{}/unlock", drive.id);
                let locked = drive.is_locked;
                let name = drive.name.clone();
                let prev = drive.previous_name.clone();
                (false, name, prev, action, "/drives".to_string(), locked)
            }
        };

    render_html(DriveUnlockTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        is_folder_unlock,
        target_name,
        target_previous_name,
        unlock_action_url,
        back_url,
        return_to,
        is_brute_force_locked,
        can_manage,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}


mod actions;
mod admin;
mod files;
mod pages;
mod trash;
mod unlock;
mod upload;
mod versions;
mod zip;

pub use actions::*;
pub use admin::*;
pub use files::*;
pub use pages::*;
pub use trash::*;
pub use unlock::*;
pub use upload::*;
pub use versions::*;
pub use zip::*;
