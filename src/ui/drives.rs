#![allow(dead_code)]
use crate::{
    auth::{extract_auth_user, extract_client_ip, get_cookie, is_rtl_request},
    crypto,
    db::{self, DriveRole},
    state::AppState,
    ui::{render_html, translate_flash},
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::{fs, net::SocketAddr};
use uuid::Uuid;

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

pub async fn drives_list_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (state_ver, drives, departments) = {
        let conn = state.db.lock().unwrap();
        let ver = db::get_drives_state_version(&conn, None);
        if let Some(client_ver) = headers.get("X-State-Ver").and_then(|v| v.to_str().ok())
            && client_ver.trim().parse::<i64>().ok() == Some(ver)
        {
            return StatusCode::NO_CONTENT.into_response();
        }
        let list = db::list_accessible_drives(&conn, &user).unwrap_or_default();
        let depts = db::list_departments(&conn).unwrap_or_default();
        (ver, list, depts)
    };

    let drive_views = drives
        .into_iter()
        .map(|d| DriveSummaryView {
            id: d.id,
            name: d.name,
            previous_name: d.previous_name,
            description: d.description,
            has_password: d.has_password,
            preview_only: d.preview_only,
            current_revision: d.current_revision,
            is_locked: d.is_locked,
            file_count: d.file_count,
            size_display: format_bytes(d.total_bytes),
            departments_summary: d.departments_summary,
            user_role: d.user_role,
        })
        .collect();

    let can_create = user.role == "admin" || user.role == "officer";

    render_html(DrivesListTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drives: drive_views,
        departments,
        can_create,
        state_ver,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn create_drive_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateDriveForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return Redirect::to("/drives?err=forbidden").into_response();
    }

    let name = form.name.trim();
    if name.is_empty() {
        return Redirect::to("/drives?err=empty_drive_name").into_response();
    }

    let default_role = DriveRole::from_str(&form.department_role).unwrap_or(DriveRole::Contribute);
    let dept_roles: Vec<(String, DriveRole)> = form
        .departments
        .split([',', '\u{060C}'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|d| (d.to_string(), default_role))
        .collect();

    let pw_hash = if !form.password.trim().is_empty() {
        match crypto::hash_pin(form.password.trim()) {
            Ok(h) => Some(h),
            Err(_) => return Redirect::to("/drives?err=pw_hash_failed").into_response(),
        }
    } else {
        None
    };

    let drive_id = crypto::generate_short_code(7);
    let preview_only = form.preview_only.as_deref() == Some("1");
    let quota_bytes: Option<i64> = form
        .quota_mb
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&mb| mb > 0)
        .map(|mb| mb.saturating_mul(1024 * 1024));

    {
        let conn = state.db.lock().unwrap();
        if db::create_shared_drive(
            &conn,
            &drive_id,
            name,
            &form.description,
            user.id,
            pw_hash.as_deref(),
            preview_only,
            &dept_roles,
        )
        .is_err()
        {
            return Redirect::to("/drives?err=db_error").into_response();
        }
        if let Some(qb) = quota_bytes {
            let _ = conn.execute(
                "UPDATE shared_drives SET quota_bytes = ?1 WHERE id = ?2",
                rusqlite::params![qb, drive_id],
            );
        }
    }

    Redirect::to(&format!("/drives/{}?ok=drive_created", drive_id)).into_response()
}

pub async fn drive_root_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(drive_id): Path<String>,
    Query(q): Query<DriveQuery>,
) -> Response {
    render_drive_folder(state, headers, addr, drive_id, None, q).await
}

pub async fn drive_folder_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((drive_id, folder_id)): Path<(String, String)>,
    Query(q): Query<DriveQuery>,
) -> Response {
    render_drive_folder(state, headers, addr, drive_id, Some(folder_id), q).await
}

async fn render_drive_folder(
    state: AppState,
    headers: HeaderMap,
    addr: SocketAddr,
    drive_id: String,
    folder_id: Option<String>,
    q: DriveQuery,
) -> Response {
    let next_path = drive_target_url(&drive_id, folder_id.as_deref());
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", next_path)).into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (drive, role, current_folder, locked_folder) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let cur_fld = if let Some(ref fid) = folder_id {
            match db::get_subfolder_by_id(&conn, &drive_id, fid).unwrap_or(None) {
                Some(f) => Some(f),
                None => return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id)).into_response(),
            }
        } else {
            None
        };
        let locked_anc =
            find_locked_ancestor_folder(&conn, &drive_id, folder_id.as_deref(), user.id, &headers, &state.master_key);
        (d, r, cur_fld, locked_anc)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return render_unlock_prompt(
            is_rtl,
            client_ip,
            user,
            drive,
            role.can_manage(),
            None,
            next_path,
            q,
        );
    }

    if let Some(locked_fld) = locked_folder {
        return render_unlock_prompt(
            is_rtl,
            client_ip,
            user,
            drive,
            role.can_manage(),
            Some(locked_fld),
            next_path,
            q,
        );
    }

    let (state_ver, breadcrumbs, folders, all_folders, files, events, used_bytes, trash_count) = {
        let conn = state.db.lock().unwrap();
        let ver = db::get_drives_state_version(&conn, Some(&drive_id));
        if let Some(client_ver) = headers.get("X-State-Ver").and_then(|v| v.to_str().ok())
            && client_ver.trim().parse::<i64>().ok() == Some(ver)
        {
            return StatusCode::NO_CONTENT.into_response();
        }
        let (bc, flds, fls) = db::list_folder_contents(&conn, &drive_id, folder_id.as_deref())
            .unwrap_or_default();
        let all_flds = db::list_all_drive_folders(&conn, &drive_id).unwrap_or_default();
        let evs = db::list_drive_events(&conn, &drive_id, 25).unwrap_or_default();
        let used = db::get_drive_used_bytes(&conn, &drive_id).unwrap_or(0);
        let (tf, tfl) = db::list_drive_trash(&conn, &drive_id).unwrap_or_default();
        (ver, bc, flds, all_flds, fls, evs, used, tf.len() + tfl.len())
    };

    let file_views = files
        .into_iter()
        .map(|f| DriveFileView {
            id: f.id,
            name: f.name,
            current_version: f.current_version,
            mime_type: f.mime_type,
            size_display: format_bytes(f.file_size_bytes),
            download_count: f.download_count,
            preview_count: f.preview_count,
            is_quarantined: f.is_quarantined,
            security_status: f.security_status,
            security_flags: f.security_flags,
            uploaded_by_name: f.uploaded_by_name,
            updated_at: f.updated_at,
            checked_out_by: f.checked_out_by,
            checked_out_by_name: f.checked_out_by_name,
            checked_out_at: f.checked_out_at,
        })
        .collect();

    let can_download = !drive.preview_only || role != DriveRole::ReadOnly;
    let quota_size_display = drive.quota_bytes.map(format_bytes);
    let quota_pct = match drive.quota_bytes {
        Some(q) if q > 0 => ((used_bytes as f64 / q as f64) * 100.0).round().clamp(0.0, 100.0) as i64,
        _ => 0,
    };
    let current_user_id = user.id;

    render_html(DriveViewTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        max_upload_mb: state.max_upload_mb,
        user_role: role.as_str().to_string(),
        can_upload: role.can_upload(),
        can_mkdir: role.can_mkdir(),
        can_edit: role.can_edit(),
        can_manage: role.can_manage(),
        can_download,
        current_folder_id: folder_id.unwrap_or_default(),
        current_folder,
        breadcrumbs,
        folders,
        all_folders,
        files: file_views,
        events,
        used_size_display: format_bytes(used_bytes),
        quota_size_display,
        quota_pct,
        trash_count,
        current_user_id,
        state_ver,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn drive_unlock_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<UnlockDriveForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };

    let drive = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        if db::resolve_user_drive_role(&conn, &drive_id, &user)
            .unwrap_or(None)
            .is_none()
        {
            return Redirect::to("/drives?err=forbidden").into_response();
        }
        d
    };

    if drive.is_locked {
        return Redirect::to(&append_query(&redirect_to, "err", "drive_locked")).into_response();
    }

    let valid = match &drive.password_hash {
        Some(h) => crypto::verify_pin(form.password.trim(), h),
        None => true,
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_drive_unlock_attempt(&conn, &drive_id, user.id, valid);
    }

    if !valid {
        return Redirect::to(&append_query(&redirect_to, "err", "invalid_drive_pw")).into_response();
    }

    let exp_unix = (Utc::now() + Duration::minutes(30)).timestamp();
    let token = crypto::sign_drive_unlock_token(&drive_id, user.id, exp_unix, &state.master_key);
    let cookie_val = format!(
        "{}={}; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=1800",
        drive_cookie_name(&drive_id),
        token,
        drive_id
    );

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .header(header::SET_COOKIE, cookie_val)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn drive_lock_handler(Path(drive_id): Path<String>) -> Response {
    let clear_cookie = format!(
        "{}=; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=0",
        drive_cookie_name(&drive_id),
        drive_id
    );
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, format!("/drives/{}", drive_id))
        .header(header::SET_COOKIE, clear_cookie)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn drive_reset_lock_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_manage() {
        return Redirect::to(&format!("/drives/{}?err=forbidden", drive_id)).into_response();
    }

    if db::reset_drive_lock(&conn, &drive_id, user.id).is_err() {
        return Redirect::to(&format!("/drives/{}?err=db_error", drive_id)).into_response();
    }

    Redirect::to(&format!("/drives/{}?ok=drive_unlocked", drive_id)).into_response()
}

pub async fn folder_unlock_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
    Form(form): Form<UnlockDriveForm>,
) -> Response {
    let default_url = drive_target_url(&drive_id, Some(&folder_id));
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };

    let (drive, folder) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        if db::resolve_user_drive_role(&conn, &drive_id, &user)
            .unwrap_or(None)
            .is_none()
        {
            return Redirect::to("/drives?err=forbidden").into_response();
        }
        let Some(fld) = db::get_subfolder_by_id(&conn, &drive_id, &folder_id).unwrap_or(None) else {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id)).into_response();
        };
        (d, fld)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&redirect_to).into_response();
    }

    let valid = match &folder.password_hash {
        Some(h) => crypto::verify_pin(form.password.trim(), h),
        None => true,
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_folder_unlock_attempt(
            &conn,
            &drive_id,
            &folder_id,
            &folder.name,
            user.id,
            valid,
        );
    }

    if !valid {
        return Redirect::to(&append_query(&redirect_to, "err", "invalid_folder_pw")).into_response();
    }

    let exp_unix = (Utc::now() + Duration::minutes(30)).timestamp();
    let scope = format!("fld:{}", folder_id);
    let token = crypto::sign_drive_unlock_token(&scope, user.id, exp_unix, &state.master_key);
    let cookie_val = format!(
        "{}={}; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=1800",
        folder_cookie_name(&folder_id),
        token,
        drive_id
    );

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .header(header::SET_COOKIE, cookie_val)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn folder_lock_handler(
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    let clear_cookie = format!(
        "{}=; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=0",
        folder_cookie_name(&folder_id),
        drive_id
    );
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, format!("/drives/{}?ok=folder_locked", drive_id))
        .header(header::SET_COOKIE, clear_cookie)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn drive_rename_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<RenameForm>,
) -> Response {
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &format!("/drives/{}", drive_id));
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
    };

    let (drive, role) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        (d, r)
    };

    if !role.can_edit() {
        return Redirect::to(&append_query(&redirect_to, "err", "forbidden")).into_response();
    }
    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }

    let clean_name = form.name.trim();
    if clean_name.is_empty() || clean_name.chars().count() > 80 {
        return Redirect::to(&append_query(&redirect_to, "err", "empty_drive_name")).into_response();
    }

    let ok = {
        let conn = state.db.lock().unwrap();
        db::rename_shared_drive(&conn, &drive_id, clean_name, user.id).unwrap_or(false)
    };
    if ok {
        Redirect::to(&append_query(&redirect_to, "ok", "drive_renamed")).into_response()
    } else {
        Redirect::to(&append_query(&redirect_to, "err", "rename_failed")).into_response()
    }
}

pub async fn drive_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
    };

    let (drive, role) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        (d, r)
    };

    if !role.can_manage() {
        return Redirect::to("/drives?err=forbidden").into_response();
    }
    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }

    let ok = {
        let conn = state.db.lock().unwrap();
        db::delete_shared_drive(&conn, &drive_id, user.id).unwrap_or(false)
    };
    if ok {
        Redirect::to("/drives?ok=drive_deleted").into_response()
    } else {
        Redirect::to("/drives?err=db_error").into_response()
    }
}

pub async fn drive_mkdir_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<MkdirForm>,
) -> Response {
    let parent_opt = if form.parent_id.trim().is_empty() {
        None
    } else {
        Some(form.parent_id.trim().to_string())
    };
    let back_url = drive_target_url(&drive_id, parent_opt.as_deref());

    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", back_url)).into_response();
    };

    let (drive, role, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            parent_opt.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, locked)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if locked_anc.is_some() {
        return Redirect::to(&back_url).into_response();
    }
    if !role.can_mkdir() {
        return Redirect::to(&format!("{}?err=forbidden", back_url)).into_response();
    }

    let raw_pw = form.folder_password.trim();
    let pw_hash = if !raw_pw.is_empty() {
        if raw_pw.chars().count() < 4 {
            return Redirect::to(&format!("{}?err=weak_folder_pw", back_url)).into_response();
        }
        match crypto::hash_pin(raw_pw) {
            Ok(h) => Some(h),
            Err(_) => return Redirect::to(&format!("{}?err=pw_hash_failed", back_url)).into_response(),
        }
    } else {
        None
    };

    let folder_id = crypto::generate_short_code(8);
    {
        let conn = state.db.lock().unwrap();
        if db::create_subfolder(
            &conn,
            &drive_id,
            &folder_id,
            parent_opt.as_deref(),
            &form.name,
            pw_hash.as_deref(),
            user.id,
        )
        .is_err()
        {
            return Redirect::to(&format!("{}?err=mkdir_failed", back_url)).into_response();
        }
    }

    Redirect::to(&format!("{}?ok=folder_created", back_url)).into_response()
}

pub async fn folder_rename_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
    Form(form): Form<RenameForm>,
) -> Response {
    let default_url = drive_target_url(&drive_id, Some(&folder_id));
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };

    let (drive, role, locked_anc, parent_url) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(fld) = db::get_subfolder_by_id(&conn, &drive_id, &folder_id).unwrap_or(None) else {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id)).into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            Some(&folder_id),
            user.id,
            &headers,
            &state.master_key,
        );
        let p_url = drive_target_url(&drive_id, fld.parent_id.as_deref());
        (d, r, locked, p_url)
    };

    let target_url = if form.return_to.trim().is_empty() {
        parent_url
    } else {
        redirect_to
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if locked_anc.is_some() {
        return Redirect::to(&drive_target_url(&drive_id, Some(&folder_id))).into_response();
    }
    if !role.can_edit() {
        return Redirect::to(&append_query(&target_url, "err", "forbidden")).into_response();
    }

    let ok = {
        let conn = state.db.lock().unwrap();
        db::rename_subfolder(&conn, &drive_id, &folder_id, &form.name, user.id).unwrap_or(false)
    };
    if ok {
        Redirect::to(&append_query(&target_url, "ok", "folder_renamed")).into_response()
    } else {
        Redirect::to(&append_query(&target_url, "err", "rename_failed")).into_response()
    }
}

pub async fn folder_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, locked_anc, parent_url) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(fld) = db::get_subfolder_by_id(&conn, &drive_id, &folder_id).unwrap_or(None) else {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id)).into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            Some(&folder_id),
            user.id,
            &headers,
            &state.master_key,
        );
        let p_url = drive_target_url(&drive_id, fld.parent_id.as_deref());
        (d, r, locked, p_url)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if locked_anc.is_some() {
        return Redirect::to(&drive_target_url(&drive_id, Some(&folder_id))).into_response();
    }
    if !role.can_edit() {
        return Redirect::to(&append_query(&parent_url, "err", "forbidden")).into_response();
    }

    let deleted_parent = {
        let conn = state.db.lock().unwrap();
        db::delete_subfolder(&conn, &drive_id, &folder_id, user.id).unwrap_or(None)
    };
    match deleted_parent {
        Some(pid) => Redirect::to(&append_query(
            &drive_target_url(&drive_id, pid.as_deref()),
            "ok",
            "folder_deleted",
        ))
        .into_response(),
        None => Redirect::to(&append_query(&parent_url, "err", "folder_not_found")).into_response(),
    }
}

pub async fn drive_upload_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    mut multipart: Multipart,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        (d, r)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if !role.can_upload() {
        return Redirect::to(&format!("/drives/{}?err=forbidden", drive_id)).into_response();
    }

    let mut folder_id: Option<String> = None;
    let mut files_to_save: Vec<(String, Vec<u8>)> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "folder_id" {
            if let Ok(v) = field.text().await
                && !v.trim().is_empty()
            {
                folder_id = Some(v.trim().to_string());
            }
        } else if name == "file" || name == "files" {
            let fname = field.file_name().unwrap_or("upload.bin").to_string();
            if let Ok(bytes) = field.bytes().await
                && !bytes.is_empty()
            {
                files_to_save.push((fname, bytes.to_vec()));
            }
        }
    }

    let back_url = drive_target_url(&drive_id, folder_id.as_deref());
    {
        let conn = state.db.lock().unwrap();
        if let Some(ref fid) = folder_id
            && db::get_subfolder_by_id(&conn, &drive_id, fid)
                .unwrap_or(None)
                .is_none()
        {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id))
                .into_response();
        }
        if find_locked_ancestor_folder(
            &conn,
            &drive_id,
            folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        )
        .is_some()
        {
            return Redirect::to(&back_url).into_response();
        }
    }

    if files_to_save.is_empty() {
        return Redirect::to(&format!("{}?err=empty_file", back_url)).into_response();
    }

    // Enforce drive quota if configured
    if let Some(quota_bytes) = drive.quota_bytes {
        let incoming_total: i64 = files_to_save.iter().map(|(_, b)| b.len() as i64).sum();
        let used = {
            let conn = state.db.lock().unwrap();
            db::get_drive_used_bytes(&conn, &drive_id).unwrap_or(0)
        };
        if used + incoming_total > quota_bytes {
            return Redirect::to(&format!("{}?err=quota_exceeded", back_url)).into_response();
        }
    }

    let mut any_flagged = false;
    for (raw_filename, data) in files_to_save {
        // Support relative paths from webkitdirectory / folder drag-and-drop (e.g. "SubA/SubB/doc.pdf")
        let normalized_path = raw_filename.replace('\\', "/");
        let path_parts: Vec<&str> = normalized_path
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .collect();
        let (rel_dirs, filename) = if path_parts.len() > 1 {
            (&path_parts[..path_parts.len() - 1], path_parts[path_parts.len() - 1].to_string())
        } else {
            (&[][..], path_parts.first().copied().unwrap_or("upload.bin").to_string())
        };

        let Ok(security) = crypto::inspect_file_security(&filename, &data) else {
            return Redirect::to(&format!("{}?err=blocked_file", back_url)).into_response();
        };
        if !security.is_video && data.len() > state.max_upload_mb * 1024 * 1024 {
            return Redirect::to(&format!("{}?err=file_too_large", back_url)).into_response();
        }
        if security.is_quarantined || security.security_status == "SUSPICIOUS" {
            any_flagged = true;
        }
        let mime_type = security.mime_type.clone();
        let security_flags = security.summary();

        let target_folder_id: Option<String> = if rel_dirs.is_empty() {
            folder_id.clone()
        } else {
            let conn = state.db.lock().unwrap();
            db::ensure_subfolder_path(&conn, &drive_id, folder_id.as_deref(), rel_dirs, user.id)
                .unwrap_or_else(|_| folder_id.clone())
        };

        // Block overwriting a file that is currently checked out by another user
        {
            let conn = state.db.lock().unwrap();
            let locked_by_other: bool = conn
                .query_row(
                    "SELECT COUNT(*) FROM drive_files
                     WHERE drive_id = ?1 AND deleted_at IS NULL
                       AND ((?2 IS NULL AND folder_id IS NULL) OR folder_id = ?2)
                       AND LOWER(name) = LOWER(?3)
                       AND checked_out_by IS NOT NULL AND checked_out_by != ?4",
                    rusqlite::params![drive_id, target_folder_id.as_deref(), filename, user.id],
                    |r| Ok(r.get::<_, i64>(0)? > 0),
                )
                .unwrap_or(false);
            if locked_by_other {
                return Redirect::to(&format!("{}?err=file_checked_out", back_url)).into_response();
            }
        }

        let sha256_hash = crypto::sha256_hex(&data);
        let Ok((ciphertext, nonce_hex)) = crypto::encrypt_bytes(&data, &state.master_key) else {
            return Redirect::to(&format!("{}?err=encrypt_failed", back_url)).into_response();
        };

        let blob_name = if security.is_quarantined {
            format!("drv_{}.qenc", Uuid::new_v4())
        } else {
            format!("drv_{}.enc", Uuid::new_v4())
        };
        let blob_path = state.blob_dir.join(&blob_name);
        if fs::write(&blob_path, &ciphertext).is_err() {
            return Redirect::to(&format!("{}?err=disk_error", back_url)).into_response();
        }

        let new_file_id = crypto::generate_short_code(8);
        let new_version_id = Uuid::new_v4().to_string();
        let conn = state.db.lock().unwrap();
        if db::upload_drive_file_with_security(
            &conn,
            &drive_id,
            target_folder_id.as_deref(),
            &new_file_id,
            &new_version_id,
            &filename,
            &mime_type,
            data.len() as i64,
            &blob_name,
            &sha256_hash,
            &nonce_hex,
            security.is_quarantined,
            &security.security_status,
            &security_flags,
            user.id,
        )
        .is_err()
        {
            return Redirect::to(&format!("{}?err=db_error", back_url)).into_response();
        }
    }

    if any_flagged {
        Redirect::to(&format!("{}?ok=drive_uploaded_flagged", back_url)).into_response()
    } else {
        Redirect::to(&format!("{}?ok=drive_uploaded", back_url)).into_response()
    }
}

pub async fn drive_file_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, blob_info, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=file_not_found", drive_id)).into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, info, locked)
    };

    let back_url = drive_target_url(&drive_id, blob_info.folder_id.as_deref());
    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if let Some(locked_fld) = locked_anc {
        return Redirect::to(&drive_target_url(&drive_id, Some(&locked_fld.id))).into_response();
    }
    if !role.can_edit() {
        return Redirect::to(&append_query(&back_url, "err", "forbidden")).into_response();
    }

    let deleted_folder = {
        let conn = state.db.lock().unwrap();
        db::delete_drive_file(&conn, &drive_id, &file_id, user.id).unwrap_or(None)
    };
    match deleted_folder {
        Some(fid) => Redirect::to(&append_query(
            &drive_target_url(&drive_id, fid.as_deref()),
            "ok",
            "file_deleted",
        ))
        .into_response(),
        None => Redirect::to(&append_query(&back_url, "err", "file_not_found")).into_response(),
    }
}

fn detect_preview_kind(filename: &str, mime_type: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if mime_type == "application/pdf" || lower.ends_with(".pdf") {
        "pdf"
    } else if mime_type.starts_with("image/") {
        "image"
    } else if mime_type.starts_with("text/")
        || mime_type == "application/json"
        || mime_type == "application/xml"
        || [
            ".txt", ".csv", ".json", ".log", ".md", ".xml", ".yaml", ".yml", ".ini", ".conf",
            ".rs", ".py", ".sql", ".css", ".html",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        "text"
    } else {
        "binary"
    }
}

fn safe_inline_mime(mime_type: &str) -> &str {
    match mime_type {
        "application/pdf"
        | "image/png"
        | "image/jpeg"
        | "image/gif"
        | "image/webp"
        | "image/bmp"
        | "image/x-icon" => mime_type,
        _ => "text/plain; charset=utf-8",
    }
}

pub async fn drive_file_preview_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((drive_id, file_id)): Path<(String, String)>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let next_path = format!("/drives/{}/files/{}/preview", drive_id, file_id);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", next_path)).into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (drive, role, blob_info, locked_anc, breadcrumbs) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=file_not_found", drive_id)).into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        let bc = if let Some(ref fid) = info.folder_id {
            db::get_folder_ancestors(&conn, &drive_id, fid)
                .unwrap_or_default()
                .into_iter()
                .map(|a| db::DriveBreadcrumb {
                    id: a.id,
                    name: a.name,
                    previous_name: a.previous_name,
                    has_password: a.has_password,
                })
                .collect()
        } else {
            Vec::new()
        };
        (d, r, info, locked, bc)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return render_unlock_prompt(
            is_rtl,
            client_ip,
            user,
            drive,
            role.can_manage(),
            None,
            next_path,
            q,
        );
    }

    if let Some(locked_fld) = locked_anc {
        return render_unlock_prompt(
            is_rtl,
            client_ip,
            user,
            drive,
            role.can_manage(),
            Some(locked_fld),
            next_path,
            q,
        );
    }

    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_drive_file_preview(
            &conn,
            &drive_id,
            &blob_info.file_id,
            blob_info.version_num,
            &blob_info.name,
            user.id,
        );
    }

    let preview_kind = if blob_info.is_quarantined {
        "quarantined".to_string()
    } else {
        detect_preview_kind(&blob_info.name, &blob_info.mime_type).to_string()
    };
    const MAX_PREVIEW_BYTES: usize = 256 * 1024;
    let (preview_text, preview_truncated) = if preview_kind == "text" {
        let truncated = plaintext.len() > MAX_PREVIEW_BYTES;
        let slice = if truncated {
            &plaintext[..MAX_PREVIEW_BYTES]
        } else {
            &plaintext[..]
        };
        (String::from_utf8_lossy(slice).into_owned(), truncated)
    } else {
        (String::new(), false)
    };

    let size_display = format_bytes(blob_info.file_size_bytes);
    let can_download = !drive.preview_only || role != DriveRole::ReadOnly;
    let back_url = drive_target_url(&drive_id, blob_info.folder_id.as_deref());

    render_html(DrivePreviewTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        file: blob_info,
        size_display,
        preview_kind,
        preview_text,
        preview_truncated,
        can_download,
        breadcrumbs,
        back_url,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn drive_file_inline_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return (StatusCode::UNAUTHORIZED, "Authentication required").into_response();
    };

    let (drive, blob_info, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Drive not found").into_response();
        };
        if db::resolve_user_drive_role(&conn, &drive_id, &user)
            .unwrap_or(None)
            .is_none()
        {
            return (StatusCode::FORBIDDEN, "Access denied").into_response();
        }
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, info, locked)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) || locked_anc.is_some() {
        return (StatusCode::FORBIDDEN, "Drive or folder PIN locked").into_response();
    }

    if blob_info.is_quarantined {
        return (
            StatusCode::FORBIDDEN,
            "Inline rendering disabled for quarantined files",
        )
            .into_response();
    }

    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };

    let safe_name = blob_info.name.replace('"', "_");
    let inline_mime = safe_inline_mime(&blob_info.mime_type);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, inline_mime)
        .header(
            header::CONTENT_DISPOSITION,
            format!("inline; filename=\"{}\"", safe_name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}

pub async fn drive_file_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, blob_info, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Drive not found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return (StatusCode::FORBIDDEN, "Access denied").into_response();
        };
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, info, locked)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if let Some(locked_fld) = locked_anc {
        return Redirect::to(&drive_target_url(&drive_id, Some(&locked_fld.id))).into_response();
    }

    if drive.preview_only && role == DriveRole::ReadOnly {
        return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id)).into_response();
    }

    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_drive_file_download(
            &conn,
            &drive_id,
            &blob_info.file_id,
            blob_info.version_num,
            &blob_info.name,
            user.id,
        );
    }

    let safe_name = blob_info.name.replace('"', "_");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, blob_info.mime_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", safe_name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}

// ============================================================================
// Pure-Rust ZIP Builder (Stored method 0 + CRC32 + UTF-8 filenames)
// ============================================================================

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

pub fn build_zip_archive(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();
    let mut used_names = std::collections::HashSet::new();

    for (raw_name, data) in entries {
        let mut name = raw_name.replace('\\', "/").trim_start_matches('/').to_string();
        if name.is_empty() {
            name = "file.bin".to_string();
        }
        // Deduplicate identical names inside ZIP
        let mut unique_name = name.clone();
        let mut suffix = 2usize;
        while !used_names.insert(unique_name.to_lowercase()) {
            unique_name = format!("{}_{}", suffix, name);
            suffix += 1;
        }

        let name_bytes = unique_name.as_bytes();
        let crc = crc32_bytes(data);
        let size = data.len() as u32;
        let local_offset = out.len() as u32;

        // Local file header (30 bytes + filename)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes()); // signature
        out.extend_from_slice(&20u16.to_le_bytes());          // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes());      // flags: UTF-8 filename (bit 11)
        out.extend_from_slice(&0u16.to_le_bytes());           // compression: 0 (Stored)
        out.extend_from_slice(&0u16.to_le_bytes());           // mod time
        out.extend_from_slice(&0u16.to_le_bytes());           // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());           // compressed size
        out.extend_from_slice(&size.to_le_bytes());           // uncompressed size
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());           // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory entry (46 bytes + filename)
        central_dir.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());  // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes());  // version needed
        central_dir.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // Stored
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes());   // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes());   // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let entry_count = entries.len() as u16;
    out.extend_from_slice(&central_dir);

    // End of Central Directory record (22 bytes)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

fn stream_zip_entries(state: &AppState, zip_name: &str, entries: Vec<db::DriveZipEntry>) -> Response {
    let mut decrypted = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = state.blob_dir.join(&entry.stored_blob_name);
        if let Ok(ct) = fs::read(&path)
            && let Ok(pt) = crypto::decrypt_bytes(&ct, &entry.nonce_hex, &state.master_key)
        {
            decrypted.push((entry.rel_path, pt));
        }
    }
    let archive = build_zip_archive(&decrypted);
    let safe_name = zip_name.replace(['"', '/', '\\'], "_");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}.zip\"", safe_name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .body(axum::body::Body::from(archive))
        .unwrap()
}

pub async fn drive_zip_root_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
) -> Response {
    drive_zip_folder_inner(state, headers, drive_id, None).await
}

pub async fn drive_zip_folder_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    drive_zip_folder_inner(state, headers, drive_id, Some(folder_id)).await
}

async fn drive_zip_folder_inner(
    state: AppState,
    headers: HeaderMap,
    drive_id: String,
    folder_id: Option<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let (drive, role, zip_name, entries) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
            return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
        }
        if drive.preview_only && role == DriveRole::ReadOnly {
            return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id)).into_response();
        }
        if find_locked_ancestor_folder(&conn, &drive_id, folder_id.as_deref(), user.id, &headers, &state.master_key).is_some() {
            return Redirect::to(&drive_target_url(&drive_id, folder_id.as_deref())).into_response();
        }
        let zname = if let Some(ref fid) = folder_id {
            db::get_subfolder_by_id(&conn, &drive_id, fid)
                .ok()
                .flatten()
                .map(|f| f.name)
                .unwrap_or_else(|| drive.name.clone())
        } else {
            drive.name.clone()
        };
        let entries = db::collect_folder_zip_entries(&conn, &drive_id, folder_id.as_deref(), "")
            .unwrap_or_default();
        (drive, role, zname, entries)
    };
    let _ = (drive, role);
    stream_zip_entries(&state, &zip_name, entries)
}

pub async fn drive_zip_selected_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<ZipSelectedForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let file_ids: Vec<String> = form
        .file_ids
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if file_ids.is_empty() {
        return Redirect::to(&format!("/drives/{}?err=empty_file", drive_id)).into_response();
    }
    let (zip_name, entries) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
            return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
        }
        if drive.preview_only && role == DriveRole::ReadOnly {
            return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id)).into_response();
        }
        let entries = db::collect_selected_zip_entries(&conn, &drive_id, &file_ids).unwrap_or_default();
        (format!("{}_selected", drive.name), entries)
    };
    stream_zip_entries(&state, &zip_name, entries)
}

pub async fn drive_file_move_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
    Form(form): Form<MoveFileForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("{}?err=forbidden", redirect_to)).into_response();
    }
    let dest = if form.dest_folder_id.trim().is_empty() {
        None
    } else {
        Some(form.dest_folder_id.trim())
    };
    match db::move_drive_file(&conn, &drive_id, &file_id, dest, user.id) {
        Ok(true) => Redirect::to(&format!("{}?ok=file_moved", redirect_to)).into_response(),
        _ => Redirect::to(&format!("{}?err=file_not_found", redirect_to)).into_response(),
    }
}

pub async fn drive_file_checkout_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
    Form(form): Form<ReturnToForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_upload() {
        return Redirect::to(&format!("{}?err=forbidden", redirect_to)).into_response();
    }
    match db::checkout_drive_file(&conn, &drive_id, &file_id, user.id) {
        Ok(Ok(())) => Redirect::to(&format!("{}?ok=file_checked_out_ok", redirect_to)).into_response(),
        _ => Redirect::to(&format!("{}?err=file_checked_out", redirect_to)).into_response(),
    }
}

pub async fn drive_file_checkin_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
    Form(form): Form<ReturnToForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    let is_mgr = role.can_manage() || user.role == "admin";
    match db::checkin_drive_file(&conn, &drive_id, &file_id, user.id, is_mgr) {
        Ok(true) => Redirect::to(&format!("{}?ok=file_checked_in", redirect_to)).into_response(),
        _ => Redirect::to(&format!("{}?err=forbidden", redirect_to)).into_response(),
    }
}

pub async fn drive_file_versions_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((drive_id, file_id)): Path<(String, String)>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/files/{}/versions", drive_id, file_id))
            .into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let (drive, role, file_name, folder_id, versions) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some((fname, fid, vers)) = db::list_drive_file_versions(&conn, &drive_id, &file_id).unwrap_or(None) else {
            return Redirect::to(&format!("/drives/{}?err=file_not_found", drive_id)).into_response();
        };
        (drive, role, fname, fid, vers)
    };
    let back_url = drive_target_url(&drive_id, folder_id.as_deref());
    let can_download = !drive.preview_only || role != DriveRole::ReadOnly;
    render_html(DriveVersionsTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        file_id,
        file_name,
        back_url,
        can_edit: role.can_edit(),
        can_download,
        versions,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn drive_file_version_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id, version_num)): Path<(String, String, i64)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let blob_info = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if drive.preview_only && role == DriveRole::ReadOnly {
            return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id)).into_response();
        }
        let Some(info) = db::get_drive_file_version_for_download(&conn, &drive_id, &file_id, version_num).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Version not found").into_response();
        };
        info
    };
    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };
    let safe_name = format!("v{}_{}", blob_info.version_num, blob_info.name.replace('"', "_"));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, blob_info.mime_type)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", safe_name))
        .header("X-Content-Type-Options", "nosniff")
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}

pub async fn drive_file_version_rollback_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id, version_num)): Path<(String, String, i64)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("/drives/{}/files/{}/versions?err=forbidden", drive_id, file_id))
            .into_response();
    }
    match db::rollback_drive_file_version(&conn, &drive_id, &file_id, version_num, user.id) {
        Ok(true) => Redirect::to(&format!("/drives/{}/files/{}/versions?ok=version_restored", drive_id, file_id))
            .into_response(),
        _ => Redirect::to(&format!("/drives/{}/files/{}/versions?err=file_not_found", drive_id, file_id))
            .into_response(),
    }
}

pub async fn drive_trash_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(drive_id): Path<String>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/trash", drive_id)).into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let (drive, trash_folders, trash_files) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if !role.can_edit() {
            return Redirect::to(&format!("/drives/{}?err=forbidden", drive_id)).into_response();
        }
        let (tf, tfl) = db::list_drive_trash(&conn, &drive_id).unwrap_or_default();
        (drive, tf, tfl)
    };
    render_html(DriveTrashTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        trash_folders,
        trash_files,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn drive_file_restore_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/trash", drive_id)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("/drives/{}/trash?err=forbidden", drive_id)).into_response();
    }
    match db::restore_drive_file(&conn, &drive_id, &file_id, user.id) {
        Ok(true) => Redirect::to(&format!("/drives/{}/trash?ok=trash_restored", drive_id)).into_response(),
        _ => Redirect::to(&format!("/drives/{}/trash?err=file_not_found", drive_id)).into_response(),
    }
}

pub async fn drive_folder_restore_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/trash", drive_id)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("/drives/{}/trash?err=forbidden", drive_id)).into_response();
    }
    match db::restore_drive_folder(&conn, &drive_id, &folder_id, user.id) {
        Ok(true) => Redirect::to(&format!("/drives/{}/trash?ok=trash_restored", drive_id)).into_response(),
        _ => Redirect::to(&format!("/drives/{}/trash?err=folder_not_found", drive_id)).into_response(),
    }
}
