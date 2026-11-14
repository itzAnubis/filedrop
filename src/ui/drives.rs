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
}

#[derive(Deserialize)]
pub struct UnlockDriveForm {
    pub password: String,
}

#[derive(Deserialize)]
pub struct MkdirForm {
    pub name: String,
    #[serde(default)]
    pub parent_id: String,
}

pub struct DriveSummaryView {
    pub id: String,
    pub name: String,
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
    pub uploaded_by_name: String,
    pub updated_at: String,
}

#[derive(Template)]
#[template(path = "drives.html")]
struct DrivesListTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    drives: Vec<DriveSummaryView>,
    departments: Vec<String>,
    can_create: bool,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "drive_unlock.html")]
struct DriveUnlockTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    drive: db::SharedDriveRecord,
    can_manage: bool,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "drive_view.html")]
struct DriveViewTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    drive: db::SharedDriveRecord,
    user_role: String,
    can_upload: bool,
    can_mkdir: bool,
    can_edit: bool,
    can_manage: bool,
    current_folder_id: String,
    breadcrumbs: Vec<db::DriveBreadcrumb>,
    folders: Vec<db::DriveFolderRecord>,
    files: Vec<DriveFileView>,
    events: Vec<db::DriveEventRecord>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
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

fn drive_target_url(drive_id: &str, folder_id: Option<&str>) -> String {
    match folder_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(fid) => format!("/drives/{}/folder/{}", drive_id, fid),
        None => format!("/drives/{}", drive_id),
    }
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

    let (drives, departments) = {
        let conn = state.db.lock().unwrap();
        let list = db::list_accessible_drives(&conn, &user).unwrap_or_default();
        let depts = db::list_departments(&conn).unwrap_or_default();
        (list, depts)
    };

    let drive_views = drives
        .into_iter()
        .map(|d| DriveSummaryView {
            id: d.id,
            name: d.name,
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
        return render_html(DriveUnlockTemplate {
            is_rtl,
            client_ip,
            current_user: Some(user),
            drive,
            can_manage: role.can_manage(),
            flash_ok: translate_flash(q.ok, is_rtl),
            flash_err: translate_flash(q.err, is_rtl),
        });
    }

    let (breadcrumbs, folders, files, events) = {
        let conn = state.db.lock().unwrap();
        let (bc, flds, fls) = db::list_folder_contents(&conn, &drive_id, folder_id.as_deref())
            .unwrap_or_default();
        let evs = db::list_drive_events(&conn, &drive_id, 25).unwrap_or_default();
        (bc, flds, fls, evs)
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
            uploaded_by_name: f.uploaded_by_name,
            updated_at: f.updated_at,
        })
        .collect();

    render_html(DriveViewTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        user_role: role.as_str().to_string(),
        can_upload: role.can_upload(),
        can_mkdir: role.can_mkdir(),
        can_edit: role.can_edit(),
        can_manage: role.can_manage(),
        current_folder_id: folder_id.unwrap_or_default(),
        breadcrumbs,
        folders,
        files: file_views,
        events,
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
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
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
        return Redirect::to(&format!("/drives/{}?err=drive_locked", drive_id)).into_response();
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
        return Redirect::to(&format!("/drives/{}?err=invalid_drive_pw", drive_id)).into_response();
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
        .header(header::LOCATION, format!("/drives/{}", drive_id))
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
    if !role.can_mkdir() {
        return Redirect::to(&format!("{}?err=forbidden", back_url)).into_response();
    }

    let folder_id = crypto::generate_short_code(8);
    {
        let conn = state.db.lock().unwrap();
        if db::create_subfolder(
            &conn,
            &drive_id,
            &folder_id,
            parent_opt.as_deref(),
            &form.name,
            user.id,
        )
        .is_err()
        {
            return Redirect::to(&format!("{}?err=mkdir_failed", back_url)).into_response();
        }
    }

    Redirect::to(&format!("{}?ok=folder_created", back_url)).into_response()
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
            if let Ok(v) = field.text().await {
                if !v.trim().is_empty() {
                    folder_id = Some(v.trim().to_string());
                }
            }
        } else if name == "file" || name == "files" {
            let fname = field.file_name().unwrap_or("upload.bin").to_string();
            if let Ok(bytes) = field.bytes().await {
                if !bytes.is_empty() {
                    files_to_save.push((fname, bytes.to_vec()));
                }
            }
        }
    }

    let back_url = drive_target_url(&drive_id, folder_id.as_deref());
    if files_to_save.is_empty() {
        return Redirect::to(&format!("{}?err=empty_file", back_url)).into_response();
    }

    for (filename, data) in files_to_save {
        let Ok(mime_type) = crypto::inspect_file(&filename, &data) else {
            return Redirect::to(&format!("{}?err=blocked_file", back_url)).into_response();
        };
        let sha256_hash = crypto::sha256_hex(&data);
        let Ok((ciphertext, nonce_hex)) = crypto::encrypt_bytes(&data, &state.master_key) else {
            return Redirect::to(&format!("{}?err=encrypt_failed", back_url)).into_response();
        };

        let blob_name = format!("drv_{}.enc", Uuid::new_v4());
        let blob_path = state.blob_dir.join(&blob_name);
        if fs::write(&blob_path, &ciphertext).is_err() {
            return Redirect::to(&format!("{}?err=disk_error", back_url)).into_response();
        }

        let new_file_id = crypto::generate_short_code(8);
        let new_version_id = Uuid::new_v4().to_string();
        let conn = state.db.lock().unwrap();
        if db::upload_drive_file(
            &conn,
            &drive_id,
            folder_id.as_deref(),
            &new_file_id,
            &new_version_id,
            &filename,
            &mime_type,
            data.len() as i64,
            &blob_name,
            &sha256_hash,
            &nonce_hex,
            user.id,
        )
        .is_err()
        {
            return Redirect::to(&format!("{}?err=db_error", back_url)).into_response();
        }
    }

    Redirect::to(&format!("{}?ok=drive_uploaded", back_url)).into_response()
}

pub async fn drive_file_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, blob_info) = {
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
        (d, r, info)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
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
