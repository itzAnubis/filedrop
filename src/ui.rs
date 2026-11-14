use crate::{
    api::{perform_download, DownloadRequest},
    auth::{extract_auth_user, extract_client_ip, is_rtl_request},
    crypto, db,
    state::{AppState, StaticAssets},
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use chrono::{Duration, Utc};
use rusqlite::Connection;
use serde::Deserialize;
use std::{fs, net::SocketAddr};
use uuid::Uuid;

#[derive(Deserialize, Default)]
pub struct DashboardQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct AuditQuery {
    pub action: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateUserForm {
    pub username: String,
    pub full_name: String,
    pub department: String,
    pub role: String,
    #[serde(default)]
    pub bound_ip: String,
    pub password: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    active_users: Vec<db::UserRecord>,
    inbox: Vec<db::TransferSummary>,
    sent: Vec<db::TransferSummary>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "drop_gate.html")]
struct DropGateTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    info: db::TransferGateInfo,
    is_sender: bool,
    recipients: Vec<db::RecipientActivity>,
    error: Option<String>,
    unavailable_reason: Option<String>,
}

#[derive(Template)]
#[template(path = "sent_row.html")]
struct SentRowTemplate {
    is_rtl: bool,
    item: db::TransferSummary,
}

#[derive(Template)]
#[template(path = "admin_audit.html")]
struct AdminAuditTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    chain_ok: bool,
    verified_count: usize,
    corrupt_id: i64,
    selected_action: String,
    logs: Vec<db::AuditLogEntry>,
}

#[derive(Template)]
#[template(path = "admin_users.html")]
struct AdminUsersTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    users: Vec<db::UserRecord>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "manual.html")]
struct ManualTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
}

pub fn render_html<T: Template>(tmpl: T) -> Response {
    match tmpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template error: {}", e),
        )
            .into_response(),
    }
}

fn translate_flash(code: Option<String>, is_rtl: bool) -> Option<String> {
    let raw = code?;
    if let Some(tid) = raw.strip_prefix("uploaded:") {
        return Some(if is_rtl {
            format!("تم تشفير الملف ورفعه بنجاح: /d/{}", tid)
        } else {
            format!("Uploaded drop /d/{}", tid)
        });
    }
    let msg = match raw.as_str() {
        "empty_file" => if is_rtl { "لا يمكن رفع ملف فارغ." } else { "Empty file cannot be uploaded." },
        "blocked_file" => if is_rtl { "تم حظر الملف بواسطة الفحص الأمني." } else { "File blocked by security inspection." },
        "encrypt_failed" => if is_rtl { "فشل تشفير الملف." } else { "Encryption failed." },
        "disk_error" => if is_rtl { "خطأ في الكتابة على القرص." } else { "Disk write error." },
        "db_error" => if is_rtl { "خطأ في قاعدة البيانات أثناء إنشاء الملف." } else { "Database error creating transfer." },
        "user_created" => if is_rtl { "تم إنشاء حساب المستخدم بنجاح." } else { "User created successfully." },
        "user_create_failed" => if is_rtl { "فشل إنشاء المستخدم (قد يكون اسم المستخدم مكرراً)." } else { "Failed to create user (duplicate username?)." },
        "pw_hash_failed" => if is_rtl { "فشل تشفير كلمة المرور." } else { "Password hashing failed." },
        "self_disable" => if is_rtl { "لا يمكنك تعطيل حسابك الحالي." } else { "Cannot deactivate your own account." },
        _ => return Some(raw),
    };
    Some(msg.to_string())
}

pub async fn serve_static(Path(path): Path<String>) -> Response {
    let clean_path = path.trim_start_matches('/');
    match StaticAssets::get(clean_path) {
        Some(content) => {
            let mime = if clean_path.ends_with(".css") {
                "text/css; charset=utf-8"
            } else if clean_path.ends_with(".js") {
                "application/javascript; charset=utf-8"
            } else {
                "application/octet-stream"
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .header(header::CACHE_CONTROL, "public, max-age=3600")
                .body(axum::body::Body::from(content.data.into_owned()))
                .unwrap()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn manual_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let current_user = extract_auth_user(&state, &headers);
    render_html(ManualTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user,
    })
}

pub async fn dashboard_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };

    let is_rtl = is_rtl_request(&headers);
    let conn = state.db.lock().unwrap();
    let active_users = db::list_active_users(&conn).unwrap_or_default();
    let inbox = db::list_recipient_inbox(&conn, user.id, &user.department).unwrap_or_default();
    let sent = db::list_sender_vault(&conn, user.id).unwrap_or_default();

    render_html(DashboardTemplate {
        is_rtl,
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        active_users,
        inbox,
        sent,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn ui_upload_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    mut multipart: Multipart,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let sender_ip = extract_client_ip(&headers, addr);

    let mut filename = String::new();
    let mut file_bytes: Vec<u8> = Vec::new();
    let mut visibility_mode = "specific_users".to_string();
    let mut target_department: Option<String> = None;
    let mut recipient_ids: Vec<i64> = Vec::new();
    let mut pin: Option<String> = None;
    let mut note: Option<String> = None;
    let mut max_downloads: Option<i64> = None;
    let mut expires_in_hours: i64 = 24;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" => {
                filename = field.file_name().unwrap_or("upload.bin").to_string();
                if let Ok(b) = field.bytes().await {
                    file_bytes = b.to_vec();
                }
            }
            "visibility_mode" => {
                if let Ok(v) = field.text().await {
                    visibility_mode = v;
                }
            }
            "target_department" => {
                if let Ok(v) = field.text().await {
                    if !v.trim().is_empty() {
                        target_department = Some(v.trim().to_string());
                    }
                }
            }
            "recipient_ids" => {
                if let Ok(v) = field.text().await {
                    for s in v.split(',') {
                        if let Ok(id) = s.trim().parse::<i64>() {
                            recipient_ids.push(id);
                        }
                    }
                }
            }
            "pin" => {
                if let Ok(v) = field.text().await {
                    if !v.trim().is_empty() {
                        pin = Some(v.trim().to_string());
                    }
                }
            }
            "note" => {
                if let Ok(v) = field.text().await {
                    if !v.trim().is_empty() {
                        note = Some(v.trim().to_string());
                    }
                }
            }
            "max_downloads" => {
                if let Ok(v) = field.text().await {
                    max_downloads = v.trim().parse::<i64>().ok().filter(|&n| n > 0);
                }
            }
            "expires_in_hours" => {
                if let Ok(v) = field.text().await {
                    if let Ok(h) = v.trim().parse::<i64>() {
                        expires_in_hours = h.clamp(1, 720);
                    }
                }
            }
            _ => {}
        }
    }

    if file_bytes.is_empty() {
        return Redirect::to("/?err=empty_file").into_response();
    }

    let mime_type = match crypto::inspect_file(&filename, &file_bytes) {
        Ok(m) => m,
        Err(reason) => {
            let conn = state.db.lock().unwrap();
            let _ = db::log_audit_event(
                &conn,
                "REJECTED",
                Some(user.id),
                &sender_ip,
                "BLOCKED_MALICIOUS",
                &format!("Rejected '{}': {}", filename, reason),
            );
            return Redirect::to("/?err=blocked_file").into_response();
        }
    };

    let sha256_hash = crypto::sha256_hex(&file_bytes);
    let Ok((ciphertext, nonce_hex)) = crypto::encrypt_bytes(&file_bytes, &state.master_key) else {
        return Redirect::to("/?err=encrypt_failed").into_response();
    };

    let pin_hash = match pin {
        Some(ref p) => crypto::hash_pin(p).ok(),
        None => None,
    };

    let transfer_id = Uuid::new_v4().simple().to_string();
    let stored_blob_name = format!("{}.enc", Uuid::new_v4());
    let blob_path = state.blob_dir.join(&stored_blob_name);

    if fs::write(&blob_path, &ciphertext).is_err() {
        return Redirect::to("/?err=disk_error").into_response();
    }

    let expires_at = (Utc::now() + Duration::hours(expires_in_hours))
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();

    let conn = state.db.lock().unwrap();
    let res = db::create_transfer(
        &conn,
        &db::NewTransfer {
            id: &transfer_id,
            sender_id: user.id,
            sender_ip: &sender_ip,
            original_filename: &filename,
            mime_type: &mime_type,
            file_size_bytes: file_bytes.len() as i64,
            stored_blob_name: &stored_blob_name,
            sha256_hash: &sha256_hash,
            nonce_hex: &nonce_hex,
            is_sanitized: false,
            visibility_mode: &visibility_mode,
            target_department: target_department.as_deref(),
            pin_hash: pin_hash.as_deref(),
            max_downloads,
            note: note.as_deref(),
            expires_at: &expires_at,
            recipient_user_ids: &recipient_ids,
        },
    );

    if res.is_err() {
        let _ = fs::remove_file(&blob_path);
        return Redirect::to("/?err=db_error").into_response();
    }

    Redirect::to(&format!("/?ok=uploaded:{}", transfer_id)).into_response()
}

fn check_gate_availability(
    conn: &Connection,
    info: &db::TransferGateInfo,
    user: &db::UserRecord,
    is_rtl: bool,
) -> Option<String> {
    if info.deleted_at.is_some() || info.revoked_at.is_some() {
        return Some(if is_rtl {
            "تم إلغاء هذا الملف أو حذفه.".to_string()
        } else {
            "This transfer has been revoked or deleted.".to_string()
        });
    }

    if user.id != info.sender_id {
        if info.archived_at.is_some() {
            return Some(if is_rtl {
                "انتهت صلاحية هذا الملف أو تم استنفاد عدد التنزيلات.".to_string()
            } else {
                "This transfer has expired or reached its download limit.".to_string()
            });
        }
        let allowed = match info.visibility_mode.as_str() {
            "link_only" => true,
            "department" => info.target_department.as_deref() == Some(user.department.as_str()),
            "specific_users" => db::is_explicit_recipient(conn, &info.id, user.id),
            _ => false,
        };
        if !allowed {
            return Some(if is_rtl {
                "ليس لديك صلاحية للوصول إلى هذا الملف.".to_string()
            } else {
                "You do not have permission to access this transfer.".to_string()
            });
        }
        if info.is_locked {
            return Some(if is_rtl {
                "تم قفل هذا الملف بسبب كثرة محاولات إدخال PIN الخاطئة.".to_string()
            } else {
                "Transfer locked due to too many failed PIN attempts.".to_string()
            });
        }
    }

    None
}

pub async fn drop_gate_page(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/d/{}", transfer_id)).into_response();
    };

    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();

    let Ok(Some(info)) = db::get_transfer_gate_info(&conn, &transfer_id) else {
        return (StatusCode::NOT_FOUND, "Transfer not found").into_response();
    };

    let unavailable_reason = check_gate_availability(&conn, &info, &user, is_rtl);
    let is_sender = user.id == info.sender_id;

    // Record first view timestamp if an authorized recipient opens the gate
    if !is_sender && unavailable_reason.is_none() {
        let _ = db::record_recipient_view(&conn, &transfer_id, user.id, &client_ip);
    }

    let recipients = if is_sender {
        db::list_transfer_recipients(&conn, &transfer_id).unwrap_or_default()
    } else {
        Vec::new()
    };

    render_html(DropGateTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        info,
        is_sender,
        recipients,
        error: None,
        unavailable_reason,
    })
}

pub async fn ui_download_transfer(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<DownloadRequest>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/d/{}", transfer_id)).into_response();
    };

    let actor_ip = extract_client_ip(&headers, addr);
    let is_rtl = is_rtl_request(&headers);

    let resp = perform_download(&state, &transfer_id, user.id, &actor_ip, form.pin);
    if resp.status() == StatusCode::OK {
        return resp;
    }

    let conn = state.db.lock().unwrap();
    if let Ok(Some(info)) = db::get_transfer_gate_info(&conn, &transfer_id) {
        let unavailable_reason = check_gate_availability(&conn, &info, &user, is_rtl);
        let is_sender = user.id == info.sender_id;
        let recipients = if is_sender {
            db::list_transfer_recipients(&conn, &transfer_id).unwrap_or_default()
        } else {
            Vec::new()
        };
        let err_msg = match resp.status() {
            StatusCode::UNAUTHORIZED => {
                if is_rtl { "رمز PIN غير صحيح." } else { "Invalid PIN." }
            }
            StatusCode::LOCKED => {
                if is_rtl { "تم قفل الملف لكثرة المحاولات الخاطئة." } else { "Transfer locked due to failed PIN attempts." }
            }
            _ => {
                if is_rtl { "تعذر تنزيل الملف." } else { "Unable to download transfer." }
            }
        };
        return render_html(DropGateTemplate {
            is_rtl,
            client_ip: actor_ip,
            current_user: Some(user),
            info,
            is_sender,
            recipients,
            error: Some(err_msg.to_string()),
            unavailable_reason,
        });
    }

    resp
}

pub async fn ui_revoke_transfer(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let actor_ip = extract_client_ip(&headers, addr);
    let is_rtl = is_rtl_request(&headers);

    let conn = state.db.lock().unwrap();
    if !db::revoke_transfer(&conn, &transfer_id, user.id, &actor_ip).unwrap_or(false) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let sent = db::list_sender_vault(&conn, user.id).unwrap_or_default();
    if let Some(item) = sent.into_iter().find(|t| t.id == transfer_id) {
        return render_html(SentRowTemplate { is_rtl, item });
    }
    StatusCode::OK.into_response()
}

pub async fn ui_soft_delete_transfer(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let actor_ip = extract_client_ip(&headers, addr);

    let conn = state.db.lock().unwrap();
    let is_owner = conn
        .query_row(
            "SELECT sender_id FROM transfers WHERE id = ?1 AND deleted_at IS NULL",
            rusqlite::params![transfer_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|sid| sid == user.id)
        .unwrap_or(false);

    if !is_owner {
        return StatusCode::FORBIDDEN.into_response();
    }

    let _ = db::soft_delete_transfer(&conn, &transfer_id, user.id, &actor_ip);
    Html("").into_response()
}

pub async fn admin_audit_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/audit").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return (StatusCode::FORBIDDEN, "Forbidden: Officer or Admin role required").into_response();
    }

    let selected_action = q.action.unwrap_or_default();
    let conn = state.db.lock().unwrap();
    let (chain_ok, verified_count, corrupt_id) = match db::verify_audit_chain(&conn) {
        Ok(Ok(count)) => (true, count, 0),
        Ok(Err(id)) => (false, 0, id),
        Err(_) => (false, 0, -1),
    };
    let mut logs = db::list_audit_logs(&conn, 250).unwrap_or_default();
    if !selected_action.is_empty() {
        logs.retain(|l| l.action == selected_action);
    }

    render_html(AdminAuditTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        chain_ok,
        verified_count,
        corrupt_id,
        selected_action,
        logs,
    })
}

pub async fn admin_users_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/users").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden: Admin role required").into_response();
    }

    let is_rtl = is_rtl_request(&headers);
    let conn = state.db.lock().unwrap();
    let users = db::list_users(&conn).unwrap_or_default();

    render_html(AdminUsersTemplate {
        is_rtl,
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        users,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn admin_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateUserForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let role = match form.role.as_str() {
        "admin" | "officer" | "user" => form.role.as_str(),
        _ => "user",
    };

    let Ok(pw_hash) = crypto::hash_pin(&form.password) else {
        return Redirect::to("/admin/users?err=pw_hash_failed").into_response();
    };

    let bound_ip = if form.bound_ip.trim().is_empty() {
        None
    } else {
        Some(form.bound_ip.trim())
    };

    let conn = state.db.lock().unwrap();
    match db::create_user(
        &conn,
        form.username.trim(),
        form.full_name.trim(),
        form.department.trim(),
        role,
        bound_ip,
        &pw_hash,
    ) {
        Ok(_) => Redirect::to("/admin/users?ok=user_created").into_response(),
        Err(_) => Redirect::to("/admin/users?err=user_create_failed").into_response(),
    }
}

pub async fn admin_toggle_user(
    State(state): State<AppState>,
    Path(target_id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    if user.id == target_id {
        return Redirect::to("/admin/users?err=self_disable").into_response();
    }

    let conn = state.db.lock().unwrap();
    if let Ok(Some(target)) = db::get_user_by_id(&conn, target_id) {
        let _ = db::set_user_active(&conn, target_id, !target.is_active);
    }
    Redirect::to("/admin/users").into_response()
}
