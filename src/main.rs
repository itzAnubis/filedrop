mod crypto;
mod db;

use askama::Template;
use axum::{
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
    Form, Json, Router,
};
use chrono::{Duration, Utc};
use rust_embed::Embed;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration as StdDuration, Instant},
};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

#[derive(Embed)]
#[folder = "static/"]
struct StaticAssets;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    blob_dir: PathBuf,
    master_key: [u8; 32],
    login_failures: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize, Default)]
struct DownloadRequest {
    pin: Option<String>,
}

#[derive(Deserialize, Default)]
struct LoginQuery {
    next: Option<String>,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    next: String,
}

#[derive(Deserialize, Default)]
struct DashboardQuery {
    ok: Option<String>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct CreateUserForm {
    username: String,
    full_name: String,
    department: String,
    role: String,
    #[serde(default)]
    bound_ip: String,
    password: String,
}

// --- Askama Templates ---

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    error: Option<String>,
    next_url: String,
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

fn render_html<T: Template>(tmpl: T) -> Response {
    match tmpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template error: {}", e),
        )
            .into_response(),
    }
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let k = kv.next()?.trim();
        let v = kv.next()?.trim();
        if k == name {
            return Some(v.to_string());
        }
    }
    None
}

fn is_rtl_request(headers: &HeaderMap) -> bool {
    get_cookie(headers, "filedrop_lang").as_deref() != Some("en")
}

fn extract_client_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
            return first.to_string();
        }
    }
    addr.ip().to_string()
}

/// Extracts authenticated user from session cookie (or X-User-Id in unit tests).
fn extract_auth_user(state: &AppState, headers: &HeaderMap) -> Option<db::UserRecord> {
    let conn = state.db.lock().unwrap();

    if let Some(token) = get_cookie(headers, "filedrop_session") {
        let now = Utc::now().timestamp();
        if let Some(uid) = crypto::verify_session_token(&token, now, &state.master_key) {
            if let Ok(Some(user)) = db::get_user_by_id(&conn, uid) {
                if user.is_active {
                    return Some(user);
                }
            }
        }
    }

    #[cfg(test)]
    if let Some(uid) = headers
        .get("X-User-Id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
    {
        if let Ok(Some(user)) = db::get_user_by_id(&conn, uid) {
            if user.is_active {
                return Some(user);
            }
        }
    }

    None
}

fn extract_api_user_id(state: &AppState, headers: &HeaderMap) -> Result<i64, Response> {
    extract_auth_user(state, headers)
        .map(|u| u.id)
        .ok_or_else(|| json_error(StatusCode::UNAUTHORIZED, "Authentication required"))
}

fn build_router(state: AppState) -> Router {
    Router::new()
        // Static embedded assets & language toggle
        .route("/static/{*path}", get(serve_static))
        .route("/lang/{code}", get(switch_language))
        // Web UI routes
        .route("/", get(dashboard_page))
        .route("/manual", get(manual_page))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout_submit).get(logout_submit))
        .route("/upload", post(ui_upload_transfer))
        .route("/d/{id}", get(drop_gate_page))
        .route("/d/{id}/download", post(ui_download_transfer))
        .route("/d/{id}/revoke", post(ui_revoke_transfer))
        .route("/admin/audit", get(admin_audit_page))
        .route("/admin/users", get(admin_users_page).post(admin_create_user))
        .route("/admin/users/{id}/toggle", post(admin_toggle_user))
        // JSON API routes
        .route("/api/health", get(health_check))
        .route("/api/transfers", post(upload_transfer))
        .route("/api/inbox", get(get_inbox))
        .route("/api/sent", get(get_sent))
        .route("/api/transfers/{id}/download", post(download_transfer))
        .route("/api/transfers/{id}", delete(soft_delete_handler))
        // Allow uploads up to 250 MB
        .layer(RequestBodyLimitLayer::new(250 * 1024 * 1024))
        .with_state(state)
}

fn seed_default_users(conn: &Connection) {
    if db::count_users(conn).unwrap_or(0) > 0 {
        return;
    }
    let admin_hash = crypto::hash_pin("Admin@1234").expect("hash admin");
    let user_hash = crypto::hash_pin("FileDrop@123").expect("hash user");

    let _ = db::create_user(conn, "admin", "System Admin", "IT_Systems", "admin", None, &admin_hash);
    let _ = db::create_user(conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", None, &user_hash);
    let _ = db::create_user(conn, "youssef", "Youssef Ahmed", "Logistics", "user", None, &user_hash);
    println!("Seeded default accounts: admin / Admin@1234, ahmed / FileDrop@123, youssef / FileDrop@123");
}

#[tokio::main]
async fn main() {
    fs::create_dir_all("storage/blobs").expect("Failed to create storage/blobs directory");

    let conn = db::open_db("storage/filedrop.db").expect("Failed to initialize SQLite database");
    seed_default_users(&conn);

    let master_key = load_master_key();

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        blob_dir: PathBuf::from("storage/blobs"),
        master_key,
        login_failures: Arc::new(Mutex::new(HashMap::new())),
    };

    // Background Reaper: archives expired/exhausted transfers every 60 seconds
    let reaper_db = Arc::clone(&state.db);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(StdDuration::from_secs(60));
        loop {
            interval.tick().await;
            if let Ok(conn) = reaper_db.lock() {
                let _ = db::sync_archived_transfers(&conn);
            }
        }
    });

    let bind_str = std::env::var("FILEDROP_BIND").unwrap_or_else(|_| "0.0.0.0:8082".to_string());
    let addr: SocketAddr = bind_str
        .parse()
        .expect("FILEDROP_BIND must be a valid IP:PORT (e.g. 0.0.0.0:8082)");

    let app = build_router(state);
    println!("FileDrop Vault listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

fn load_master_key() -> [u8; 32] {
    if let Ok(hex_key) = std::env::var("FILEDROP_MASTER_KEY") {
        if let Ok(bytes) = hex::decode(hex_key.trim()) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return arr;
            }
        }
    }
    [0x5Au8; 32] // Default local dev key
}

// ============================================================================
// Static & Language Routes
// ============================================================================

async fn serve_static(Path(path): Path<String>) -> Response {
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

async fn switch_language(Path(code): Path<String>, headers: HeaderMap) -> Response {
    let lang = if code == "en" { "en" } else { "ar" };
    let redirect_to = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.starts_with('/'))
        .unwrap_or("/");

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .header(
            header::SET_COOKIE,
            format!("filedrop_lang={}; Path=/; Max-Age=31536000; SameSite=Lax", lang),
        )
        .body(axum::body::Body::empty())
        .unwrap()
}

// ============================================================================
// Auth Routes
// ============================================================================

async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<LoginQuery>,
) -> Response {
    if extract_auth_user(&state, &headers).is_some() {
        return Redirect::to("/").into_response();
    }
    render_html(LoginTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: None,
        error: None,
        next_url: q.next.unwrap_or_else(|| "/".to_string()),
    })
}

async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<LoginForm>,
) -> Response {
    let client_ip = extract_client_ip(&headers, addr);
    let is_rtl = is_rtl_request(&headers);
    let next_url = if form.next.starts_with('/') && !form.next.starts_with("//") {
        form.next.clone()
    } else {
        "/".to_string()
    };

    // Check IP brute-force rate limit (max 10 failures per 5 minutes)
    {
        let mut map = state.login_failures.lock().unwrap();
        if let Some((count, first_at)) = map.get(&client_ip) {
            if first_at.elapsed() < StdDuration::from_secs(300) && *count >= 10 {
                return render_html(LoginTemplate {
                    is_rtl,
                    client_ip,
                    current_user: None,
                    error: Some(if is_rtl {
                        "تم حظر محاولات الدخول مؤقتاً لكثرة المحاولات الخاطئة.".to_string()
                    } else {
                        "Too many failed login attempts. Try again in 5 minutes.".to_string()
                    }),
                    next_url,
                });
            }
            if first_at.elapsed() >= StdDuration::from_secs(300) {
                map.remove(&client_ip);
            }
        }
    }

    let user_opt = {
        let conn = state.db.lock().unwrap();
        db::get_user_by_username(&conn, form.username.trim()).unwrap_or(None)
    };

    let valid = match user_opt {
        Some(ref u) if u.is_active => {
            let ip_ok = match u.bound_ip {
                Some(ref expected_ip) if !expected_ip.is_empty() => expected_ip == &client_ip,
                _ => true,
            };
            ip_ok && crypto::verify_pin(&form.password, &u.password_hash)
        }
        _ => false,
    };

    if !valid {
        let mut map = state.login_failures.lock().unwrap();
        let entry = map.entry(client_ip.clone()).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= StdDuration::from_secs(300) {
            *entry = (1, Instant::now());
        } else {
            entry.0 += 1;
        }
        return render_html(LoginTemplate {
            is_rtl,
            client_ip,
            current_user: None,
            error: Some(if is_rtl {
                "اسم المستخدم أو كلمة المرور غير صحيحة (أو الجهاز غير مصرح له).".to_string()
            } else {
                "Invalid username, password, or unauthorized workstation IP.".to_string()
            }),
            next_url,
        });
    }

    let user = user_opt.unwrap();
    state.login_failures.lock().unwrap().remove(&client_ip);

    let exp = (Utc::now() + Duration::hours(12)).timestamp();
    let token = crypto::sign_session_token(user.id, exp, &state.master_key);

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, next_url)
        .header(
            header::SET_COOKIE,
            format!(
                "filedrop_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200",
                token
            ),
        )
        .body(axum::body::Body::empty())
        .unwrap()
}

async fn logout_submit() -> Response {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, "/login")
        .header(
            header::SET_COOKIE,
            "filedrop_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )
        .body(axum::body::Body::empty())
        .unwrap()
}

// ============================================================================
// Web UI Pages & Actions
// ============================================================================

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

async fn manual_page(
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

async fn dashboard_page(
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

async fn ui_upload_transfer(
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

async fn drop_gate_page(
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

    render_html(DropGateTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        info,
        is_sender,
        error: None,
        unavailable_reason,
    })
}

async fn ui_download_transfer(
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

    // Re-render gate with friendly error message on failure
    let conn = state.db.lock().unwrap();
    if let Ok(Some(info)) = db::get_transfer_gate_info(&conn, &transfer_id) {
        let unavailable_reason = check_gate_availability(&conn, &info, &user, is_rtl);
        let is_sender = user.id == info.sender_id;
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
            error: Some(err_msg.to_string()),
            unavailable_reason,
        });
    }

    resp
}

async fn ui_revoke_transfer(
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

async fn admin_audit_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/audit").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return (StatusCode::FORBIDDEN, "Forbidden: Officer or Admin role required").into_response();
    }

    let conn = state.db.lock().unwrap();
    let (chain_ok, verified_count, corrupt_id) = match db::verify_audit_chain(&conn) {
        Ok(Ok(count)) => (true, count, 0),
        Ok(Err(id)) => (false, 0, id),
        Err(_) => (false, 0, -1),
    };
    let logs = db::list_audit_logs(&conn, 200).unwrap_or_default();

    render_html(AdminAuditTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        chain_ok,
        verified_count,
        corrupt_id,
        logs,
    })
}

async fn admin_users_page(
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

async fn admin_create_user(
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

async fn admin_toggle_user(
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

// ============================================================================
// JSON API Endpoints
// ============================================================================

/// GET /api/health
async fn health_check(State(state): State<AppState>) -> Response {
    let conn = state.db.lock().unwrap();
    match db::verify_audit_chain(&conn) {
        Ok(Ok(count)) => Json(serde_json::json!({
            "status": "ok",
            "audit_chain_intact": true,
            "audit_events_verified": count
        }))
        .into_response(),
        Ok(Err(corrupt_id)) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("CRITICAL: Audit hash chain broken at log ID {}", corrupt_id),
        ),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// POST /api/transfers (multipart/form-data)
async fn upload_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    mut multipart: Multipart,
) -> Response {
    let sender_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let sender_ip = extract_client_ip(&headers, addr);

    let mut filename = String::new();
    let mut file_bytes: Vec<u8> = Vec::new();
    let mut visibility_mode = "specific_users".to_string();
    let mut target_department: Option<String> = None;
    let mut recipient_ids: Vec<i64> = Vec::new();
    let mut pin: Option<String> = None;
    let mut max_downloads: Option<i64> = None;
    let mut expires_in_hours: i64 = 24;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" => {
                filename = field.file_name().unwrap_or("upload.bin").to_string();
                match field.bytes().await {
                    Ok(b) => file_bytes = b.to_vec(),
                    Err(e) => {
                        return json_error(StatusCode::BAD_REQUEST, format!("Failed reading file: {}", e))
                    }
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
                    recipient_ids = v
                        .split(',')
                        .filter_map(|s| s.trim().parse::<i64>().ok())
                        .collect();
                }
            }
            "pin" => {
                if let Ok(v) = field.text().await {
                    if !v.trim().is_empty() {
                        pin = Some(v.trim().to_string());
                    }
                }
            }
            "max_downloads" => {
                if let Ok(v) = field.text().await {
                    max_downloads = v.trim().parse::<i64>().ok();
                }
            }
            "expires_in_hours" => {
                if let Ok(v) = field.text().await {
                    if let Ok(h) = v.trim().parse::<i64>() {
                        expires_in_hours = h.max(1);
                    }
                }
            }
            _ => {}
        }
    }

    if file_bytes.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "Missing 'file' field in multipart upload");
    }

    let mime_type = match crypto::inspect_file(&filename, &file_bytes) {
        Ok(m) => m,
        Err(reason) => {
            let conn = state.db.lock().unwrap();
            let _ = db::log_audit_event(
                &conn,
                "REJECTED",
                Some(sender_id),
                &sender_ip,
                "BLOCKED_MALICIOUS",
                &format!("Rejected '{}': {}", filename, reason),
            );
            return json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, reason);
        }
    };

    let sha256_hash = crypto::sha256_hex(&file_bytes);
    let (ciphertext, nonce_hex) = match crypto::encrypt_bytes(&file_bytes, &state.master_key) {
        Ok(res) => res,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let pin_hash = match pin {
        Some(ref p) => match crypto::hash_pin(p) {
            Ok(h) => Some(h),
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        },
        None => None,
    };

    let transfer_id = Uuid::new_v4().simple().to_string();
    let stored_blob_name = format!("{}.enc", Uuid::new_v4());
    let blob_path = state.blob_dir.join(&stored_blob_name);

    if let Err(e) = fs::write(&blob_path, &ciphertext) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("Disk write error: {}", e));
    }

    let expires_at = (Utc::now() + Duration::hours(expires_in_hours))
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();

    let conn = state.db.lock().unwrap();
    let insert_res = db::create_transfer(
        &conn,
        &db::NewTransfer {
            id: &transfer_id,
            sender_id,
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
            expires_at: &expires_at,
            recipient_user_ids: &recipient_ids,
        },
    );

    if let Err(e) = insert_res {
        let _ = fs::remove_file(&blob_path);
        return json_error(StatusCode::BAD_REQUEST, format!("Database error: {}", e));
    }

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": transfer_id,
            "original_filename": filename,
            "mime_type": mime_type,
            "sha256_hash": sha256_hash,
            "expires_at": expires_at
        })),
    )
        .into_response()
}

/// GET /api/inbox
async fn get_inbox(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let conn = state.db.lock().unwrap();
    let dept: Result<String, _> = conn.query_row(
        "SELECT department FROM users WHERE id = ?1 AND is_active = 1",
        params![user_id],
        |r| r.get(0),
    );

    let Ok(department) = dept else {
        return json_error(StatusCode::UNAUTHORIZED, "Active user not found");
    };

    match db::list_recipient_inbox(&conn, user_id, &department) {
        Ok(items) => Json(items).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// GET /api/sent
async fn get_sent(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let conn = state.db.lock().unwrap();
    match db::list_sender_vault(&conn, user_id) {
        Ok(items) => Json(items).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// POST /api/transfers/{id}/download
async fn download_transfer(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    body: Option<Json<DownloadRequest>>,
) -> Response {
    let actor_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let actor_ip = extract_client_ip(&headers, addr);
    let provided_pin = body.and_then(|b| b.0.pin);

    perform_download(&state, &transfer_id, actor_id, &actor_ip, provided_pin)
}

fn perform_download(
    state: &AppState,
    transfer_id: &str,
    actor_id: i64,
    actor_ip: &str,
    provided_pin: Option<String>,
) -> Response {
    let conn = state.db.lock().unwrap();
    let _ = db::sync_archived_transfers(&conn);

    let user_dept: Result<String, _> = conn.query_row(
        "SELECT department FROM users WHERE id = ?1 AND is_active = 1",
        params![actor_id],
        |r| r.get(0),
    );
    let Ok(actor_dept) = user_dept else {
        return json_error(StatusCode::UNAUTHORIZED, "Active user not found");
    };

    let row_res = conn.query_row(
        "SELECT sender_id, original_filename, mime_type, stored_blob_name, nonce_hex,
                visibility_mode, target_department, pin_hash, failed_pin_attempts, is_locked,
                archived_at, revoked_at, deleted_at
         FROM transfers WHERE id = ?1",
        params![transfer_id],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<String>>(12)?,
            ))
        },
    );

    let Ok((
        sender_id,
        original_filename,
        mime_type,
        stored_blob_name,
        nonce_hex,
        visibility_mode,
        target_department,
        pin_hash,
        failed_attempts,
        is_locked,
        archived_at,
        revoked_at,
        deleted_at,
    )) = row_res
    else {
        return json_error(StatusCode::NOT_FOUND, "Transfer not found");
    };

    if deleted_at.is_some() || revoked_at.is_some() {
        return json_error(StatusCode::GONE, "This transfer is no longer available");
    }

    let is_sender = actor_id == sender_id;

    if !is_sender {
        if archived_at.is_some() {
            return json_error(
                StatusCode::GONE,
                "This transfer has expired and is archived for the sender",
            );
        }

        let allowed = match visibility_mode.as_str() {
            "link_only" => true,
            "department" => target_department.as_deref() == Some(actor_dept.as_str()),
            "specific_users" => db::is_explicit_recipient(&conn, transfer_id, actor_id),
            _ => false,
        };

        if !allowed {
            return json_error(StatusCode::FORBIDDEN, "You do not have permission to view this transfer");
        }
    }

    if !is_sender {
        if is_locked == 1 {
            return json_error(StatusCode::LOCKED, "Transfer locked due to too many failed PIN attempts");
        }

        if let Some(ref expected_hash) = pin_hash {
            let candidate = provided_pin.as_deref().unwrap_or("");
            if !crypto::verify_pin(candidate, expected_hash) {
                let new_attempts = failed_attempts + 1;
                let lock_now = if new_attempts >= 5 { 1 } else { 0 };
                let _ = conn.execute(
                    "UPDATE transfers SET failed_pin_attempts = ?1, is_locked = ?2 WHERE id = ?3",
                    params![new_attempts, lock_now, transfer_id],
                );
                let action = if lock_now == 1 {
                    "LOCKED_BRUTE_FORCE"
                } else {
                    "DOWNLOAD_FAIL_PW"
                };
                let _ = db::log_audit_event(
                    &conn,
                    transfer_id,
                    Some(actor_id),
                    actor_ip,
                    action,
                    &format!("Invalid PIN attempt #{}", new_attempts),
                );
                return json_error(StatusCode::UNAUTHORIZED, "Invalid transfer PIN");
            }
        }
    }

    let blob_path = state.blob_dir.join(&stored_blob_name);
    let ciphertext = match fs::read(&blob_path) {
        Ok(bytes) => bytes,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encrypted blob missing from vault"),
    };

    let plaintext = match crypto::decrypt_bytes(&ciphertext, &nonce_hex, &state.master_key) {
        Ok(pt) => pt,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !is_sender {
        let _ = conn.execute(
            "UPDATE transfers SET download_count = download_count + 1 WHERE id = ?1",
            params![transfer_id],
        );
        let _ = conn.execute(
            "UPDATE transfer_recipients
             SET downloaded_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE transfer_id = ?1 AND user_id = ?2",
            params![transfer_id, actor_id],
        );
        let _ = db::sync_archived_transfers(&conn);
    }

    let _ = db::log_audit_event(
        &conn,
        transfer_id,
        Some(actor_id),
        actor_ip,
        "DOWNLOAD_OK",
        if is_sender {
            "Sender downloaded own vault copy"
        } else {
            "Recipient downloaded file"
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", original_filename),
        )
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}

/// DELETE /api/transfers/{id} (Soft-Delete Only)
async fn soft_delete_handler(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let actor_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let actor_ip = extract_client_ip(&headers, addr);

    let conn = state.db.lock().unwrap();
    let owner_check: Result<i64, _> = conn.query_row(
        "SELECT sender_id FROM transfers WHERE id = ?1 AND deleted_at IS NULL",
        params![transfer_id],
        |r| r.get(0),
    );

    match owner_check {
        Ok(sender_id) if sender_id == actor_id => {
            match db::soft_delete_transfer(&conn, &transfer_id, actor_id, &actor_ip) {
                Ok(true) => {
                    Json(serde_json::json!({ "status": "soft_deleted", "id": transfer_id })).into_response()
                }
                Ok(false) => json_error(StatusCode::NOT_FOUND, "Transfer already deleted"),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        Ok(_) => json_error(StatusCode::FORBIDDEN, "Only the sender can soft-delete this transfer"),
        Err(_) => json_error(StatusCode::NOT_FOUND, "Transfer not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn setup_test_app() -> (Router, PathBuf) {
        let temp_dir = std::env::temp_dir().join(format!("filedrop_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();

        let conn = db::open_db(":memory:").unwrap();
        let h1 = crypto::hash_pin("pass123").unwrap();
        db::create_user(&conn, "ahmed", "Ahmed", "IT_Systems", "officer", None, &h1).unwrap(); // id = 1
        db::create_user(&conn, "youssef", "Youssef", "Logistics", "user", None, &h1).unwrap(); // id = 2
        db::create_user(&conn, "intruder", "Other", "Finance", "user", None, &h1).unwrap(); // id = 3

        let state = AppState {
            db: Arc::new(Mutex::new(conn)),
            blob_dir: temp_dir.clone(),
            master_key: [0x11u8; 32],
            login_failures: Arc::new(Mutex::new(HashMap::new())),
        };
        (build_router(state), temp_dir)
    }

    #[tokio::test]
    async fn test_end_to_end_upload_pin_download_and_archive() {
        let (app, temp_dir) = setup_test_app();

        let boundary = "BOUNDARY123";
        let body_str = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"pin\"\r\n\r\n7788\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"max_downloads\"\r\n\r\n1\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"orders.txt\"\r\nContent-Type: text/plain\r\n\r\nTop secret unit movement\r\n\
             --{b}--\r\n",
            b = boundary
        );

        let upload_req = Request::builder()
            .method("POST")
            .uri("/api/transfers")
            .header("X-User-Id", "1")
            .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from(body_str))
            .unwrap();

        let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
        assert_eq!(upload_resp.status(), StatusCode::CREATED);

        let bytes = axum::body::to_bytes(upload_resp.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let transfer_id = created["id"].as_str().unwrap();

        let forbidden_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "3")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(forbidden_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        let wrong_pin_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"0000"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(wrong_pin_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let ok_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let downloaded = axum::body::to_bytes(ok_resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&downloaded[..], b"Top secret unit movement");

        let second_try = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(second_try).await.unwrap().status(), StatusCode::GONE);

        let sender_copy = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "1")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(sender_copy).await.unwrap().status(), StatusCode::OK);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_session_login_dashboard_and_audit_rbac() {
        let (app, temp_dir) = setup_test_app();

        // 1. Login as 'ahmed' (officer)
        let login_req = Request::builder()
            .method("POST")
            .uri("/login")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::from("username=ahmed&password=pass123&next=/"))
            .unwrap();
        let login_resp = app.clone().oneshot(login_req).await.unwrap();
        assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);

        let set_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        let session_kv = set_cookie.split(';').next().unwrap().to_string();

        // 2. Access dashboard with session cookie
        let dash_req = Request::builder()
            .method("GET")
            .uri("/")
            .header(header::COOKIE, &session_kv)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::empty())
            .unwrap();
        let dash_resp = app.clone().oneshot(dash_req).await.unwrap();
        assert_eq!(dash_resp.status(), StatusCode::OK);

        // 3. Officer can access /admin/audit, but NOT /admin/users
        let audit_req = Request::builder()
            .method("GET")
            .uri("/admin/audit")
            .header(header::COOKIE, &session_kv)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(audit_req).await.unwrap().status(), StatusCode::OK);

        let users_req = Request::builder()
            .method("GET")
            .uri("/admin/users")
            .header(header::COOKIE, &session_kv)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(users_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        let _ = fs::remove_dir_all(temp_dir);
    }
}
