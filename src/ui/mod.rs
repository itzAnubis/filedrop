pub mod admin;
pub mod transfers;

pub use admin::{
    admin_audit_page, admin_create_user, admin_stats_page, admin_toggle_user, admin_users_page,
};
pub use transfers::{
    dashboard_page, drop_gate_page, ui_archive_transfer, ui_download_transfer, ui_restore_transfer,
    ui_revoke_transfer, ui_soft_delete_transfer, ui_upload_transfer,
};

use crate::{
    auth::{extract_auth_user, extract_client_ip, is_rtl_request},
    db,
    state::{AppState, StaticAssets},
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use serde::Deserialize;
use std::net::SocketAddr;

#[derive(Deserialize, Default)]
pub struct DashboardQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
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

pub fn translate_flash(code: Option<String>, is_rtl: bool) -> Option<String> {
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
