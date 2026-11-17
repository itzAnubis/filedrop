pub mod admin;
pub mod drives;
pub mod programs;
pub mod transfers;

pub use admin::{
    admin_audit_page, admin_create_user, admin_stats_page, admin_toggle_user, admin_update_user,
    admin_users_page,
};
pub use drives::{
    create_drive_handler, drive_delete_handler, drive_file_delete_handler,
    drive_file_download_handler, drive_file_inline_handler, drive_file_preview_page,
    drive_folder_page, drive_lock_handler, drive_mkdir_handler, drive_rename_handler,
    drive_reset_lock_handler, drive_root_page, drive_unlock_handler, drive_upload_handler,
    drives_list_page, folder_delete_handler, folder_lock_handler, folder_rename_handler,
    folder_unlock_handler,
};
pub use programs::{
    programs_delete_handler, programs_download_handler, programs_folder_delete_handler,
    programs_mkdir_handler, programs_page, programs_upload_handler,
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
    if let Some(tid) = raw.strip_prefix("uploaded_quarantined:") {
        return Some(if is_rtl {
            format!("تم رفع الملف /d/{} ووضعه في الحجر الأمني المشفّر (ملف تنفيذي/مشبوه — لن يتم تشغيله على الخادم، وتم إخطار المرسل والمستلم).", tid)
        } else {
            format!("Uploaded /d/{} into ENCRYPTED QUARANTINE (executable/high-risk file — never executed on server; both sender and receiver are notified).", tid)
        });
    }
    if let Some(tid) = raw.strip_prefix("uploaded_suspicious:") {
        return Some(if is_rtl {
            format!("تم رفع الملف /d/{} مع تحذير أمني: تم رصد محتوى مشبوه وسيظهر التنبيه للمرسل والمستلم.", tid)
        } else {
            format!("Uploaded /d/{} with SECURITY WARNING: suspicious indicators were flagged for both sender and receiver.", tid)
        });
    }
    if let Some(rest) = raw.strip_prefix("uploaded_multi:") {
        let mut parts = rest.split(':');
        let total = parts.next().unwrap_or("0");
        let flagged = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
        return Some(if is_rtl {
            if flagged > 0 {
                format!("تم تشفير ورفع {} ملفات بنجاح — تنبيه: {} ملف/ملفات في الحجر الأمني أو تحتوي مؤشرات مشبوهة (تم إخطار المرسل والمستلم).", total, flagged)
            } else {
                format!("تم تشفير ورفع {} ملفات بنجاح.", total)
            }
        } else if flagged > 0 {
            format!("Encrypted and uploaded {} files — WARNING: {} file(s) quarantined or flagged as suspicious (both sender and receiver notified).", total, flagged)
        } else {
            format!("Encrypted and uploaded {} files successfully.", total)
        });
    }
    if let Some(tid) = raw.strip_prefix("uploaded:") {
        return Some(if is_rtl {
            format!("تم تشفير الملف ورفعه بنجاح: /d/{}", tid)
        } else {
            format!("Uploaded drop /d/{}", tid)
        });
    }
    let msg = match raw.as_str() {
        "empty_file" => if is_rtl { "لا يمكن رفع ملف فارغ." } else { "Empty file cannot be uploaded." },
        "file_too_large" => if is_rtl { "حجم الملف يتجاوز الحد الأقصى المسموح به (الفيديوهات فقط بدون حد للحجم)." } else { "File exceeds the maximum upload size (only videos have no size limit)." },
        "no_recipients" => if is_rtl { "يرجى اختيار مستلم واحد على الأقل." } else { "Please select at least one recipient." },
        "no_departments" => if is_rtl { "يرجى اختيار قسم واحد على الأقل." } else { "Please select at least one target department." },
        "blocked_file" => if is_rtl { "تم حظر الملف بواسطة الفحص الأمني." } else { "File blocked by security inspection." },
        "encrypt_failed" => if is_rtl { "فشل تشفير الملف." } else { "Encryption failed." },
        "disk_error" => if is_rtl { "خطأ في الكتابة على القرص." } else { "Disk write error." },
        "db_error" => if is_rtl { "خطأ في قاعدة البيانات أثناء إنشاء الملف." } else { "Database error creating transfer." },
        "user_created" => if is_rtl { "تم إنشاء حساب المستخدم بنجاح." } else { "User created successfully." },
        "user_create_failed" => if is_rtl { "فشل إنشاء المستخدم (قد يكون اسم المستخدم مكرراً)." } else { "Failed to create user (duplicate username?)." },
        "user_updated" => if is_rtl { "تم تحديث بيانات المستخدم بنجاح." } else { "User updated successfully." },
        "user_update_failed" => if is_rtl { "فشل تحديث بيانات المستخدم." } else { "Failed to update user." },
        "pw_hash_failed" => if is_rtl { "فشل تشفير كلمة المرور." } else { "Password hashing failed." },
        "self_disable" => if is_rtl { "لا يمكنك تعطيل حسابك الحالي." } else { "Cannot deactivate your own account." },
        "drive_created" => if is_rtl { "تم إنشاء المجلد المشترك بنجاح." } else { "Shared drive created successfully." },
        "drive_renamed" => if is_rtl { "تم تغيير اسم المجلد المشترك وحفظ الاسم السابق." } else { "Shared drive renamed (previous name preserved)." },
        "drive_deleted" => if is_rtl { "تم حذف المجلد المشترك بنجاح." } else { "Shared drive deleted successfully." },
        "drive_uploaded" => if is_rtl { "تم تشفير الملفات ورفعها إلى المجلد المشترك." } else { "Files encrypted and uploaded to shared drive." },
        "drive_uploaded_flagged" => if is_rtl { "تم تشفير الملفات ورفعها — تنبيه: بعض الملفات موضوعة في الحجر الأمني أو تحتوي على مؤشرات مشبوهة (تم إبلاغ الجميع)." } else { "Files encrypted and uploaded — WARNING: quarantined (.exe) or suspicious indicators were flagged and shown to all members." },
        "program_uploaded" => if is_rtl { "تم تشفير ورفع البرنامج إلى مكتبة البرامج بنجاح." } else { "Program encrypted and published to the Software Library." },
        "program_deleted" => if is_rtl { "تم حذف البرنامج من مكتبة البرامج." } else { "Program removed from the Software Library." },
        "program_not_found" => if is_rtl { "البرنامج غير موجود." } else { "Program not found." },
        "program_folder_created" => if is_rtl { "تم إنشاء مجلد البرامج بنجاح." } else { "Program folder created successfully." },
        "program_folder_deleted" => if is_rtl { "تم حذف مجلد البرامج ومحتوياته." } else { "Program folder and its contents deleted." },
        "folder_created" => if is_rtl { "تم إنشاء المجلد الفرعي بنجاح." } else { "Subfolder created successfully." },
        "folder_renamed" => if is_rtl { "تم تغيير اسم المجلد الفرعي وحفظ الاسم السابق." } else { "Subfolder renamed (previous name preserved)." },
        "folder_deleted" => if is_rtl { "تم حذف المجلد الفرعي ومحتوياته بنجاح." } else { "Subfolder and its contents deleted." },
        "file_deleted" => if is_rtl { "تم حذف الملف بنجاح." } else { "File deleted successfully." },
        "forbidden" => if is_rtl { "ليس لديك صلاحية تنفيذ هذا الإجراء." } else { "You do not have permission for this action." },
        "empty_drive_name" => if is_rtl { "اسم المجلد المشترك مطلوب." } else { "Shared drive name is required." },
        "drive_not_found" => if is_rtl { "المجلد المشترك غير موجود." } else { "Shared drive not found." },
        "folder_not_found" => if is_rtl { "المجلد الفرعي غير موجود." } else { "Subfolder not found." },
        "file_not_found" => if is_rtl { "الملف غير موجود." } else { "File not found." },
        "drive_locked" => if is_rtl { "تم قفل المجلد بسبب محاولات كلمة مرور خاطئة متكررة." } else { "Drive locked due to repeated invalid password attempts." },
        "drive_unlocked" => if is_rtl { "تم فك قفل المجلد بنجاح. يمكنك الآن إدخال كلمة المرور." } else { "Drive brute-force lock cleared. You may now unlock with password." },
        "invalid_drive_pw" => if is_rtl { "كلمة مرور المجلد غير صحيحة." } else { "Invalid drive password." },
        "invalid_folder_pw" => if is_rtl { "رمز PIN / كلمة مرور المجلد الفرعي غير صحيحة." } else { "Invalid subfolder PIN / password." },
        "weak_folder_pw" => if is_rtl { "رمز PIN للمجلد يجب أن لا يقل عن 4 أحرف أو أرقام." } else { "Folder PIN/password must be at least 4 characters." },
        "folder_locked" => if is_rtl { "تم قفل المجلد الفرعي بنجاح." } else { "Subfolder locked." },
        "rename_failed" => if is_rtl { "تعذر تغيير الاسم (تحقق من عدم وجود اسم مكرر)." } else { "Rename failed (duplicate or invalid name)." },
        "mkdir_failed" => if is_rtl { "تعذر إنشاء المجلد الفرعي." } else { "Failed to create subfolder." },
        "preview_only_drive" => if is_rtl { "هذا المجلد مضبوط على وضع المعاينة فقط للمستخدمين ذوي صلاحية القراءة." } else { "This drive is set to Preview-Only for read-only users." },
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
