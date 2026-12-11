pub mod admin;
pub mod drives;
pub mod programs;
pub mod transfers;

pub use admin::{
    account_password_page, account_password_submit, admin_audit_export_csv, admin_audit_page,
    admin_backup_db, admin_bulk_users, admin_create_user, admin_delete_department,
    admin_delete_user, admin_purge_blobs, admin_stats_page, admin_toggle_user, admin_update_user,
    admin_users_page,
};
pub use drives::{
    create_drive_handler, drive_delete_handler, drive_file_checkin_handler,
    drive_file_checkout_handler, drive_file_delete_handler, drive_file_download_handler,
    drive_file_inline_handler, drive_file_move_handler, drive_file_preview_page,
    drive_file_restore_handler, drive_file_version_download_handler,
    drive_file_version_rollback_handler, drive_file_versions_page, drive_folder_page,
    drive_folder_restore_handler, drive_lock_handler, drive_mkdir_handler, drive_rename_handler,
    drive_reset_lock_handler, drive_root_page, drive_trash_page, drive_unlock_handler,
    drive_upload_handler, drive_zip_folder_handler, drive_zip_root_handler,
    drive_zip_selected_handler, drives_list_page, folder_delete_handler, folder_lock_handler,
    folder_rename_handler, folder_unlock_handler,
};
pub use programs::{
    programs_delete_handler, programs_download_handler, programs_folder_delete_handler,
    programs_mkdir_handler, programs_page, programs_upload_handler,
};
pub use transfers::{
    dashboard_page, drop_gate_page, transfer_trash_page, ui_archive_transfer, ui_download_transfer,
    ui_reply_transfer, ui_restore_transfer, ui_revoke_transfer, ui_soft_delete_transfer,
    ui_undelete_transfer, ui_upload_transfer,
};

use crate::{
    auth::{extract_auth_user, extract_client_ip, is_rtl_request},
    db,
    state::{AppState, StaticAssets},
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use std::net::SocketAddr;

#[derive(Deserialize, Default)]
pub struct DashboardQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
    pub ipage: Option<i64>,
    pub spage: Option<i64>,
}

#[derive(Deserialize, Default)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Template)]
#[template(path = "search.html")]
struct SearchTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    query: String,
    drive_hits: Vec<db::GlobalDriveHit>,
    transfer_hits: Vec<db::TransferSummary>,
    program_hits: Vec<db::ProgramRecord>,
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
            format!(
                "تم رفع الملف /d/{} ووضعه في الحجر الأمني المشفّر (ملف تنفيذي/مشبوه — لن يتم تشغيله على الخادم، وتم إخطار المرسل والمستلم).",
                tid
            )
        } else {
            format!(
                "Uploaded /d/{} into ENCRYPTED QUARANTINE (executable/high-risk file — never executed on server; both sender and receiver are notified).",
                tid
            )
        });
    }
    if let Some(tid) = raw.strip_prefix("uploaded_suspicious:") {
        return Some(if is_rtl {
            format!(
                "تم رفع الملف /d/{} مع تحذير أمني: تم رصد محتوى مشبوه وسيظهر التنبيه للمرسل والمستلم.",
                tid
            )
        } else {
            format!(
                "Uploaded /d/{} with SECURITY WARNING: suspicious indicators were flagged for both sender and receiver.",
                tid
            )
        });
    }
    if let Some(rest) = raw.strip_prefix("uploaded_multi:") {
        let mut parts = rest.split(':');
        let total = parts.next().unwrap_or("0");
        let flagged = parts
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        return Some(if is_rtl {
            if flagged > 0 {
                format!(
                    "تم تشفير ورفع {} ملفات بنجاح — تنبيه: {} ملف/ملفات في الحجر الأمني أو تحتوي مؤشرات مشبوهة (تم إخطار المرسل والمستلم).",
                    total, flagged
                )
            } else {
                format!("تم تشفير ورفع {} ملفات بنجاح.", total)
            }
        } else if flagged > 0 {
            format!(
                "Encrypted and uploaded {} files — WARNING: {} file(s) quarantined or flagged as suspicious (both sender and receiver notified).",
                total, flagged
            )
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
    if let Some(tid) = raw.strip_prefix("reply_sent:") {
        return Some(if is_rtl {
            format!("تم إرسال الرد بالملف وإضافته إلى السلسلة بنجاح: /d/{}", tid)
        } else {
            format!("Reply file encrypted and added to the thread: /d/{}", tid)
        });
    }
    if let Some(rest) = raw.strip_prefix("blobs_purged:") {
        let mut parts = rest.split(':');
        let count = parts.next().unwrap_or("0");
        let bytes = parts
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let size_str = db::transfers::format_size(bytes, is_rtl);
        return Some(if is_rtl {
            format!(
                "تم تنظيف {} ملف مشفّر من القرص وتحرير {} (سجلات التدقيق محفوظة).",
                count, size_str
            )
        } else {
            format!(
                "Purged {} old encrypted blob(s) from disk and freed {} (audit logs preserved).",
                count, size_str
            )
        });
    }
    if let Some(count) = raw.strip_prefix("bulk_enabled:") {
        return Some(if is_rtl {
            format!("تم تفعيل {} حساب بنجاح.", count)
        } else {
            format!("Enabled {} user account(s).", count)
        });
    }
    if let Some(count) = raw.strip_prefix("bulk_disabled:") {
        return Some(if is_rtl {
            format!("تم تعطيل {} حساب بنجاح.", count)
        } else {
            format!("Disabled {} user account(s).", count)
        });
    }
    if let Some(rest) = raw.strip_prefix("dept_deleted:") {
        let mut parts = rest.split(':');
        let del_u = parts.next().unwrap_or("0");
        let upd_u = parts.next().unwrap_or("0");
        return Some(if is_rtl {
            format!(
                "تم حذف القسم بنجاح (تم حذف {} مستخدم وتحديث {} مستخدم متعددي الأقسام).",
                del_u, upd_u
            )
        } else {
            format!(
                "Department deleted ({} user(s) deleted, {} multi-department user(s) updated).",
                del_u, upd_u
            )
        });
    }
    let msg = match raw.as_str() {
        "empty_file" => {
            if is_rtl {
                "لا يمكن رفع ملف فارغ."
            } else {
                "Empty file cannot be uploaded."
            }
        }
        "file_too_large" => {
            if is_rtl {
                "حجم الملف يتجاوز الحد الأقصى المسموح به (الفيديوهات فقط بدون حد للحجم)."
            } else {
                "File exceeds the maximum upload size (only videos have no size limit)."
            }
        }
        "no_recipients" => {
            if is_rtl {
                "يرجى اختيار مستلم واحد على الأقل."
            } else {
                "Please select at least one recipient."
            }
        }
        "no_departments" => {
            if is_rtl {
                "يرجى اختيار قسم واحد على الأقل."
            } else {
                "Please select at least one target department."
            }
        }
        "blocked_file" => {
            if is_rtl {
                "تم حظر الملف بواسطة الفحص الأمني."
            } else {
                "File blocked by security inspection."
            }
        }
        "encrypt_failed" => {
            if is_rtl {
                "فشل تشفير الملف."
            } else {
                "Encryption failed."
            }
        }
        "disk_error" => {
            if is_rtl {
                "خطأ في الكتابة على القرص."
            } else {
                "Disk write error."
            }
        }
        "db_error" => {
            if is_rtl {
                "خطأ في قاعدة البيانات أثناء إنشاء الملف."
            } else {
                "Database error creating transfer."
            }
        }
        "user_created" => {
            if is_rtl {
                "تم إنشاء حساب المستخدم بنجاح."
            } else {
                "User created successfully."
            }
        }
        "user_create_failed" => {
            if is_rtl {
                "فشل إنشاء المستخدم (قد يكون اسم المستخدم مكرراً)."
            } else {
                "Failed to create user (duplicate username?)."
            }
        }
        "user_updated" => {
            if is_rtl {
                "تم تحديث بيانات المستخدم بنجاح."
            } else {
                "User updated successfully."
            }
        }
        "user_update_failed" => {
            if is_rtl {
                "فشل تحديث بيانات المستخدم."
            } else {
                "Failed to update user."
            }
        }
        "pw_hash_failed" => {
            if is_rtl {
                "فشل تشفير كلمة المرور."
            } else {
                "Password hashing failed."
            }
        }
        "self_disable" => {
            if is_rtl {
                "لا يمكنك تعطيل حسابك الحالي."
            } else {
                "Cannot deactivate your own account."
            }
        }
        "drive_created" => {
            if is_rtl {
                "تم إنشاء المجلد المشترك بنجاح."
            } else {
                "Shared drive created successfully."
            }
        }
        "drive_renamed" => {
            if is_rtl {
                "تم تغيير اسم المجلد المشترك وحفظ الاسم السابق."
            } else {
                "Shared drive renamed (previous name preserved)."
            }
        }
        "drive_deleted" => {
            if is_rtl {
                "تم حذف المجلد المشترك بنجاح."
            } else {
                "Shared drive deleted successfully."
            }
        }
        "drive_uploaded" => {
            if is_rtl {
                "تم تشفير الملفات ورفعها إلى المجلد المشترك."
            } else {
                "Files encrypted and uploaded to shared drive."
            }
        }
        "drive_uploaded_flagged" => {
            if is_rtl {
                "تم تشفير الملفات ورفعها — تنبيه: بعض الملفات موضوعة في الحجر الأمني أو تحتوي على مؤشرات مشبوهة (تم إبلاغ الجميع)."
            } else {
                "Files encrypted and uploaded — WARNING: quarantined (.exe) or suspicious indicators were flagged and shown to all members."
            }
        }
        "program_uploaded" => {
            if is_rtl {
                "تم تشفير ورفع البرنامج إلى مكتبة البرامج بنجاح."
            } else {
                "Program encrypted and published to the Software Library."
            }
        }
        "program_deleted" => {
            if is_rtl {
                "تم حذف البرنامج من مكتبة البرامج."
            } else {
                "Program removed from the Software Library."
            }
        }
        "program_not_found" => {
            if is_rtl {
                "البرنامج غير موجود."
            } else {
                "Program not found."
            }
        }
        "program_folder_created" => {
            if is_rtl {
                "تم إنشاء مجلد البرامج بنجاح."
            } else {
                "Program folder created successfully."
            }
        }
        "program_folder_deleted" => {
            if is_rtl {
                "تم حذف مجلد البرامج ومحتوياته."
            } else {
                "Program folder and its contents deleted."
            }
        }
        "folder_created" => {
            if is_rtl {
                "تم إنشاء المجلد الفرعي بنجاح."
            } else {
                "Subfolder created successfully."
            }
        }
        "folder_renamed" => {
            if is_rtl {
                "تم تغيير اسم المجلد الفرعي وحفظ الاسم السابق."
            } else {
                "Subfolder renamed (previous name preserved)."
            }
        }
        "folder_deleted" => {
            if is_rtl {
                "تم حذف المجلد الفرعي ومحتوياته بنجاح."
            } else {
                "Subfolder and its contents deleted."
            }
        }
        "file_deleted" => {
            if is_rtl {
                "تم حذف الملف بنجاح."
            } else {
                "File deleted successfully."
            }
        }
        "forbidden" => {
            if is_rtl {
                "ليس لديك صلاحية تنفيذ هذا الإجراء."
            } else {
                "You do not have permission for this action."
            }
        }
        "empty_drive_name" => {
            if is_rtl {
                "اسم المجلد المشترك مطلوب."
            } else {
                "Shared drive name is required."
            }
        }
        "drive_not_found" => {
            if is_rtl {
                "المجلد المشترك غير موجود."
            } else {
                "Shared drive not found."
            }
        }
        "folder_not_found" => {
            if is_rtl {
                "المجلد الفرعي غير موجود."
            } else {
                "Subfolder not found."
            }
        }
        "file_not_found" => {
            if is_rtl {
                "الملف غير موجود."
            } else {
                "File not found."
            }
        }
        "drive_locked" => {
            if is_rtl {
                "تم قفل المجلد بسبب محاولات كلمة مرور خاطئة متكررة."
            } else {
                "Drive locked due to repeated invalid password attempts."
            }
        }
        "drive_unlocked" => {
            if is_rtl {
                "تم فك قفل المجلد بنجاح. يمكنك الآن إدخال كلمة المرور."
            } else {
                "Drive brute-force lock cleared. You may now unlock with password."
            }
        }
        "invalid_drive_pw" => {
            if is_rtl {
                "كلمة مرور المجلد غير صحيحة."
            } else {
                "Invalid drive password."
            }
        }
        "invalid_folder_pw" => {
            if is_rtl {
                "رمز PIN / كلمة مرور المجلد الفرعي غير صحيحة."
            } else {
                "Invalid subfolder PIN / password."
            }
        }
        "weak_folder_pw" => {
            if is_rtl {
                "رمز PIN للمجلد يجب أن لا يقل عن 4 أحرف أو أرقام."
            } else {
                "Folder PIN/password must be at least 4 characters."
            }
        }
        "folder_locked" => {
            if is_rtl {
                "تم قفل المجلد الفرعي بنجاح."
            } else {
                "Subfolder locked."
            }
        }
        "rename_failed" => {
            if is_rtl {
                "تعذر تغيير الاسم (تحقق من عدم وجود اسم مكرر)."
            } else {
                "Rename failed (duplicate or invalid name)."
            }
        }
        "mkdir_failed" => {
            if is_rtl {
                "تعذر إنشاء المجلد الفرعي."
            } else {
                "Failed to create subfolder."
            }
        }
        "preview_only_drive" => {
            if is_rtl {
                "هذا المجلد مضبوط على وضع المعاينة فقط للمستخدمين ذوي صلاحية القراءة."
            } else {
                "This drive is set to Preview-Only for read-only users."
            }
        }
        "bulk_none" => {
            if is_rtl {
                "لم يتم تحديد أي حسابات صالحة لتنفيذ الإجراء."
            } else {
                "No valid user accounts selected for bulk action."
            }
        }
        "reply_forbidden" => {
            if is_rtl {
                "ليس لديك صلاحية الرد على هذا الملف."
            } else {
                "You do not have permission to reply to this transfer."
            }
        }
        "user_deleted" => {
            if is_rtl {
                "تم حذف المستخدم بنجاح (سجلات التدقيق محفوظة)."
            } else {
                "User deleted successfully (audit logs preserved)."
            }
        }
        "user_delete_failed" => {
            if is_rtl {
                "فشل حذف المستخدم."
            } else {
                "Failed to delete user."
            }
        }
        "self_delete" => {
            if is_rtl {
                "لا يمكنك حذف حسابك الحالي."
            } else {
                "Cannot delete your own account."
            }
        }
        "last_admin" => {
            if is_rtl {
                "لا يمكن حذف آخر حساب مدير نظام نشط."
            } else {
                "Cannot delete the last active admin account."
            }
        }
        "dept_delete_failed" => {
            if is_rtl {
                "تعذر حذف القسم."
            } else {
                "Failed to delete department."
            }
        }
        "pw_changed" => {
            if is_rtl {
                "تم تغيير كلمة المرور بنجاح."
            } else {
                "Password updated successfully."
            }
        }
        "wrong_current_pw" => {
            if is_rtl {
                "كلمة المرور الحالية غير صحيحة."
            } else {
                "Current password is incorrect."
            }
        }
        "weak_pw" => {
            if is_rtl {
                "كلمة المرور الجديدة يجب أن لا تقل عن 6 أحرف."
            } else {
                "New password must be at least 6 characters."
            }
        }
        "pw_mismatch" => {
            if is_rtl {
                "تأكيد كلمة المرور غير متطابق."
            } else {
                "New password confirmation does not match."
            }
        }
        "file_moved" => {
            if is_rtl {
                "تم نقل الملف إلى المجلد بنجاح."
            } else {
                "File moved successfully."
            }
        }
        "file_checked_out_ok" => {
            if is_rtl {
                "تم حجز الملف للتعديل بنجاح."
            } else {
                "File checked out for editing."
            }
        }
        "file_checked_out" => {
            if is_rtl {
                "هذا الملف محجوز حالياً للتعديل بواسطة مستخدم آخر."
            } else {
                "This file is currently checked out for editing by another user."
            }
        }
        "file_checked_in" => {
            if is_rtl {
                "تم إنهاء التعديل وإتاحة الملف للجميع."
            } else {
                "File checked in (unlocked)."
            }
        }
        "version_restored" => {
            if is_rtl {
                "تمت استعادة الإصدار بنجاح."
            } else {
                "File version restored successfully."
            }
        }
        "trash_restored" => {
            if is_rtl {
                "تمت الاستعادة من سلة المحذوفات بنجاح."
            } else {
                "Restored from Recycle Bin successfully."
            }
        }
        "trash_restore_failed" => {
            if is_rtl {
                "تعذر استعادة الملف من سلة المحذوفات."
            } else {
                "Could not restore the transfer from the recycle bin."
            }
        }
        "quota_exceeded" => {
            if is_rtl {
                "تم تجاوز حصة التخزين المسموحة لهذا المجلد المشترك."
            } else {
                "Shared drive storage quota exceeded."
            }
        }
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
            let cache_control = if cfg!(debug_assertions) {
                "no-cache, no-store, must-revalidate"
            } else {
                "public, max-age=3600"
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .header(header::CACHE_CONTROL, cache_control)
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

pub async fn search_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(sq): Query<SearchQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/search").into_response();
    };

    let query = sq.q.unwrap_or_default().trim().to_string();
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (drive_hits, transfer_hits, program_hits) = if query.is_empty() {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let term = query.to_lowercase();
        let conn = state.db.lock().unwrap();
        let d_hits =
            db::search_accessible_drive_files(&conn, &user, &query, 40).unwrap_or_default();

        let mut seen = std::collections::HashSet::new();
        let mut t_hits = Vec::new();
        for item in db::list_recipient_inbox(&conn, user.id, &user.department)
            .unwrap_or_default()
            .into_iter()
            .chain(db::list_sender_vault(&conn, user.id).unwrap_or_default())
        {
            if (item.original_filename.to_lowercase().contains(&term)
                || item.id.to_lowercase().contains(&term)
                || item.mime_type.to_lowercase().contains(&term))
                && seen.insert(item.id.clone())
            {
                t_hits.push(item);
            }
        }

        let p_hits =
            db::list_programs_filtered(&conn, None, Some(&query), "newest").unwrap_or_default();
        (d_hits, t_hits, p_hits)
    };

    render_html(SearchTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        query,
        drive_hits,
        transfer_hits,
        program_hits,
    })
}
