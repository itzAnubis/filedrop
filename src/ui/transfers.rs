use super::{render_html, translate_flash, DashboardQuery};
use crate::{
    api::DownloadRequest,
    auth::{extract_auth_user, extract_client_ip, extract_client_mac, is_rtl_request},
    db,
    state::AppState,
    transfer_service::{
        execute_download, process_multipart_upload_many, DownloadError, UploadError,
    },
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use rusqlite::{params, Connection};
use std::net::SocketAddr;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    active_users: Vec<db::UserRecord>,
    departments: Vec<String>,
    inbox: Vec<db::TransferSummary>,
    sent: Vec<db::TransferSummary>,
    state_ver: i64,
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
    state_ver: i64,
    error: Option<String>,
    unavailable_reason: Option<String>,
}

#[derive(Template)]
#[template(path = "sent_row.html")]
struct SentRowTemplate {
    is_rtl: bool,
    item: db::TransferSummary,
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
    let client_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();
    if !headers.contains_key("HX-Request") {
        let client_mac = extract_client_mac(&headers, &client_ip);
        let _ = db::record_user_network_info(&conn, user.id, &client_ip, client_mac.as_deref());
    }
    let state_ver = db::get_transfers_state_version(&conn);
    if let Some(client_ver) = headers.get("X-State-Ver").and_then(|v| v.to_str().ok())
        && client_ver.trim().parse::<i64>().ok() == Some(state_ver)
    {
        return StatusCode::NO_CONTENT.into_response();
    }

    let user = db::get_user_by_id(&conn, user.id)
        .ok()
        .flatten()
        .unwrap_or(user);
    let active_users = db::list_active_users(&conn).unwrap_or_default();
    let departments = db::list_departments(&conn).unwrap_or_default();
    let inbox = db::list_recipient_inbox(&conn, user.id, &user.department).unwrap_or_default();
    let sent = db::list_sender_vault(&conn, user.id).unwrap_or_default();

    render_html(DashboardTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        active_users,
        departments,
        inbox,
        sent,
        state_ver,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn ui_upload_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    multipart: Multipart,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let sender_ip = extract_client_ip(&headers, addr);

    match process_multipart_upload_many(&state, user.id, &sender_ip, multipart).await {
        Ok(created_list) => {
            if created_list.len() == 1 {
                let created = &created_list[0];
                if created.is_quarantined {
                    Redirect::to(&format!("/?ok=uploaded_quarantined:{}", created.id))
                        .into_response()
                } else if created.security_status == "SUSPICIOUS" {
                    Redirect::to(&format!("/?ok=uploaded_suspicious:{}", created.id))
                        .into_response()
                } else {
                    Redirect::to(&format!("/?ok=uploaded:{}", created.id)).into_response()
                }
            } else {
                let flagged = created_list
                    .iter()
                    .filter(|c| c.is_quarantined || c.security_status == "SUSPICIOUS")
                    .count();
                Redirect::to(&format!("/?ok=uploaded_multi:{}:{}", created_list.len(), flagged))
                    .into_response()
            }
        }
        Err(UploadError::EmptyFile | UploadError::ReadFailed(_)) => {
            Redirect::to("/?err=empty_file").into_response()
        }
        Err(UploadError::FileTooLarge(_)) => Redirect::to("/?err=file_too_large").into_response(),
        Err(UploadError::NoRecipients) => Redirect::to("/?err=no_recipients").into_response(),
        Err(UploadError::NoDepartments) => Redirect::to("/?err=no_departments").into_response(),
        Err(UploadError::BlockedMalicious(_)) => Redirect::to("/?err=blocked_file").into_response(),
        Err(UploadError::EncryptFailed(_)) => Redirect::to("/?err=encrypt_failed").into_response(),
        Err(UploadError::DiskWriteFailed(_)) => Redirect::to("/?err=disk_error").into_response(),
        Err(UploadError::DbFailed(_)) => Redirect::to("/?err=db_error").into_response(),
    }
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

    if user.id != info.sender_id && user.role != "admin" {
        if info.archived_at.is_some() {
            return Some(if is_rtl {
                "انتهت صلاحية هذا الملف أو تم استنفاد عدد التنزيلات.".to_string()
            } else {
                "This transfer has expired or reached its download limit.".to_string()
            });
        }
        let allowed = match info.visibility_mode.as_str() {
            "link_only" => true,
            "department" => db::department_matches(info.target_department.as_deref(), &user.department),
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

    if !headers.contains_key("HX-Request")
        && let Ok(Some(info_preview)) = db::get_transfer_gate_info(&conn, &transfer_id)
    {
        let unavail = check_gate_availability(&conn, &info_preview, &user, is_rtl);
        if user.id != info_preview.sender_id && unavail.is_none() {
            let _ = db::record_recipient_view(&conn, &transfer_id, user.id, &client_ip);
        }
    }

    let state_ver = db::get_transfers_state_version(&conn);
    if let Some(client_ver) = headers.get("X-State-Ver").and_then(|v| v.to_str().ok())
        && client_ver.trim().parse::<i64>().ok() == Some(state_ver)
    {
        return StatusCode::NO_CONTENT.into_response();
    }

    let Ok(Some(info)) = db::get_transfer_gate_info(&conn, &transfer_id) else {
        return (StatusCode::NOT_FOUND, "Transfer not found").into_response();
    };

    let unavailable_reason = check_gate_availability(&conn, &info, &user, is_rtl);
    let is_sender = user.id == info.sender_id;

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
        state_ver,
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

    match execute_download(&state, &transfer_id, user.id, &actor_ip, form.pin) {
        Ok(resp) => resp,
        Err(err) => {
            let conn = state.db.lock().unwrap();
            let state_ver = db::get_transfers_state_version(&conn);
            let Ok(Some(info)) = db::get_transfer_gate_info(&conn, &transfer_id) else {
                return (StatusCode::NOT_FOUND, "Transfer not found").into_response();
            };
            let unavailable_reason = check_gate_availability(&conn, &info, &user, is_rtl);
            let is_sender = user.id == info.sender_id;
            let recipients = if is_sender {
                db::list_transfer_recipients(&conn, &transfer_id).unwrap_or_default()
            } else {
                Vec::new()
            };
            let err_msg = match err {
                DownloadError::InvalidPin => {
                    if is_rtl { "رمز PIN غير صحيح." } else { "Invalid PIN." }
                }
                DownloadError::Locked => {
                    if is_rtl { "تم قفل الملف لكثرة المحاولات الخاطئة." } else { "Transfer locked due to failed PIN attempts." }
                }
                _ => {
                    if is_rtl { "تعذر تنزيل الملف." } else { "Unable to download transfer." }
                }
            };
            render_html(DropGateTemplate {
                is_rtl,
                client_ip: actor_ip,
                current_user: Some(user),
                info,
                is_sender,
                recipients,
                state_ver,
                error: Some(err_msg.to_string()),
                unavailable_reason,
            })
        }
    }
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

pub async fn ui_archive_transfer(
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
    if !db::archive_transfer(&conn, &transfer_id, user.id, &actor_ip).unwrap_or(false) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let sent = db::list_sender_vault(&conn, user.id).unwrap_or_default();
    if let Some(item) = sent.into_iter().find(|t| t.id == transfer_id) {
        return render_html(SentRowTemplate { is_rtl, item });
    }
    StatusCode::OK.into_response()
}

pub async fn ui_restore_transfer(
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
    if !db::restore_transfer(&conn, &transfer_id, user.id, &actor_ip).unwrap_or(false) {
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
            params![transfer_id],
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
