use super::{DashboardQuery, render_html, translate_flash};
use crate::{
    api::DownloadRequest,
    auth::{extract_auth_user, extract_client_ip, extract_client_mac, is_rtl_request},
    db,
    state::AppState,
    transfer_service::{
        DownloadError, ReplyThreadTarget, UploadError, execute_download,
        process_multipart_upload_many, process_multipart_upload_reply,
    },
};
use askama::Template;
use axum::{
    Form,
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use chrono::Utc;
use rusqlite::{Connection, params};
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
    inbox_page: i64,
    sent_page: i64,
    inbox_has_next: bool,
    sent_has_next: bool,
    state_ver: i64,
    max_upload_mb: usize,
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
    can_reply: bool,
    recipients: Vec<db::RecipientActivity>,
    thread_items: Vec<db::ThreadTransferItem>,
    state_ver: i64,
    max_upload_mb: usize,
    error: Option<String>,
    unavailable_reason: Option<String>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "transfer_trash.html")]
struct TrashTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    items: Vec<db::TrashTransferItem>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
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

    const PAGE_SIZE: i64 = 40;
    let inbox_page = q.ipage.unwrap_or(1).max(1);
    let sent_page = q.spage.unwrap_or(1).max(1);
    let inbox = db::list_recipient_inbox_page(
        &conn,
        user.id,
        &user.department,
        PAGE_SIZE,
        (inbox_page - 1).saturating_mul(PAGE_SIZE),
    )
    .unwrap_or_default();
    let sent = db::list_sender_vault_page(
        &conn,
        user.id,
        PAGE_SIZE,
        (sent_page - 1).saturating_mul(PAGE_SIZE),
    )
    .unwrap_or_default();
    let inbox_has_next = inbox.len() as i64 == PAGE_SIZE;
    let sent_has_next = sent.len() as i64 == PAGE_SIZE;

    render_html(DashboardTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        active_users,
        departments,
        inbox,
        sent,
        inbox_page,
        sent_page,
        inbox_has_next,
        sent_has_next,
        state_ver,
        max_upload_mb: state.max_upload_mb,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn transfer_trash_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/trash").into_response();
    };

    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();
    let items = db::list_deleted_transfers(&conn, user.id).unwrap_or_default();

    render_html(TrashTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        items,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn ui_undelete_transfer(
    State(state): State<AppState>,
    Path(transfer_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let actor_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();

    match db::restore_deleted_transfer(&conn, &transfer_id, user.id, &actor_ip) {
        Ok(true) => Redirect::to("/trash?ok=trash_restored").into_response(),
        Ok(false) => Redirect::to("/trash?err=trash_restore_failed").into_response(),
        Err(_) => Redirect::to("/trash?err=db_error").into_response(),
    }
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
                Redirect::to(&format!(
                    "/?ok=uploaded_multi:{}:{}",
                    created_list.len(),
                    flagged
                ))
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
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        if info.archived_at.is_some() || info.expires_at <= now {
            return Some(if is_rtl {
                "انتهت صلاحية هذا الملف أو تم استنفاد عدد التنزيلات.".to_string()
            } else {
                "This transfer has expired or reached its download limit.".to_string()
            });
        }
        let allowed = match info.visibility_mode.as_str() {
            "link_only" => true,
            "department" => {
                db::department_matches(info.target_department.as_deref(), &user.department)
            }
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
    Query(q): Query<DashboardQuery>,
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
    let can_reply = unavailable_reason.is_none() && info.deleted_at.is_none();

    let recipients = if is_sender {
        db::list_transfer_recipients(&conn, &transfer_id).unwrap_or_default()
    } else {
        Vec::new()
    };

    let eff_thread = info.thread_id.as_deref().unwrap_or(&info.id);
    let thread_items = db::list_thread_transfers(
        &conn,
        eff_thread,
        user.id,
        &user.department,
        user.role == "admin",
    )
    .unwrap_or_default();

    render_html(DropGateTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        info,
        is_sender,
        can_reply,
        recipients,
        thread_items,
        state_ver,
        max_upload_mb: state.max_upload_mb,
        error: None,
        unavailable_reason,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn ui_reply_transfer(
    State(state): State<AppState>,
    Path(parent_id): Path<String>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    multipart: Multipart,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/d/{}", parent_id)).into_response();
    };

    let is_rtl = is_rtl_request(&headers);
    let sender_ip = extract_client_ip(&headers, addr);

    let (eff_thread_id, vis_mode, target_dept, recipient_ids) = {
        let conn = state.db.lock().unwrap();
        let Ok(Some(parent)) = db::get_transfer_gate_info(&conn, &parent_id) else {
            return (StatusCode::NOT_FOUND, "Transfer not found").into_response();
        };
        if check_gate_availability(&conn, &parent, &user, is_rtl).is_some() {
            return Redirect::to(&format!("/d/{}?err=reply_forbidden", parent_id)).into_response();
        }

        let thread_id = parent
            .thread_id
            .clone()
            .unwrap_or_else(|| parent.id.clone());

        if parent.visibility_mode == "department" && user.id == parent.sender_id {
            (
                thread_id,
                "department".to_string(),
                parent.target_department.clone(),
                Vec::new(),
            )
        } else if parent.visibility_mode == "link_only" && user.id == parent.sender_id {
            (thread_id, "link_only".to_string(), None, Vec::new())
        } else {
            // Collect all participants (parent sender + explicit recipients) excluding the replier
            let mut recips: Vec<i64> = Vec::new();
            if parent.sender_id != user.id {
                recips.push(parent.sender_id);
            }
            if let Ok(existing) = db::list_transfer_recipients(&conn, &parent_id) {
                for r in existing {
                    if r.user_id != user.id && !recips.contains(&r.user_id) {
                        recips.push(r.user_id);
                    }
                }
            }
            // Fallback: if replying to own drop with no explicit recipients yet, keep link_only or self
            if recips.is_empty() {
                if parent.visibility_mode == "department" && parent.target_department.is_some() {
                    (
                        thread_id,
                        "department".to_string(),
                        parent.target_department.clone(),
                        Vec::new(),
                    )
                } else {
                    (thread_id, "link_only".to_string(), None, Vec::new())
                }
            } else {
                (thread_id, "specific_users".to_string(), None, recips)
            }
        }
    };

    let target = ReplyThreadTarget {
        parent_transfer_id: &parent_id,
        thread_id: &eff_thread_id,
        visibility_mode: &vis_mode,
        target_department: target_dept.as_deref(),
        recipient_ids: &recipient_ids,
    };

    match process_multipart_upload_reply(&state, user.id, &sender_ip, multipart, target).await {
        Ok(created_list) => {
            if let Some(first) = created_list.first() {
                Redirect::to(&format!("/d/{}?ok=reply_sent:{}", first.id, first.id)).into_response()
            } else {
                Redirect::to(&format!("/d/{}?err=empty_file", parent_id)).into_response()
            }
        }
        Err(UploadError::EmptyFile | UploadError::ReadFailed(_)) => {
            Redirect::to(&format!("/d/{}?err=empty_file", parent_id)).into_response()
        }
        Err(UploadError::FileTooLarge(_)) => {
            Redirect::to(&format!("/d/{}?err=file_too_large", parent_id)).into_response()
        }
        Err(UploadError::BlockedMalicious(_)) => {
            Redirect::to(&format!("/d/{}?err=blocked_file", parent_id)).into_response()
        }
        Err(UploadError::EncryptFailed(_)) => {
            Redirect::to(&format!("/d/{}?err=encrypt_failed", parent_id)).into_response()
        }
        Err(UploadError::DiskWriteFailed(_)) => {
            Redirect::to(&format!("/d/{}?err=disk_error", parent_id)).into_response()
        }
        Err(_) => Redirect::to(&format!("/d/{}?err=db_error", parent_id)).into_response(),
    }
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

    match execute_download(&state, &transfer_id, user.id, &actor_ip, form.pin).await {
        Ok(resp) => resp,
        Err(err) => {
            let conn = state.db.lock().unwrap();
            let state_ver = db::get_transfers_state_version(&conn);
            let Ok(Some(info)) = db::get_transfer_gate_info(&conn, &transfer_id) else {
                return (StatusCode::NOT_FOUND, "Transfer not found").into_response();
            };
            let unavailable_reason = check_gate_availability(&conn, &info, &user, is_rtl);
            let is_sender = user.id == info.sender_id;
            let can_reply = unavailable_reason.is_none() && info.deleted_at.is_none();
            let recipients = if is_sender {
                db::list_transfer_recipients(&conn, &transfer_id).unwrap_or_default()
            } else {
                Vec::new()
            };
            let eff_thread = info.thread_id.as_deref().unwrap_or(&info.id);
            let thread_items = db::list_thread_transfers(
                &conn,
                eff_thread,
                user.id,
                &user.department,
                user.role == "admin",
            )
            .unwrap_or_default();
            let err_msg = match err {
                DownloadError::InvalidPin => {
                    if is_rtl {
                        "رمز PIN غير صحيح."
                    } else {
                        "Invalid PIN."
                    }
                }
                DownloadError::Locked => {
                    if is_rtl {
                        "تم قفل الملف لكثرة المحاولات الخاطئة."
                    } else {
                        "Transfer locked due to failed PIN attempts."
                    }
                }
                _ => {
                    if is_rtl {
                        "تعذر تنزيل الملف."
                    } else {
                        "Unable to download transfer."
                    }
                }
            };
            render_html(DropGateTemplate {
                is_rtl,
                client_ip: actor_ip,
                current_user: Some(user),
                info,
                is_sender,
                can_reply,
                recipients,
                thread_items,
                state_ver,
                max_upload_mb: state.max_upload_mb,
                error: Some(err_msg.to_string()),
                unavailable_reason,
                flash_ok: None,
                flash_err: None,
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
