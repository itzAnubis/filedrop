use crate::{
    auth::{extract_api_user_id, extract_auth_user, extract_client_ip},
    db, events,
    state::AppState,
    transfer_service::{DownloadError, UploadError, execute_download, process_multipart_upload},
};
use axum::{
    Json,
    extract::{ConnectInfo, Multipart, Path, State},
    http::{HeaderMap, StatusCode},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::{convert::Infallible, net::SocketAddr};
use tokio::sync::broadcast;

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize, Default)]
pub struct DownloadRequest {
    pub pin: Option<String>,
}

pub fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

pub async fn health_check(State(state): State<AppState>) -> Response {
    let conn = state.db.lock().unwrap();
    let (idle, total, max) = state.db.stats();
    match db::verify_audit_chain(&conn) {
        Ok(Ok(count)) => Json(serde_json::json!({
            "status": "ok",
            "audit_chain_intact": true,
            "audit_events_verified": count,
            "db_pool": { "idle": idle, "total": total, "max": max }
        }))
        .into_response(),
        Ok(Err(corrupt_id)) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("CRITICAL: Audit hash chain broken at log ID {}", corrupt_id),
        ),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Server-Sent Events stream used by the UI to refresh live tables instantly.
pub async fn events_stream(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if extract_auth_user(&state, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let receiver = events::subscribe();
    let stream = stream::unfold(receiver, |mut receiver| async move {
        loop {
            match receiver.recv().await {
                Ok(()) => {
                    let event = Event::default().event("refresh").data("1");
                    return Some((Ok::<_, Infallible>(event), receiver));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub async fn upload_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    multipart: Multipart,
) -> Response {
    let sender_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let sender_ip = extract_client_ip(&headers, addr);

    match process_multipart_upload(&state, sender_id, &sender_ip, multipart).await {
        Ok(created) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "id": created.id,
                "original_filename": created.original_filename,
                "mime_type": created.mime_type,
                "sha256_hash": created.sha256_hash,
                "expires_at": created.expires_at,
                "is_quarantined": created.is_quarantined,
                "security_status": created.security_status,
                "security_flags": created.security_flags
            })),
        )
            .into_response(),
        Err(UploadError::EmptyFile) => json_error(
            StatusCode::BAD_REQUEST,
            "Missing 'file' field in multipart upload",
        ),
        Err(UploadError::FileTooLarge(max_mb)) => json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Non-video file exceeds max upload limit of {} MB", max_mb),
        ),
        Err(UploadError::NoRecipients) => json_error(
            StatusCode::BAD_REQUEST,
            "At least one recipient must be selected",
        ),
        Err(UploadError::NoDepartments) => json_error(
            StatusCode::BAD_REQUEST,
            "At least one department must be selected",
        ),
        Err(UploadError::ReadFailed(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(UploadError::BlockedMalicious(r)) => json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, r),
        Err(UploadError::EncryptFailed(e) | UploadError::DiskWriteFailed(e)) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, e)
        }
        Err(UploadError::DbFailed(e)) => json_error(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn get_inbox(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user_id = match extract_api_user_id(&state, &headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let conn = state.db.lock().unwrap();
    let Ok(department) = conn.query_row(
        "SELECT department FROM users WHERE id = ?1 AND is_active = 1",
        params![user_id],
        |r| r.get::<_, String>(0),
    ) else {
        return json_error(StatusCode::UNAUTHORIZED, "Active user not found");
    };

    match db::list_recipient_inbox(&conn, user_id, &department) {
        Ok(items) => Json(items).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn get_sent(State(state): State<AppState>, headers: HeaderMap) -> Response {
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

pub async fn download_transfer(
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

    match execute_download(&state, &transfer_id, actor_id, &actor_ip, provided_pin).await {
        Ok(resp) => resp,
        Err(DownloadError::UnauthorizedUser) => {
            json_error(StatusCode::UNAUTHORIZED, "Active user not found")
        }
        Err(DownloadError::NotFound) => json_error(StatusCode::NOT_FOUND, "Transfer not found"),
        Err(DownloadError::Gone(msg)) => json_error(StatusCode::GONE, msg),
        Err(DownloadError::Forbidden) => json_error(
            StatusCode::FORBIDDEN,
            "You do not have permission to view this transfer",
        ),
        Err(DownloadError::Locked) => json_error(
            StatusCode::LOCKED,
            "Transfer locked due to too many failed PIN attempts",
        ),
        Err(DownloadError::InvalidPin) => {
            json_error(StatusCode::UNAUTHORIZED, "Invalid transfer PIN")
        }
        Err(DownloadError::MissingBlob) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Encrypted blob missing from vault",
        ),
        Err(DownloadError::DecryptFailed(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn soft_delete_handler(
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
                    Json(serde_json::json!({ "status": "soft_deleted", "id": transfer_id }))
                        .into_response()
                }
                Ok(false) => json_error(StatusCode::NOT_FOUND, "Transfer already deleted"),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        Ok(_) => json_error(
            StatusCode::FORBIDDEN,
            "Only the sender can soft-delete this transfer",
        ),
        Err(_) => json_error(StatusCode::NOT_FOUND, "Transfer not found"),
    }
}

pub async fn unread_inbox_count(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = crate::auth::extract_auth_user(&state, &headers) else {
        return Json(serde_json::json!({ "unread": 0 })).into_response();
    };
    let conn = state.db.lock().unwrap();
    let inbox = db::list_recipient_inbox(&conn, user.id, &user.department).unwrap_or_default();
    let mut unread = 0usize;
    let mut latest_id: Option<String> = None;
    let mut latest_filename: Option<String> = None;

    for item in inbox {
        if item.sender_id == user.id {
            continue;
        }
        let viewed: bool = conn
            .query_row(
                "SELECT CASE WHEN first_viewed_at IS NOT NULL THEN 1 ELSE 0 END
                 FROM transfer_recipients
                 WHERE transfer_id = ?1 AND user_id = ?2",
                params![item.id, user.id],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .unwrap_or(false);
        if !viewed {
            unread += 1;
            if latest_id.is_none() {
                latest_id = Some(item.id);
                latest_filename = Some(item.original_filename);
            }
        }
    }

    Json(serde_json::json!({
        "unread": unread,
        "latest_id": latest_id,
        "latest_filename": latest_filename,
    }))
    .into_response()
}
