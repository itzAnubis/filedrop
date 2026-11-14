use crate::{
    auth::{extract_api_user_id, extract_client_ip},
    crypto, db,
    state::AppState,
};
use axum::{
    extract::{ConnectInfo, Multipart, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::{fs, net::SocketAddr};
use uuid::Uuid;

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

pub async fn upload_transfer(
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
    let mut note: Option<String> = None;
    let mut expires_in_hours: i64 = 24;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" => {
                filename = field.file_name().unwrap_or("upload.bin").to_string();
                match field.bytes().await {
                    Ok(b) => file_bytes = b.to_vec(),
                    Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("Failed reading file: {}", e)),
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
            "note" => {
                if let Ok(v) = field.text().await {
                    if !v.trim().is_empty() {
                        note = Some(v.trim().to_string());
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
            note: note.as_deref(),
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

pub async fn get_inbox(State(state): State<AppState>, headers: HeaderMap) -> Response {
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

    perform_download(&state, &transfer_id, actor_id, &actor_ip, provided_pin)
}

pub fn perform_download(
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
        let _ = db::record_recipient_download(&conn, transfer_id, actor_id);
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
