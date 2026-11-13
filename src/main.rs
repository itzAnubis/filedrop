mod crypto;
mod db;

use axum::{
    extract::{ConnectInfo, Multipart, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    blob_dir: PathBuf,
    master_key: [u8; 32],
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize, Default)]
struct DownloadRequest {
    pin: Option<String>,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

/// Extracts current user ID from `X-User-Id` header (temporary dev auth before session cookies)
fn extract_user_id(headers: &HeaderMap) -> Result<i64, Response> {
    headers
        .get("X-User-Id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| json_error(StatusCode::UNAUTHORIZED, "Missing or invalid X-User-Id header"))
}

fn build_router(state: AppState) -> Router {
    Router::new()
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

#[tokio::main]
async fn main() {
    fs::create_dir_all("storage/blobs").expect("Failed to create storage/blobs directory");

    let conn = db::open_db("storage/filedrop.db").expect("Failed to initialize SQLite database");

    // Seed sample users if DB is empty so you can test immediately
    let _ = db::create_user(&conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", Some("1.55.2.10"), "dev_hash");
    let _ = db::create_user(&conn, "youssef", "Youssef Ahmed", "Logistics", "user", Some("1.55.2.20"), "dev_hash");

    // Load 32-byte master key from env var or fallback dev key (set FILEDROP_MASTER_KEY in prod)
    let master_key = load_master_key();

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        blob_dir: PathBuf::from("storage/blobs"),
        master_key,
    };

    let app = build_router(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], 8082));
    println!("FileDrop Vault API listening on http://{}", addr);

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
        if let Ok(bytes) = hex::decode(hex_key) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return arr;
            }
        }
    }
    [0x5Au8; 32] // Default local dev key
}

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
/// Fields: file, visibility_mode, target_department, recipient_ids (comma-separated), pin, max_downloads, expires_in_hours
async fn upload_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    mut multipart: Multipart,
) -> Response {
    let sender_id = match extract_user_id(&headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let sender_ip = addr.ip().to_string();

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

    // 1. Magic-Byte Inspection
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

    // 2. Hash & Encrypt Blob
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

    // 3. Persist Metadata & Audit Log in SQLite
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
    let user_id = match extract_user_id(&headers) {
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

/// GET /api/sent (Includes both ACTIVE and ARCHIVED drops for the sender)
async fn get_sent(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user_id = match extract_user_id(&headers) {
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
    let actor_id = match extract_user_id(&headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let actor_ip = addr.ip().to_string();
    let provided_pin = body.and_then(|b| b.0.pin);

    let conn = state.db.lock().unwrap();
    let _ = db::sync_archived_transfers(&conn);

    // Fetch user department
    let user_dept: Result<String, _> = conn.query_row(
        "SELECT department FROM users WHERE id = ?1 AND is_active = 1",
        params![actor_id],
        |r| r.get(0),
    );
    let Ok(actor_dept) = user_dept else {
        return json_error(StatusCode::UNAUTHORIZED, "Active user not found");
    };

    // Fetch transfer metadata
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

    // 1. Check Authorization (Sender always has access to their own sent/archived file)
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
            "specific_users" => conn
                .query_row(
                    "SELECT COUNT(*) FROM transfer_recipients WHERE transfer_id = ?1 AND user_id = ?2",
                    params![transfer_id, actor_id],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                > 0,
            _ => false,
        };

        if !allowed {
            return json_error(StatusCode::FORBIDDEN, "You do not have permission to view this transfer");
        }
    }

    // 2. Check PIN Lock & Verify PIN (for non-sender recipients)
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
                let action = if lock_now == 1 { "LOCKED_BRUTE_FORCE" } else { "DOWNLOAD_FAIL_PW" };
                let _ = db::log_audit_event(
                    &conn,
                    &transfer_id,
                    Some(actor_id),
                    &actor_ip,
                    action,
                    &format!("Invalid PIN attempt #{}", new_attempts),
                );
                return json_error(StatusCode::UNAUTHORIZED, "Invalid transfer PIN");
            }
        }
    }

    // 3. Read & Decrypt Blob from Vault
    let blob_path = state.blob_dir.join(&stored_blob_name);
    let ciphertext = match fs::read(&blob_path) {
        Ok(bytes) => bytes,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encrypted blob missing from vault"),
    };

    let plaintext = match crypto::decrypt_bytes(&ciphertext, &nonce_hex, &state.master_key) {
        Ok(pt) => pt,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    // 4. Increment Download Counter & Sync Archive State (only for recipient downloads)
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
        &transfer_id,
        Some(actor_id),
        &actor_ip,
        "DOWNLOAD_OK",
        if is_sender { "Sender downloaded own vault copy" } else { "Recipient downloaded file" },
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
    let actor_id = match extract_user_id(&headers) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let actor_ip = addr.ip().to_string();

    let conn = state.db.lock().unwrap();
    let owner_check: Result<i64, _> = conn.query_row(
        "SELECT sender_id FROM transfers WHERE id = ?1 AND deleted_at IS NULL",
        params![transfer_id],
        |r| r.get(0),
    );

    match owner_check {
        Ok(sender_id) if sender_id == actor_id => {
            match db::soft_delete_transfer(&conn, &transfer_id, actor_id, &actor_ip) {
                Ok(true) => Json(serde_json::json!({ "status": "soft_deleted", "id": transfer_id })).into_response(),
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
    use tower::ServiceExt; // for `oneshot`

    fn setup_test_app() -> (Router, PathBuf) {
        let temp_dir = std::env::temp_dir().join(format!("filedrop_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();

        let conn = db::open_db(":memory:").unwrap();
        db::create_user(&conn, "ahmed", "Ahmed", "IT_Systems", "officer", None, "h1").unwrap(); // id = 1
        db::create_user(&conn, "youssef", "Youssef", "Logistics", "user", None, "h2").unwrap(); // id = 2
        db::create_user(&conn, "intruder", "Other", "Finance", "user", None, "h3").unwrap(); // id = 3

        let state = AppState {
            db: Arc::new(Mutex::new(conn)),
            blob_dir: temp_dir.clone(),
            master_key: [0x11u8; 32],
        };
        (build_router(state), temp_dir)
    }

    #[tokio::test]
    async fn test_end_to_end_upload_pin_download_and_archive() {
        let (app, temp_dir) = setup_test_app();

        // 1. Build multipart upload from User 1 (Ahmed) -> User 2 (Youssef), PIN = "7788", max_downloads = 1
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

        // 2. Unauthorized User 3 tries to download -> 403 Forbidden
        let forbidden_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "3")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(forbidden_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        // 3. Recipient User 2 sends WRONG PIN -> 401 Unauthorized
        let wrong_pin_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"0000"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(wrong_pin_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        // 4. Recipient User 2 sends RIGHT PIN -> 200 OK + exact decrypted content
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

        // 5. Because max_downloads = 1, transfer is now ARCHIVED for User 2 -> 410 Gone
        let second_try = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(second_try).await.unwrap().status(), StatusCode::GONE);

        // 6. Sender (User 1) can STILL download their own archived copy -> 200 OK
        let sender_copy = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "1")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(sender_copy).await.unwrap().status(), StatusCode::OK);

        // Cleanup temp test folder
        let _ = fs::remove_dir_all(temp_dir);
    }
}