use crate::{crypto, db, state::AppState};
use axum::{
    extract::Multipart,
    http::{header, StatusCode},
    response::Response,
};
use chrono::{Duration, Utc};
use rusqlite::params;
use std::fs;
use uuid::Uuid;

pub struct CreatedTransfer {
    pub id: String,
    pub original_filename: String,
    pub mime_type: String,
    pub sha256_hash: String,
    pub expires_at: String,
    pub is_quarantined: bool,
    pub security_status: String,
    pub security_flags: String,
}

pub enum UploadError {
    EmptyFile,
    FileTooLarge(usize),
    NoRecipients,
    NoDepartments,
    ReadFailed(String),
    BlockedMalicious(String),
    EncryptFailed(String),
    DiskWriteFailed(String),
    DbFailed(String),
}

pub enum DownloadError {
    UnauthorizedUser,
    NotFound,
    Gone(String),
    Forbidden,
    Locked,
    InvalidPin,
    MissingBlob,
    DecryptFailed(String),
}

pub struct ReplyThreadTarget<'a> {
    pub parent_transfer_id: &'a str,
    pub thread_id: &'a str,
    pub visibility_mode: &'a str,
    pub target_department: Option<&'a str>,
    pub recipient_ids: &'a [i64],
}

/// Parses multipart upload (single or multiple `"file"`/`"files"` fields), inspects magic bytes & security,
/// encrypts each file with AES-256-GCM, and saves to DB.
pub async fn process_multipart_upload(
    state: &AppState,
    sender_id: i64,
    sender_ip: &str,
    multipart: Multipart,
) -> Result<CreatedTransfer, UploadError> {
    let mut items = process_multipart_upload_many(state, sender_id, sender_ip, multipart).await?;
    Ok(items.remove(0))
}

pub async fn process_multipart_upload_many(
    state: &AppState,
    sender_id: i64,
    sender_ip: &str,
    multipart: Multipart,
) -> Result<Vec<CreatedTransfer>, UploadError> {
    process_multipart_upload_inner(state, sender_id, sender_ip, multipart, None).await
}

pub async fn process_multipart_upload_reply(
    state: &AppState,
    sender_id: i64,
    sender_ip: &str,
    multipart: Multipart,
    reply_target: ReplyThreadTarget<'_>,
) -> Result<Vec<CreatedTransfer>, UploadError> {
    process_multipart_upload_inner(state, sender_id, sender_ip, multipart, Some(reply_target)).await
}

async fn process_multipart_upload_inner(
    state: &AppState,
    sender_id: i64,
    sender_ip: &str,
    mut multipart: Multipart,
    reply_target: Option<ReplyThreadTarget<'_>>,
) -> Result<Vec<CreatedTransfer>, UploadError> {
    let mut files_to_upload: Vec<(String, Vec<u8>)> = Vec::new();
    let mut visibility_mode = reply_target
        .as_ref()
        .map(|rt| rt.visibility_mode.to_string())
        .unwrap_or_else(|| "specific_users".to_string());
    let mut target_departments: Vec<String> = reply_target
        .as_ref()
        .and_then(|rt| rt.target_department)
        .map(|raw| {
            raw.split([',', '\u{060C}'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let mut recipient_ids: Vec<i64> = reply_target
        .as_ref()
        .map(|rt| rt.recipient_ids.to_vec())
        .unwrap_or_default();
    let mut pin: Option<String> = None;
    let mut note: Option<String> = None;
    let mut max_downloads: Option<i64> = None;
    let mut expires_in_hours: i64 = 24;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "file" | "files" => {
                let fname = field.file_name().unwrap_or("upload.bin").to_string();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| UploadError::ReadFailed(e.to_string()))?
                    .to_vec();
                if !bytes.is_empty() {
                    files_to_upload.push((fname, bytes));
                }
            }
            "visibility_mode" => {
                if let Ok(v) = field.text().await {
                    visibility_mode = v;
                }
            }
            "target_department" | "target_departments" => {
                if let Ok(v) = field.text().await {
                    for part in v.split([',', '\u{060C}']) {
                        let trimmed = part.trim();
                        if !trimmed.is_empty()
                            && !target_departments.iter().any(|d| d.to_lowercase() == trimmed.to_lowercase())
                        {
                            target_departments.push(trimmed.to_string());
                        }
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
                if let Ok(v) = field.text().await
                    && !v.trim().is_empty()
                {
                    pin = Some(v.trim().to_string());
                }
            }
            "note" => {
                if let Ok(v) = field.text().await
                    && !v.trim().is_empty()
                {
                    note = Some(v.trim().to_string());
                }
            }
            "max_downloads" => {
                if let Ok(v) = field.text().await {
                    max_downloads = v.trim().parse::<i64>().ok().filter(|&n| n > 0);
                }
            }
            "expires_in_hours" => {
                if let Ok(v) = field.text().await
                    && let Ok(h) = v.trim().parse::<i64>()
                {
                    expires_in_hours = h.clamp(1, 720);
                }
            }
            _ => {}
        }
    }

    if files_to_upload.is_empty() {
        return Err(UploadError::EmptyFile);
    }
    if visibility_mode == "specific_users" && recipient_ids.is_empty() {
        return Err(UploadError::NoRecipients);
    }
    if visibility_mode == "department" && target_departments.is_empty() {
        return Err(UploadError::NoDepartments);
    }

    let pin_hash = match pin {
        Some(ref p) => Some(crypto::hash_pin(p).map_err(UploadError::EncryptFailed)?),
        None => None,
    };

    let expires_at = (Utc::now() + Duration::hours(expires_in_hours))
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();

    let target_department = if target_departments.is_empty() {
        None
    } else {
        Some(target_departments.join(","))
    };

    let mut created_list = Vec::with_capacity(files_to_upload.len());

    for (filename, file_bytes) in files_to_upload {
        let security = match crypto::inspect_file_security(&filename, &file_bytes) {
            Ok(rep) => rep,
            Err(reason) => {
                let conn = state.db.lock().unwrap();
                let _ = db::log_audit_event(
                    &conn,
                    "REJECTED",
                    Some(sender_id),
                    sender_ip,
                    "BLOCKED_MALICIOUS",
                    &format!("Rejected '{}': {}", filename, reason),
                );
                return Err(UploadError::BlockedMalicious(reason));
            }
        };

        // Videos bypass size limits; all other files respect state.max_upload_mb
        if !security.is_video && file_bytes.len() > state.max_upload_mb * 1024 * 1024 {
            return Err(UploadError::FileTooLarge(state.max_upload_mb));
        }

        let mime_type = security.mime_type.clone();
        let security_flags = security.summary();

        let sha256_hash = crypto::sha256_hex(&file_bytes);
        let (ciphertext, nonce_hex) = crypto::encrypt_bytes(&file_bytes, &state.master_key)
            .map_err(UploadError::EncryptFailed)?;

        let transfer_id = crypto::generate_short_code(7);
        let stored_blob_name = if security.is_quarantined {
            format!("{}.qenc", Uuid::new_v4())
        } else {
            format!("{}.enc", Uuid::new_v4())
        };
        let blob_path = state.blob_dir.join(&stored_blob_name);

        fs::write(&blob_path, &ciphertext)
            .map_err(|e| UploadError::DiskWriteFailed(e.to_string()))?;

        let conn = state.db.lock().unwrap();
        let insert_res = db::create_transfer(
            &conn,
            &db::NewTransfer {
                id: &transfer_id,
                sender_id,
                sender_ip,
                original_filename: &filename,
                mime_type: &mime_type,
                file_size_bytes: file_bytes.len() as i64,
                stored_blob_name: &stored_blob_name,
                sha256_hash: &sha256_hash,
                nonce_hex: &nonce_hex,
                is_sanitized: false,
                is_quarantined: security.is_quarantined,
                security_status: &security.security_status,
                security_flags: &security_flags,
                visibility_mode: &visibility_mode,
                target_department: target_department.as_deref(),
                pin_hash: pin_hash.as_deref(),
                max_downloads,
                note: note.as_deref(),
                expires_at: &expires_at,
                recipient_user_ids: &recipient_ids,
                parent_transfer_id: reply_target.as_ref().map(|rt| rt.parent_transfer_id),
                thread_id: reply_target.as_ref().map(|rt| rt.thread_id),
            },
        );

        if let Err(e) = insert_res {
            let _ = fs::remove_file(&blob_path);
            return Err(UploadError::DbFailed(e.to_string()));
        }

        created_list.push(CreatedTransfer {
            id: transfer_id,
            original_filename: filename,
            mime_type,
            sha256_hash,
            expires_at: expires_at.clone(),
            is_quarantined: security.is_quarantined,
            security_status: security.security_status,
            security_flags,
        });
    }

    Ok(created_list)
}

/// Validates access, verifies PIN, decrypts blob, records per-user download, and returns file Response.
pub async fn execute_download(
    state: &AppState,
    transfer_id: &str,
    actor_id: i64,
    actor_ip: &str,
    provided_pin: Option<String>,
) -> Result<Response, DownloadError> {
    // Phase 1: authorization, PIN verification, and metadata lookup under the DB lock.
    let (original_filename, mime_type, stored_blob_name, nonce_hex, is_sender, is_admin) = {
        let conn = state.db.lock().unwrap();

        let (actor_dept, actor_role): (String, String) = conn
            .query_row(
                "SELECT department, role FROM users WHERE id = ?1 AND is_active = 1",
                params![actor_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| DownloadError::UnauthorizedUser)?;

        let row_res = conn.query_row(
            "SELECT sender_id, original_filename, mime_type, stored_blob_name, nonce_hex,
                visibility_mode, target_department, pin_hash, failed_pin_attempts, is_locked,
                archived_at, revoked_at, deleted_at,
                (expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS is_expired,
                recipient_downloads, max_downloads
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
                    r.get::<_, i64>(13)?,
                    r.get::<_, i64>(14)?,
                    r.get::<_, Option<i64>>(15)?,
                ))
            },
        );

        let (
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
            is_expired,
            recipient_downloads,
            max_downloads,
        ) = row_res.map_err(|_| DownloadError::NotFound)?;

        if deleted_at.is_some() || revoked_at.is_some() {
            return Err(DownloadError::Gone(
                "This transfer is no longer available".to_string(),
            ));
        }

        let is_sender = actor_id == sender_id;
        let is_admin = actor_role == "admin";
        if !is_sender && !is_admin {
            if archived_at.is_some()
                || is_expired != 0
                || max_downloads.is_some_and(|limit| recipient_downloads >= limit)
            {
                return Err(DownloadError::Gone(
                    "This transfer has expired or reached its download limit".to_string(),
                ));
            }

            let allowed = match visibility_mode.as_str() {
                "link_only" => true,
                "department" => db::department_matches(target_department.as_deref(), &actor_dept),
                "specific_users" => db::is_explicit_recipient(&conn, transfer_id, actor_id),
                _ => false,
            };
            if !allowed {
                return Err(DownloadError::Forbidden);
            }

            if is_locked == 1 {
                return Err(DownloadError::Locked);
            }

            if let Some(ref expected_hash) = pin_hash {
                let candidate = provided_pin.as_deref().unwrap_or("");
                if !crypto::verify_pin(candidate, expected_hash) {
                    let new_attempts = failed_attempts + 1;
                    let lock_now = if new_attempts >= 5 { 1 } else { 0 };
                    let _ = conn.execute(
                    "UPDATE transfers
                     SET failed_pin_attempts = ?1,
                         is_locked = ?2,
                         archived_at = CASE
                             WHEN ?2 = 1 THEN COALESCE(archived_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                             ELSE archived_at
                         END
                     WHERE id = ?3",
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
                    return Err(DownloadError::InvalidPin);
                }
            }
        }

        (
            original_filename,
            mime_type,
            stored_blob_name,
            nonce_hex,
            is_sender,
            is_admin,
        )
    };

    // Phase 2: read and decrypt outside the lock and off the async worker threads.
    let blob_dir = state.blob_dir.clone();
    let master_key = state.master_key;
    let plaintext = tokio::task::spawn_blocking(move || {
        let blob_path = blob_dir.join(&stored_blob_name);
        let ciphertext = fs::read(&blob_path).map_err(|_| DownloadError::MissingBlob)?;
        crypto::decrypt_bytes(&ciphertext, &nonce_hex, &master_key)
            .map_err(DownloadError::DecryptFailed)
    })
    .await
    .map_err(|_| DownloadError::DecryptFailed("Decryption task failed".to_string()))??;

    // Phase 3: re-check state and record counters/audit under the lock.
    {
        let conn = state.db.lock().unwrap();
        let (archived_at, revoked_at, deleted_at, recipient_downloads, max_downloads): (
            Option<String>,
            Option<String>,
            Option<String>,
            i64,
            Option<i64>,
        ) = conn
            .query_row(
                "SELECT archived_at, revoked_at, deleted_at, recipient_downloads, max_downloads
             FROM transfers WHERE id = ?1",
                params![transfer_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(|_| DownloadError::NotFound)?;

        if deleted_at.is_some() || revoked_at.is_some() {
            return Err(DownloadError::Gone(
                "This transfer is no longer available".to_string(),
            ));
        }
        if !is_sender && !is_admin {
            if archived_at.is_some() {
                return Err(DownloadError::Gone(
                    "This transfer has expired and is archived for the sender".to_string(),
                ));
            }
            if let Some(limit) = max_downloads
                && recipient_downloads >= limit
            {
                return Err(DownloadError::Gone(
                    "This transfer has reached its download limit".to_string(),
                ));
            }
        }

        // Always count every download (sender, admin, and recipients) in total numbers
        let _ = conn.execute(
            "UPDATE transfers SET download_count = download_count + 1 WHERE id = ?1",
            params![transfer_id],
        );
        if !is_sender {
            let _ = db::record_recipient_download(&conn, transfer_id, actor_id);
        }

        // Only non-sender, non-admin downloads count toward the recipient max_downloads limit
        if !is_sender && !is_admin {
            let _ = conn.execute(
                "UPDATE transfers SET recipient_downloads = recipient_downloads + 1 WHERE id = ?1",
                params![transfer_id],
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
            } else if is_admin {
                "Admin downloaded file"
            } else {
                "Recipient downloaded file"
            },
        );
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime_type)
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::content_disposition(&original_filename),
        )
        .body(axum::body::Body::from(plaintext))
        .unwrap())
}
