use super::*;
use crate::upload_stream::{PendingUpload, StreamUploadError, stream_field_to_blob};

fn upload_error_code(err: &StreamUploadError) -> &'static str {
    match err {
        StreamUploadError::Empty => "empty_file",
        StreamUploadError::TooLarge => "file_too_large",
        StreamUploadError::Blocked(_) => "blocked_file",
        StreamUploadError::Encrypt(_) => "encrypt_failed",
        StreamUploadError::Read(_) | StreamUploadError::Disk(_) => "disk_error",
    }
}

pub async fn drive_upload_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    mut multipart: Multipart,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        (d, r)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if !role.can_upload() {
        return Redirect::to(&format!("/drives/{}?err=forbidden", drive_id)).into_response();
    }

    let mut folder_id: Option<String> = None;
    let mut pending: Vec<PendingUpload> = Vec::new();

    while let Ok(Some(mut field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "folder_id" {
            if let Ok(v) = field.text().await
                && !v.trim().is_empty()
            {
                folder_id = Some(v.trim().to_string());
            }
        } else if name == "file" || name == "files" {
            let fname = field.file_name().unwrap_or("upload.bin").to_string();
            match stream_field_to_blob(
                &mut field,
                &fname,
                &state.blob_dir,
                &state.master_key,
                state.max_upload_mb,
            )
            .await
            {
                Ok(upload) => pending.push(upload),
                Err(err) => {
                    for upload in &pending {
                        upload.cleanup(&state.blob_dir);
                    }
                    return Redirect::to(&format!(
                        "/drives/{}?err={}",
                        drive_id,
                        upload_error_code(&err)
                    ))
                    .into_response();
                }
            }
        }
    }

    let back_url = drive_target_url(&drive_id, folder_id.as_deref());
    {
        let conn = state.db.lock().unwrap();
        if let Some(ref fid) = folder_id
            && db::get_subfolder_by_id(&conn, &drive_id, fid)
                .unwrap_or(None)
                .is_none()
        {
            for upload in &pending {
                upload.cleanup(&state.blob_dir);
            }
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id))
                .into_response();
        }
        if find_locked_ancestor_folder(
            &conn,
            &drive_id,
            folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        )
        .is_some()
        {
            for upload in &pending {
                upload.cleanup(&state.blob_dir);
            }
            return Redirect::to(&back_url).into_response();
        }
    }

    if pending.is_empty() {
        return Redirect::to(&format!("{}?err=empty_file", back_url)).into_response();
    }

    // Enforce drive quota if configured
    if let Some(quota_bytes) = drive.quota_bytes {
        let incoming_total: i64 = pending.iter().map(|upload| upload.size).sum();
        let used = {
            let conn = state.db.lock().unwrap();
            db::get_drive_used_bytes(&conn, &drive_id).unwrap_or(0)
        };
        if used + incoming_total > quota_bytes {
            for upload in &pending {
                upload.cleanup(&state.blob_dir);
            }
            return Redirect::to(&format!("{}?err=quota_exceeded", back_url)).into_response();
        }
    }

    let mut any_flagged = false;
    for (index, upload) in pending.iter().enumerate() {
        // Support relative paths from webkitdirectory / folder drag-and-drop (e.g. "SubA/SubB/doc.pdf")
        let normalized_path = upload.filename.replace('\\', "/");
        let path_parts: Vec<&str> = normalized_path
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .collect();
        let (rel_dirs, filename) = if path_parts.len() > 1 {
            (
                &path_parts[..path_parts.len() - 1],
                path_parts[path_parts.len() - 1].to_string(),
            )
        } else {
            (
                &[][..],
                path_parts
                    .first()
                    .copied()
                    .unwrap_or("upload.bin")
                    .to_string(),
            )
        };

        let target_folder_id: Option<String> = if rel_dirs.is_empty() {
            folder_id.clone()
        } else {
            let conn = state.db.lock().unwrap();
            db::ensure_subfolder_path(&conn, &drive_id, folder_id.as_deref(), rel_dirs, user.id)
                .unwrap_or_else(|_| folder_id.clone())
        };

        // Block overwriting a file that is currently checked out by another user
        {
            let conn = state.db.lock().unwrap();
            let locked_by_other: bool = conn
                .query_row(
                    "SELECT COUNT(*) FROM drive_files
                     WHERE drive_id = ?1 AND deleted_at IS NULL
                       AND ((?2 IS NULL AND folder_id IS NULL) OR folder_id = ?2)
                       AND LOWER(name) = LOWER(?3)
                       AND checked_out_by IS NOT NULL AND checked_out_by != ?4",
                    rusqlite::params![drive_id, target_folder_id.as_deref(), filename, user.id],
                    |r| Ok(r.get::<_, i64>(0)? > 0),
                )
                .unwrap_or(false);
            if locked_by_other {
                for stale in &pending[index..] {
                    stale.cleanup(&state.blob_dir);
                }
                return Redirect::to(&format!("{}?err=file_checked_out", back_url)).into_response();
            }
        }

        let new_file_id = crypto::generate_short_code(8);
        let new_version_id = Uuid::new_v4().to_string();
        let security_flags = upload.security.summary();
        let inserted = {
            let conn = state.db.lock().unwrap();
            db::upload_drive_file_with_security(
                &conn,
                &drive_id,
                target_folder_id.as_deref(),
                &new_file_id,
                &new_version_id,
                &filename,
                &upload.security.mime_type,
                upload.size,
                &upload.blob_name,
                &upload.sha256,
                &upload.nonce_hex,
                upload.security.is_quarantined,
                &upload.security.security_status,
                &security_flags,
                user.id,
            )
        };

        if inserted.is_err() {
            for stale in &pending[index..] {
                stale.cleanup(&state.blob_dir);
            }
            return Redirect::to(&format!("{}?err=db_error", back_url)).into_response();
        }

        if upload.security.is_quarantined || upload.security.security_status == "SUSPICIOUS" {
            any_flagged = true;
        }
    }

    if any_flagged {
        Redirect::to(&format!("{}?ok=drive_uploaded_flagged", back_url)).into_response()
    } else {
        Redirect::to(&format!("{}?ok=drive_uploaded", back_url)).into_response()
    }
}
