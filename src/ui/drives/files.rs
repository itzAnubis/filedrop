use super::*;


pub async fn drive_file_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, blob_info, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=file_not_found", drive_id)).into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, info, locked)
    };

    let back_url = drive_target_url(&drive_id, blob_info.folder_id.as_deref());
    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if let Some(locked_fld) = locked_anc {
        return Redirect::to(&drive_target_url(&drive_id, Some(&locked_fld.id))).into_response();
    }
    if !role.can_edit() {
        return Redirect::to(&append_query(&back_url, "err", "forbidden")).into_response();
    }

    let deleted_folder = {
        let conn = state.db.lock().unwrap();
        db::delete_drive_file(&conn, &drive_id, &file_id, user.id).unwrap_or(None)
    };
    match deleted_folder {
        Some(fid) => Redirect::to(&append_query(
            &drive_target_url(&drive_id, fid.as_deref()),
            "ok",
            "file_deleted",
        ))
        .into_response(),
        None => Redirect::to(&append_query(&back_url, "err", "file_not_found")).into_response(),
    }
}


fn detect_preview_kind(filename: &str, mime_type: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if mime_type == "application/pdf" || lower.ends_with(".pdf") {
        "pdf"
    } else if mime_type.starts_with("image/") {
        "image"
    } else if mime_type.starts_with("text/")
        || mime_type == "application/json"
        || mime_type == "application/xml"
        || [
            ".txt", ".csv", ".json", ".log", ".md", ".xml", ".yaml", ".yml", ".ini", ".conf",
            ".rs", ".py", ".sql", ".css", ".html",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        "text"
    } else {
        "binary"
    }
}


fn safe_inline_mime(mime_type: &str) -> &str {
    match mime_type {
        "application/pdf"
        | "image/png"
        | "image/jpeg"
        | "image/gif"
        | "image/webp"
        | "image/bmp"
        | "image/x-icon" => mime_type,
        _ => "text/plain; charset=utf-8",
    }
}


pub async fn drive_file_preview_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((drive_id, file_id)): Path<(String, String)>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let next_path = format!("/drives/{}/files/{}/preview", drive_id, file_id);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", next_path)).into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (drive, role, blob_info, locked_anc, breadcrumbs) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=file_not_found", drive_id)).into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        let bc = if let Some(ref fid) = info.folder_id {
            db::get_folder_ancestors(&conn, &drive_id, fid)
                .unwrap_or_default()
                .into_iter()
                .map(|a| db::DriveBreadcrumb {
                    id: a.id,
                    name: a.name,
                    previous_name: a.previous_name,
                    has_password: a.has_password,
                })
                .collect()
        } else {
            Vec::new()
        };
        (d, r, info, locked, bc)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return render_unlock_prompt(
            is_rtl,
            client_ip,
            user,
            drive,
            role.can_manage(),
            None,
            next_path,
            q,
        );
    }

    if let Some(locked_fld) = locked_anc {
        return render_unlock_prompt(
            is_rtl,
            client_ip,
            user,
            drive,
            role.can_manage(),
            Some(locked_fld),
            next_path,
            q,
        );
    }

    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_drive_file_preview(
            &conn,
            &drive_id,
            &blob_info.file_id,
            blob_info.version_num,
            &blob_info.name,
            user.id,
        );
    }

    let preview_kind = if blob_info.is_quarantined {
        "quarantined".to_string()
    } else {
        detect_preview_kind(&blob_info.name, &blob_info.mime_type).to_string()
    };
    const MAX_PREVIEW_BYTES: usize = 256 * 1024;
    let (preview_text, preview_truncated) = if preview_kind == "text" {
        let truncated = plaintext.len() > MAX_PREVIEW_BYTES;
        let slice = if truncated {
            &plaintext[..MAX_PREVIEW_BYTES]
        } else {
            &plaintext[..]
        };
        (String::from_utf8_lossy(slice).into_owned(), truncated)
    } else {
        (String::new(), false)
    };

    let size_display = format_bytes(blob_info.file_size_bytes);
    let can_download = !drive.preview_only || role != DriveRole::ReadOnly;
    let back_url = drive_target_url(&drive_id, blob_info.folder_id.as_deref());

    render_html(DrivePreviewTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        file: blob_info,
        size_display,
        preview_kind,
        preview_text,
        preview_truncated,
        can_download,
        breadcrumbs,
        back_url,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}


pub async fn drive_file_inline_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return (StatusCode::UNAUTHORIZED, "Authentication required").into_response();
    };

    let (drive, blob_info, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Drive not found").into_response();
        };
        if db::resolve_user_drive_role(&conn, &drive_id, &user)
            .unwrap_or(None)
            .is_none()
        {
            return (StatusCode::FORBIDDEN, "Access denied").into_response();
        }
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, info, locked)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) || locked_anc.is_some() {
        return (StatusCode::FORBIDDEN, "Drive or folder PIN locked").into_response();
    }

    if blob_info.is_quarantined {
        return (
            StatusCode::FORBIDDEN,
            "Inline rendering disabled for quarantined files",
        )
            .into_response();
    }

    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };

    let inline_mime = safe_inline_mime(&blob_info.mime_type);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, inline_mime)
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::inline_content_disposition(&blob_info.name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}


pub async fn drive_file_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, blob_info, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Drive not found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return (StatusCode::FORBIDDEN, "Access denied").into_response();
        };
        let Some(info) = db::get_drive_file_for_download(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            info.folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, info, locked)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if let Some(locked_fld) = locked_anc {
        return Redirect::to(&drive_target_url(&drive_id, Some(&locked_fld.id))).into_response();
    }

    if drive.preview_only && role == DriveRole::ReadOnly {
        return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id)).into_response();
    }

    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    if !blob_path.is_file() {
        return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
    }
    let streaming = crate::stream_crypto::is_streaming_file(&blob_path);
    let legacy_plaintext = if streaming {
        None
    } else {
        let Ok(ciphertext) = fs::read(&blob_path) else {
            return (StatusCode::NOT_FOUND, "Encrypted blob missing").into_response();
        };
        let Ok(plaintext) =
            crypto::decrypt_bytes(&ciphertext, &blob_info.nonce_hex, &state.master_key)
        else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
        };
        Some(plaintext)
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_drive_file_download(
            &conn,
            &drive_id,
            &blob_info.file_id,
            blob_info.version_num,
            &blob_info.name,
            user.id,
        );
    }

    let body = if streaming {
        axum::body::Body::from_stream(crate::http_stream::decrypt_file_stream(
            blob_path,
            blob_info.nonce_hex.clone(),
            state.master_key,
        ))
    } else {
        axum::body::Body::from(legacy_plaintext.expect("legacy plaintext"))
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, blob_info.mime_type)
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::content_disposition(&blob_info.name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .body(body)
        .unwrap()
}
