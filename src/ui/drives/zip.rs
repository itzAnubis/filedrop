use super::*;

// ============================================================================
// Pure-Rust ZIP Builder (Stored method 0 + CRC32 + UTF-8 filenames)
// ============================================================================

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

pub fn build_zip_archive(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();
    let mut used_names = std::collections::HashSet::new();

    for (raw_name, data) in entries {
        let mut name = raw_name
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if name.is_empty() {
            name = "file.bin".to_string();
        }
        // Deduplicate identical names inside ZIP
        let mut unique_name = name.clone();
        let mut suffix = 2usize;
        while !used_names.insert(unique_name.to_lowercase()) {
            unique_name = format!("{}_{}", suffix, name);
            suffix += 1;
        }

        let name_bytes = unique_name.as_bytes();
        let crc = crc32_bytes(data);
        let size = data.len() as u32;
        let local_offset = out.len() as u32;

        // Local file header (30 bytes + filename)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes()); // signature
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // flags: UTF-8 filename (bit 11)
        out.extend_from_slice(&0u16.to_le_bytes()); // compression: 0 (Stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes()); // compressed size
        out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory entry (46 bytes + filename)
        central_dir.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // Stored
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let entry_count = entries.len() as u16;
    out.extend_from_slice(&central_dir);

    // End of Central Directory record (22 bytes)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

fn stream_zip_entries(
    state: &AppState,
    zip_name: &str,
    entries: Vec<db::DriveZipEntry>,
) -> Response {
    let mut decrypted = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = state.blob_dir.join(&entry.stored_blob_name);
        if let Ok(ct) = fs::read(&path)
            && let Ok(pt) = crypto::decrypt_bytes(&ct, &entry.nonce_hex, &state.master_key)
        {
            decrypted.push((entry.rel_path, pt));
        }
    }
    let archive = build_zip_archive(&decrypted);
    let zip_filename = format!("{}.zip", zip_name);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::content_disposition(&zip_filename),
        )
        .header("X-Content-Type-Options", "nosniff")
        .body(axum::body::Body::from(archive))
        .unwrap()
}

pub async fn drive_zip_root_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
) -> Response {
    drive_zip_folder_inner(state, headers, drive_id, None).await
}

pub async fn drive_zip_folder_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    drive_zip_folder_inner(state, headers, drive_id, Some(folder_id)).await
}

async fn drive_zip_folder_inner(
    state: AppState,
    headers: HeaderMap,
    drive_id: String,
    folder_id: Option<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let (drive, role, zip_name, entries) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None)
        else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
            return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
        }
        if drive.preview_only && role == DriveRole::ReadOnly {
            return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id))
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
            return Redirect::to(&drive_target_url(&drive_id, folder_id.as_deref()))
                .into_response();
        }
        let zname = if let Some(ref fid) = folder_id {
            db::get_subfolder_by_id(&conn, &drive_id, fid)
                .ok()
                .flatten()
                .map(|f| f.name)
                .unwrap_or_else(|| drive.name.clone())
        } else {
            drive.name.clone()
        };
        let entries = db::collect_folder_zip_entries(&conn, &drive_id, folder_id.as_deref(), "")
            .unwrap_or_default();
        (drive, role, zname, entries)
    };
    let _ = (drive, role);
    stream_zip_entries(&state, &zip_name, entries)
}

pub async fn drive_zip_selected_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<ZipSelectedForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let file_ids: Vec<String> = form
        .file_ids
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if file_ids.is_empty() {
        return Redirect::to(&format!("/drives/{}?err=empty_file", drive_id)).into_response();
    }
    let (zip_name, entries) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None)
        else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
            return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
        }
        if drive.preview_only && role == DriveRole::ReadOnly {
            return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id))
                .into_response();
        }
        let entries =
            db::collect_selected_zip_entries(&conn, &drive_id, &file_ids).unwrap_or_default();
        (format!("{}_selected", drive.name), entries)
    };
    stream_zip_entries(&state, &zip_name, entries)
}
