use super::*;

pub async fn drives_list_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (state_ver, drives, departments) = {
        let conn = state.db.lock().unwrap();
        let ver = db::get_drives_state_version(&conn, None);
        if let Some(client_ver) = headers.get("X-State-Ver").and_then(|v| v.to_str().ok())
            && client_ver.trim().parse::<i64>().ok() == Some(ver)
        {
            return StatusCode::NO_CONTENT.into_response();
        }
        let list = db::list_accessible_drives(&conn, &user).unwrap_or_default();
        let depts = db::list_departments(&conn).unwrap_or_default();
        (ver, list, depts)
    };

    let drive_views = drives
        .into_iter()
        .map(|d| DriveSummaryView {
            id: d.id,
            name: d.name,
            previous_name: d.previous_name,
            description: d.description,
            has_password: d.has_password,
            preview_only: d.preview_only,
            current_revision: d.current_revision,
            is_locked: d.is_locked,
            file_count: d.file_count,
            size_display: format_bytes(d.total_bytes),
            departments_summary: d.departments_summary,
            user_role: d.user_role,
        })
        .collect();

    let can_create = user.role == "admin" || user.role == "officer";

    render_html(DrivesListTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drives: drive_views,
        departments,
        can_create,
        state_ver,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn create_drive_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateDriveForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return Redirect::to("/drives?err=forbidden").into_response();
    }

    let name = form.name.trim();
    if name.is_empty() {
        return Redirect::to("/drives?err=empty_drive_name").into_response();
    }

    let default_role = DriveRole::from_str(&form.department_role).unwrap_or(DriveRole::Contribute);
    let dept_roles: Vec<(String, DriveRole)> = form
        .departments
        .split([',', '\u{060C}'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|d| (d.to_string(), default_role))
        .collect();

    let pw_hash = if !form.password.trim().is_empty() {
        match crypto::hash_pin(form.password.trim()) {
            Ok(h) => Some(h),
            Err(_) => return Redirect::to("/drives?err=pw_hash_failed").into_response(),
        }
    } else {
        None
    };

    let drive_id = crypto::generate_short_code(7);
    let preview_only = form.preview_only.as_deref() == Some("1");
    let quota_bytes: Option<i64> = form
        .quota_mb
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&mb| mb > 0)
        .map(|mb| mb.saturating_mul(1024 * 1024));

    {
        let conn = state.db.lock().unwrap();
        if db::create_shared_drive(
            &conn,
            &drive_id,
            name,
            &form.description,
            user.id,
            pw_hash.as_deref(),
            preview_only,
            &dept_roles,
        )
        .is_err()
        {
            return Redirect::to("/drives?err=db_error").into_response();
        }
        if let Some(qb) = quota_bytes {
            let _ = conn.execute(
                "UPDATE shared_drives SET quota_bytes = ?1 WHERE id = ?2",
                rusqlite::params![qb, drive_id],
            );
        }
    }

    Redirect::to(&format!("/drives/{}?ok=drive_created", drive_id)).into_response()
}

pub async fn drive_root_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(drive_id): Path<String>,
    Query(q): Query<DriveQuery>,
) -> Response {
    render_drive_folder(state, headers, addr, drive_id, None, q).await
}

pub async fn drive_folder_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((drive_id, folder_id)): Path<(String, String)>,
    Query(q): Query<DriveQuery>,
) -> Response {
    render_drive_folder(state, headers, addr, drive_id, Some(folder_id), q).await
}

async fn render_drive_folder(
    state: AppState,
    headers: HeaderMap,
    addr: SocketAddr,
    drive_id: String,
    folder_id: Option<String>,
    q: DriveQuery,
) -> Response {
    let next_path = drive_target_url(&drive_id, folder_id.as_deref());
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", next_path)).into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);

    let (drive, role, current_folder, locked_folder) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let cur_fld = if let Some(ref fid) = folder_id {
            match db::get_subfolder_by_id(&conn, &drive_id, fid).unwrap_or(None) {
                Some(f) => Some(f),
                None => {
                    return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id))
                        .into_response();
                }
            }
        } else {
            None
        };
        let locked_anc = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            folder_id.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, cur_fld, locked_anc)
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

    if let Some(locked_fld) = locked_folder {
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

    let (state_ver, breadcrumbs, folders, all_folders, files, events, used_bytes, trash_count) = {
        let conn = state.db.lock().unwrap();
        let ver = db::get_drives_state_version(&conn, Some(&drive_id));
        if let Some(client_ver) = headers.get("X-State-Ver").and_then(|v| v.to_str().ok())
            && client_ver.trim().parse::<i64>().ok() == Some(ver)
        {
            return StatusCode::NO_CONTENT.into_response();
        }
        let (bc, flds, fls) =
            db::list_folder_contents(&conn, &drive_id, folder_id.as_deref()).unwrap_or_default();
        let all_flds = db::list_all_drive_folders(&conn, &drive_id).unwrap_or_default();
        let evs = db::list_drive_events(&conn, &drive_id, 25).unwrap_or_default();
        let used = db::get_drive_used_bytes(&conn, &drive_id).unwrap_or(0);
        let (tf, tfl) = db::list_drive_trash(&conn, &drive_id).unwrap_or_default();
        (
            ver,
            bc,
            flds,
            all_flds,
            fls,
            evs,
            used,
            tf.len() + tfl.len(),
        )
    };

    let file_views = files
        .into_iter()
        .map(|f| DriveFileView {
            id: f.id,
            name: f.name,
            current_version: f.current_version,
            mime_type: f.mime_type,
            size_display: format_bytes(f.file_size_bytes),
            download_count: f.download_count,
            preview_count: f.preview_count,
            is_quarantined: f.is_quarantined,
            security_status: f.security_status,
            security_flags: f.security_flags,
            uploaded_by_name: f.uploaded_by_name,
            updated_at: f.updated_at,
            checked_out_by: f.checked_out_by,
            checked_out_by_name: f.checked_out_by_name,
            checked_out_at: f.checked_out_at,
        })
        .collect();

    let can_download = !drive.preview_only || role != DriveRole::ReadOnly;
    let quota_size_display = drive.quota_bytes.map(format_bytes);
    let quota_pct = match drive.quota_bytes {
        Some(q) if q > 0 => ((used_bytes as f64 / q as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as i64,
        _ => 0,
    };
    let current_user_id = user.id;

    render_html(DriveViewTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        max_upload_mb: state.max_upload_mb,
        user_role: role.as_str().to_string(),
        can_upload: role.can_upload(),
        can_mkdir: role.can_mkdir(),
        can_edit: role.can_edit(),
        can_manage: role.can_manage(),
        can_download,
        current_folder_id: folder_id.unwrap_or_default(),
        current_folder,
        breadcrumbs,
        folders,
        all_folders,
        files: file_views,
        events,
        used_size_display: format_bytes(used_bytes),
        quota_size_display,
        quota_pct,
        trash_count,
        current_user_id,
        state_ver,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}
