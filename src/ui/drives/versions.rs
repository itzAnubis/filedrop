use super::*;

pub async fn drive_file_versions_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path((drive_id, file_id)): Path<(String, String)>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!(
            "/login?next=/drives/{}/files/{}/versions",
            drive_id, file_id
        ))
        .into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let (drive, role, file_name, folder_id, versions) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None)
        else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some((fname, fid, vers)) =
            db::list_drive_file_versions(&conn, &drive_id, &file_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=file_not_found", drive_id))
                .into_response();
        };
        (drive, role, fname, fid, vers)
    };
    let back_url = drive_target_url(&drive_id, folder_id.as_deref());
    let can_download = !drive.preview_only || role != DriveRole::ReadOnly;
    render_html(DriveVersionsTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        file_id,
        file_name,
        back_url,
        can_edit: role.can_edit(),
        can_download,
        versions,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn drive_file_version_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id, version_num)): Path<(String, String, i64)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let blob_info = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None)
        else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if drive.preview_only && role == DriveRole::ReadOnly {
            return Redirect::to(&format!("/drives/{}?err=preview_only_drive", drive_id))
                .into_response();
        }
        let Some(info) =
            db::get_drive_file_version_for_download(&conn, &drive_id, &file_id, version_num)
                .unwrap_or(None)
        else {
            return (StatusCode::NOT_FOUND, "Version not found").into_response();
        };
        info
    };
    let blob_path = state.blob_dir.join(&blob_info.stored_blob_name);
    let Ok(body) = crate::http_stream::read_blob_body(
        blob_path,
        blob_info.nonce_hex.clone(),
        state.master_key,
    ) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };
    let version_name = format!("v{}_{}", blob_info.version_num, blob_info.name);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, blob_info.mime_type)
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::content_disposition(&version_name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .body(body.into_body())
        .unwrap()
}

pub async fn drive_file_version_rollback_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id, version_num)): Path<(String, String, i64)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!(
            "/drives/{}/files/{}/versions?err=forbidden",
            drive_id, file_id
        ))
        .into_response();
    }
    match db::rollback_drive_file_version(&conn, &drive_id, &file_id, version_num, user.id) {
        Ok(true) => Redirect::to(&format!(
            "/drives/{}/files/{}/versions?ok=version_restored",
            drive_id, file_id
        ))
        .into_response(),
        _ => Redirect::to(&format!(
            "/drives/{}/files/{}/versions?err=file_not_found",
            drive_id, file_id
        ))
        .into_response(),
    }
}
