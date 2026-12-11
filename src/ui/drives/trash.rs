use super::*;

pub async fn drive_trash_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(drive_id): Path<String>,
    Query(q): Query<DriveQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/trash", drive_id)).into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let (drive, trash_folders, trash_files) = {
        let conn = state.db.lock().unwrap();
        let Some(drive) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None)
        else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        if !role.can_edit() {
            return Redirect::to(&format!("/drives/{}?err=forbidden", drive_id)).into_response();
        }
        let (tf, tfl) = db::list_drive_trash(&conn, &drive_id).unwrap_or_default();
        (drive, tf, tfl)
    };
    render_html(DriveTrashTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        drive,
        trash_folders,
        trash_files,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn drive_file_restore_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/trash", drive_id)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("/drives/{}/trash?err=forbidden", drive_id)).into_response();
    }
    match db::restore_drive_file(&conn, &drive_id, &file_id, user.id) {
        Ok(true) => {
            Redirect::to(&format!("/drives/{}/trash?ok=trash_restored", drive_id)).into_response()
        }
        _ => {
            Redirect::to(&format!("/drives/{}/trash?err=file_not_found", drive_id)).into_response()
        }
    }
}

pub async fn drive_folder_restore_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}/trash", drive_id)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("/drives/{}/trash?err=forbidden", drive_id)).into_response();
    }
    match db::restore_drive_folder(&conn, &drive_id, &folder_id, user.id) {
        Ok(true) => {
            Redirect::to(&format!("/drives/{}/trash?ok=trash_restored", drive_id)).into_response()
        }
        _ => Redirect::to(&format!("/drives/{}/trash?err=folder_not_found", drive_id))
            .into_response(),
    }
}
