use super::*;

pub async fn drive_file_move_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
    Form(form): Form<MoveFileForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_edit() {
        return Redirect::to(&format!("{}?err=forbidden", redirect_to)).into_response();
    }
    let dest = if form.dest_folder_id.trim().is_empty() {
        None
    } else {
        Some(form.dest_folder_id.trim())
    };
    match db::move_drive_file(&conn, &drive_id, &file_id, dest, user.id) {
        Ok(true) => Redirect::to(&format!("{}?ok=file_moved", redirect_to)).into_response(),
        _ => Redirect::to(&format!("{}?err=file_not_found", redirect_to)).into_response(),
    }
}

pub async fn drive_file_checkout_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
    Form(form): Form<ReturnToForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_upload() {
        return Redirect::to(&format!("{}?err=forbidden", redirect_to)).into_response();
    }
    match db::checkout_drive_file(&conn, &drive_id, &file_id, user.id) {
        Ok(Ok(())) => {
            Redirect::to(&format!("{}?ok=file_checked_out_ok", redirect_to)).into_response()
        }
        _ => Redirect::to(&format!("{}?err=file_checked_out", redirect_to)).into_response(),
    }
}

pub async fn drive_file_checkin_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, file_id)): Path<(String, String)>,
    Form(form): Form<ReturnToForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };
    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    let is_mgr = role.can_manage() || user.role == "admin";
    match db::checkin_drive_file(&conn, &drive_id, &file_id, user.id, is_mgr) {
        Ok(true) => Redirect::to(&format!("{}?ok=file_checked_in", redirect_to)).into_response(),
        _ => Redirect::to(&format!("{}?err=forbidden", redirect_to)).into_response(),
    }
}
