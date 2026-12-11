use super::*;

pub async fn drive_unlock_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<UnlockDriveForm>,
) -> Response {
    let default_url = format!("/drives/{}", drive_id);
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };

    let drive = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        if db::resolve_user_drive_role(&conn, &drive_id, &user)
            .unwrap_or(None)
            .is_none()
        {
            return Redirect::to("/drives?err=forbidden").into_response();
        }
        d
    };

    if drive.is_locked {
        return Redirect::to(&append_query(&redirect_to, "err", "drive_locked")).into_response();
    }

    let valid = match &drive.password_hash {
        Some(h) => crypto::verify_pin(form.password.trim(), h),
        None => true,
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_drive_unlock_attempt(&conn, &drive_id, user.id, valid);
    }

    if !valid {
        return Redirect::to(&append_query(&redirect_to, "err", "invalid_drive_pw"))
            .into_response();
    }

    let exp_unix = (Utc::now() + Duration::minutes(30)).timestamp();
    let token = crypto::sign_drive_unlock_token(&drive_id, user.id, exp_unix, &state.master_key);
    let cookie_val = format!(
        "{}={}; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=1800",
        drive_cookie_name(&drive_id),
        token,
        drive_id
    );

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .header(header::SET_COOKIE, cookie_val)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn drive_lock_handler(Path(drive_id): Path<String>) -> Response {
    let clear_cookie = format!(
        "{}=; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=0",
        drive_cookie_name(&drive_id),
        drive_id
    );
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, format!("/drives/{}", drive_id))
        .header(header::SET_COOKIE, clear_cookie)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn drive_reset_lock_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let conn = state.db.lock().unwrap();
    let Some(role) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
        return Redirect::to("/drives?err=forbidden").into_response();
    };
    if !role.can_manage() {
        return Redirect::to(&format!("/drives/{}?err=forbidden", drive_id)).into_response();
    }

    if db::reset_drive_lock(&conn, &drive_id, user.id).is_err() {
        return Redirect::to(&format!("/drives/{}?err=db_error", drive_id)).into_response();
    }

    Redirect::to(&format!("/drives/{}?ok=drive_unlocked", drive_id)).into_response()
}

pub async fn folder_unlock_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
    Form(form): Form<UnlockDriveForm>,
) -> Response {
    let default_url = drive_target_url(&drive_id, Some(&folder_id));
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };

    let (drive, folder) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        if db::resolve_user_drive_role(&conn, &drive_id, &user)
            .unwrap_or(None)
            .is_none()
        {
            return Redirect::to("/drives?err=forbidden").into_response();
        }
        let Some(fld) = db::get_subfolder_by_id(&conn, &drive_id, &folder_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id))
                .into_response();
        };
        (d, fld)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&redirect_to).into_response();
    }

    let valid = match &folder.password_hash {
        Some(h) => crypto::verify_pin(form.password.trim(), h),
        None => true,
    };

    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_folder_unlock_attempt(
            &conn,
            &drive_id,
            &folder_id,
            &folder.name,
            user.id,
            valid,
        );
    }

    if !valid {
        return Redirect::to(&append_query(&redirect_to, "err", "invalid_folder_pw"))
            .into_response();
    }

    let exp_unix = (Utc::now() + Duration::minutes(30)).timestamp();
    let scope = format!("fld:{}", folder_id);
    let token = crypto::sign_drive_unlock_token(&scope, user.id, exp_unix, &state.master_key);
    let cookie_val = format!(
        "{}={}; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=1800",
        folder_cookie_name(&folder_id),
        token,
        drive_id
    );

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .header(header::SET_COOKIE, cookie_val)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn folder_lock_handler(Path((drive_id, folder_id)): Path<(String, String)>) -> Response {
    let clear_cookie = format!(
        "{}=; Path=/drives/{}; HttpOnly; SameSite=Lax; Max-Age=0",
        folder_cookie_name(&folder_id),
        drive_id
    );
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(
            header::LOCATION,
            format!("/drives/{}?ok=folder_locked", drive_id),
        )
        .header(header::SET_COOKIE, clear_cookie)
        .body(axum::body::Body::empty())
        .unwrap()
}
