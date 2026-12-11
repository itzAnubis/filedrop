use super::*;

pub async fn drive_rename_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<RenameForm>,
) -> Response {
    let redirect_to =
        sanitize_return_to(&form.return_to, &drive_id, &format!("/drives/{}", drive_id));
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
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

    if !role.can_edit() {
        return Redirect::to(&append_query(&redirect_to, "err", "forbidden")).into_response();
    }
    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }

    let clean_name = form.name.trim();
    if clean_name.is_empty() || clean_name.chars().count() > 80 {
        return Redirect::to(&append_query(&redirect_to, "err", "empty_drive_name"))
            .into_response();
    }

    let ok = {
        let conn = state.db.lock().unwrap();
        db::rename_shared_drive(&conn, &drive_id, clean_name, user.id).unwrap_or(false)
    };
    if ok {
        Redirect::to(&append_query(&redirect_to, "ok", "drive_renamed")).into_response()
    } else {
        Redirect::to(&append_query(&redirect_to, "err", "rename_failed")).into_response()
    }
}

pub async fn drive_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/drives").into_response();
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

    if !role.can_manage() {
        return Redirect::to("/drives?err=forbidden").into_response();
    }
    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }

    let ok = {
        let conn = state.db.lock().unwrap();
        db::delete_shared_drive(&conn, &drive_id, user.id).unwrap_or(false)
    };
    if ok {
        Redirect::to("/drives?ok=drive_deleted").into_response()
    } else {
        Redirect::to("/drives?err=db_error").into_response()
    }
}

pub async fn drive_mkdir_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(drive_id): Path<String>,
    Form(form): Form<MkdirForm>,
) -> Response {
    let parent_opt = if form.parent_id.trim().is_empty() {
        None
    } else {
        Some(form.parent_id.trim().to_string())
    };
    let back_url = drive_target_url(&drive_id, parent_opt.as_deref());

    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", back_url)).into_response();
    };

    let (drive, role, locked_anc) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            parent_opt.as_deref(),
            user.id,
            &headers,
            &state.master_key,
        );
        (d, r, locked)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if locked_anc.is_some() {
        return Redirect::to(&back_url).into_response();
    }
    if !role.can_mkdir() {
        return Redirect::to(&format!("{}?err=forbidden", back_url)).into_response();
    }

    let raw_pw = form.folder_password.trim();
    let pw_hash = if !raw_pw.is_empty() {
        if raw_pw.chars().count() < 4 {
            return Redirect::to(&format!("{}?err=weak_folder_pw", back_url)).into_response();
        }
        match crypto::hash_pin(raw_pw) {
            Ok(h) => Some(h),
            Err(_) => {
                return Redirect::to(&format!("{}?err=pw_hash_failed", back_url)).into_response();
            }
        }
    } else {
        None
    };

    let folder_id = crypto::generate_short_code(8);
    {
        let conn = state.db.lock().unwrap();
        if db::create_subfolder(
            &conn,
            &drive_id,
            &folder_id,
            parent_opt.as_deref(),
            &form.name,
            pw_hash.as_deref(),
            user.id,
        )
        .is_err()
        {
            return Redirect::to(&format!("{}?err=mkdir_failed", back_url)).into_response();
        }
    }

    Redirect::to(&format!("{}?ok=folder_created", back_url)).into_response()
}

pub async fn folder_rename_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
    Form(form): Form<RenameForm>,
) -> Response {
    let default_url = drive_target_url(&drive_id, Some(&folder_id));
    let redirect_to = sanitize_return_to(&form.return_to, &drive_id, &default_url);
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next={}", redirect_to)).into_response();
    };

    let (drive, role, locked_anc, parent_url) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(fld) = db::get_subfolder_by_id(&conn, &drive_id, &folder_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id))
                .into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            Some(&folder_id),
            user.id,
            &headers,
            &state.master_key,
        );
        let p_url = drive_target_url(&drive_id, fld.parent_id.as_deref());
        (d, r, locked, p_url)
    };

    let target_url = if form.return_to.trim().is_empty() {
        parent_url
    } else {
        redirect_to
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if locked_anc.is_some() {
        return Redirect::to(&drive_target_url(&drive_id, Some(&folder_id))).into_response();
    }
    if !role.can_edit() {
        return Redirect::to(&append_query(&target_url, "err", "forbidden")).into_response();
    }

    let ok = {
        let conn = state.db.lock().unwrap();
        db::rename_subfolder(&conn, &drive_id, &folder_id, &form.name, user.id).unwrap_or(false)
    };
    if ok {
        Redirect::to(&append_query(&target_url, "ok", "folder_renamed")).into_response()
    } else {
        Redirect::to(&append_query(&target_url, "err", "rename_failed")).into_response()
    }
}

pub async fn folder_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((drive_id, folder_id)): Path<(String, String)>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/drives/{}", drive_id)).into_response();
    };

    let (drive, role, locked_anc, parent_url) = {
        let conn = state.db.lock().unwrap();
        let Some(d) = db::get_drive_by_id(&conn, &drive_id).unwrap_or(None) else {
            return Redirect::to("/drives?err=drive_not_found").into_response();
        };
        let Some(r) = db::resolve_user_drive_role(&conn, &drive_id, &user).unwrap_or(None) else {
            return Redirect::to("/drives?err=forbidden").into_response();
        };
        let Some(fld) = db::get_subfolder_by_id(&conn, &drive_id, &folder_id).unwrap_or(None)
        else {
            return Redirect::to(&format!("/drives/{}?err=folder_not_found", drive_id))
                .into_response();
        };
        let locked = find_locked_ancestor_folder(
            &conn,
            &drive_id,
            Some(&folder_id),
            user.id,
            &headers,
            &state.master_key,
        );
        let p_url = drive_target_url(&drive_id, fld.parent_id.as_deref());
        (d, r, locked, p_url)
    };

    if !is_drive_unlocked(&drive, user.id, &headers, &state.master_key) {
        return Redirect::to(&format!("/drives/{}", drive_id)).into_response();
    }
    if locked_anc.is_some() {
        return Redirect::to(&drive_target_url(&drive_id, Some(&folder_id))).into_response();
    }
    if !role.can_edit() {
        return Redirect::to(&append_query(&parent_url, "err", "forbidden")).into_response();
    }

    let deleted_parent = {
        let conn = state.db.lock().unwrap();
        db::delete_subfolder(&conn, &drive_id, &folder_id, user.id).unwrap_or(None)
    };
    match deleted_parent {
        Some(pid) => Redirect::to(&append_query(
            &drive_target_url(&drive_id, pid.as_deref()),
            "ok",
            "folder_deleted",
        ))
        .into_response(),
        None => Redirect::to(&append_query(&parent_url, "err", "folder_not_found")).into_response(),
    }
}
