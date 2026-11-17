use super::{render_html, translate_flash};
use crate::{
    auth::{extract_auth_user, extract_client_ip, is_rtl_request},
    crypto, db,
    state::AppState,
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use serde::Deserialize;
use std::{fs, net::SocketAddr};
use uuid::Uuid;

#[derive(Deserialize, Default)]
pub struct ProgramsQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
    pub folder: Option<String>,
    pub sort: Option<String>,
    pub cat: Option<String>,
}

#[derive(Deserialize)]
pub struct ProgramMkdirForm {
    pub name: String,
    #[serde(default)]
    pub parent_id: String,
}

#[derive(Template)]
#[template(path = "programs.html")]
pub struct ProgramsTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub is_admin: bool,
    pub current_folder_id: String,
    pub breadcrumbs: Vec<db::ProgramBreadcrumb>,
    pub folders: Vec<db::ProgramFolderRecord>,
    pub all_folders: Vec<db::ProgramFolderOption>,
    pub categories: Vec<String>,
    pub selected_sort: String,
    pub selected_cat: String,
    pub programs: Vec<db::ProgramRecord>,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

fn programs_redirect_url(folder_id: Option<&str>, key: &str, val: &str) -> String {
    match folder_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(fid) => format!("/programs?folder={}&{}={}", fid, key, val),
        None => format!("/programs?{}={}", key, val),
    }
}

pub async fn programs_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<ProgramsQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/programs").into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let is_admin = user.role == "admin";

    let current_folder_id = q
        .folder
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    let folder_opt = if current_folder_id.is_empty() {
        None
    } else {
        Some(current_folder_id.as_str())
    };
    let selected_sort = q
        .sort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("name_asc")
        .to_string();
    let selected_cat = q
        .cat
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    let cat_opt = if selected_cat.is_empty() {
        None
    } else {
        Some(selected_cat.as_str())
    };

    let (breadcrumbs, folder_name, folders, all_folders, categories, programs) = {
        let conn = state.db.lock().unwrap();
        let (bc, folder_name) = if let Some(fid) = folder_opt {
            let Some(fld) = db::get_program_folder_by_id(&conn, fid).unwrap_or(None) else {
                return Redirect::to("/programs?err=folder_not_found").into_response();
            };
            (
                db::get_program_folder_breadcrumbs(&conn, fid).unwrap_or_default(),
                Some(fld.name),
            )
        } else {
            (Vec::new(), None)
        };
        let flds = db::list_program_subfolders(&conn, folder_opt, &selected_sort).unwrap_or_default();
        let all_f = db::list_all_program_folder_options(&conn).unwrap_or_default();
        let cats = db::list_program_categories(&conn).unwrap_or_default();
        let progs =
            db::list_programs_filtered(&conn, folder_opt, cat_opt, &selected_sort).unwrap_or_default();

        if !headers.contains_key("HX-Request") {
            let (target_id, details) = match (folder_opt, folder_name.as_deref()) {
                (Some(fid), Some(name)) => (
                    format!("PROG_FOLDER:{}", fid),
                    format!("Viewed Programs folder '{}'", name),
                ),
                _ => (
                    "PROGRAMS_PAGE".to_string(),
                    "Viewed Programs library".to_string(),
                ),
            };
            let _ = db::log_audit_event(
                &conn,
                &target_id,
                Some(user.id),
                &client_ip,
                "VIEW",
                &details,
            );
        }

        (bc, folder_name, flds, all_f, cats, progs)
    };
    let _ = folder_name;

    render_html(ProgramsTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        is_admin,
        current_folder_id,
        breadcrumbs,
        folders,
        all_folders,
        categories,
        selected_sort,
        selected_cat,
        programs,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn programs_mkdir_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<ProgramMkdirForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/programs").into_response();
    };
    if user.role != "admin" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Only administrators can create program folders",
        )
            .into_response();
    }

    let client_ip = extract_client_ip(&headers, addr);
    let parent_opt = if form.parent_id.trim().is_empty() {
        None
    } else {
        Some(form.parent_id.trim())
    };
    let clean_name = form.name.trim();
    if clean_name.is_empty() {
        return Redirect::to(&programs_redirect_url(parent_opt, "err", "mkdir_failed"))
            .into_response();
    }

    let new_id = crypto::generate_short_code(7);
    let conn = state.db.lock().unwrap();
    if db::create_program_folder(&conn, &new_id, parent_opt, clean_name, user.id).is_err() {
        return Redirect::to(&programs_redirect_url(parent_opt, "err", "mkdir_failed"))
            .into_response();
    }
    let _ = db::log_audit_event(
        &conn,
        &format!("PROG_FOLDER:{}", new_id),
        Some(user.id),
        &client_ip,
        "UPLOAD",
        &format!("Created program folder '{}'", clean_name),
    );

    Redirect::to(&programs_redirect_url(
        parent_opt,
        "ok",
        "program_folder_created",
    ))
    .into_response()
}

pub async fn programs_folder_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(folder_id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/programs").into_response();
    };
    if user.role != "admin" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Only administrators can delete program folders",
        )
            .into_response();
    }

    let client_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();
    let folder_name = db::get_program_folder_by_id(&conn, &folder_id)
        .ok()
        .flatten()
        .map(|f| f.name)
        .unwrap_or_else(|| folder_id.clone());
    match db::soft_delete_program_folder(&conn, &folder_id).unwrap_or(None) {
        Some(parent_opt) => {
            let _ = db::log_audit_event(
                &conn,
                &format!("PROG_FOLDER:{}", folder_id),
                Some(user.id),
                &client_ip,
                "SOFT_DELETED",
                &format!("Deleted program folder '{}' and its contents", folder_name),
            );
            Redirect::to(&programs_redirect_url(
                parent_opt.as_deref(),
                "ok",
                "program_folder_deleted",
            ))
            .into_response()
        }
        None => Redirect::to("/programs?err=folder_not_found").into_response(),
    }
}

pub async fn programs_upload_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    mut multipart: Multipart,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/programs").into_response();
    };
    if user.role != "admin" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Only administrators can upload programs",
        )
            .into_response();
    }

    let client_ip = extract_client_ip(&headers, addr);
    let is_rtl = is_rtl_request(&headers);
    let mut folder_id = String::new();
    let mut title = String::new();
    let mut category = String::new();
    let mut version = String::new();
    let mut description = String::new();
    let mut files_to_upload: Vec<(String, Vec<u8>)> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "folder_id" => {
                if let Ok(v) = field.text().await {
                    folder_id = v.trim().to_string();
                }
            }
            "title" => {
                if let Ok(v) = field.text().await {
                    title = v.trim().to_string();
                }
            }
            "category" => {
                if let Ok(v) = field.text().await {
                    category = v.trim().to_string();
                }
            }
            "version" => {
                if let Ok(v) = field.text().await {
                    version = v.trim().to_string();
                }
            }
            "description" => {
                if let Ok(v) = field.text().await {
                    description = v.trim().to_string();
                }
            }
            "file" | "files" => {
                let fname = field.file_name().unwrap_or("installer.bin").to_string();
                if let Ok(bytes) = field.bytes().await
                    && !bytes.is_empty()
                {
                    files_to_upload.push((fname, bytes.to_vec()));
                }
            }
            _ => {}
        }
    }

    let folder_opt = if folder_id.is_empty() {
        None
    } else {
        Some(folder_id.as_str())
    };

    if files_to_upload.is_empty() {
        return Redirect::to(&programs_redirect_url(folder_opt, "err", "empty_file"))
            .into_response();
    }

    if category.is_empty() {
        category = if is_rtl {
            "أدوات عامة".to_string()
        } else {
            "Utilities".to_string()
        };
    }

    let total_files = files_to_upload.len();
    for (idx, (filename, file_bytes)) in files_to_upload.into_iter().enumerate() {
        let prog_title = if total_files == 1 && !title.is_empty() {
            title.clone()
        } else if !title.is_empty() && total_files > 1 {
            format!("{} ({})", title, idx + 1)
        } else {
            filename.clone()
        };

        let Ok(report) = crypto::inspect_file_security(&filename, &file_bytes) else {
            return Redirect::to(&programs_redirect_url(folder_opt, "err", "blocked_file"))
                .into_response();
        };

        let sha256_hash = crypto::sha256_hex(&file_bytes);
        let Ok((ciphertext, nonce_hex)) = crypto::encrypt_bytes(&file_bytes, &state.master_key)
        else {
            return Redirect::to(&programs_redirect_url(folder_opt, "err", "encrypt_failed"))
                .into_response();
        };

        let blob_name = format!("prog_{}.enc", Uuid::new_v4());
        let blob_path = state.blob_dir.join(&blob_name);
        if fs::write(&blob_path, &ciphertext).is_err() {
            return Redirect::to(&programs_redirect_url(folder_opt, "err", "disk_error"))
                .into_response();
        }

        let prog_id = crypto::generate_short_code(7);
        let conn = state.db.lock().unwrap();
        if db::create_program(
            &conn,
            &db::NewProgram {
                id: &prog_id,
                folder_id: folder_opt,
                title: &prog_title,
                category: &category,
                version: &version,
                description: &description,
                original_filename: &filename,
                mime_type: &report.mime_type,
                file_size_bytes: file_bytes.len() as i64,
                stored_blob_name: &blob_name,
                sha256_hash: &sha256_hash,
                nonce_hex: &nonce_hex,
                uploaded_by: user.id,
            },
        )
        .is_err()
        {
            let _ = fs::remove_file(&blob_path);
            return Redirect::to(&programs_redirect_url(folder_opt, "err", "db_error"))
                .into_response();
        }
        let _ = db::log_audit_event(
            &conn,
            &format!("PROG:{}", prog_id),
            Some(user.id),
            &client_ip,
            "UPLOAD",
            &format!(
                "Published program '{}' ({}, {} bytes, category='{}')",
                prog_title,
                filename,
                file_bytes.len(),
                category
            ),
        );
    }

    Redirect::to(&programs_redirect_url(folder_opt, "ok", "program_uploaded")).into_response()
}

pub async fn programs_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/programs/{}/download", id)).into_response();
    };

    let client_ip = extract_client_ip(&headers, addr);
    let prog = {
        let conn = state.db.lock().unwrap();
        let Some(p) = db::get_program_by_id(&conn, &id).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Program not found").into_response();
        };
        let _ = db::record_program_download(&conn, &id);
        let _ = db::log_audit_event(
            &conn,
            &format!("PROG:{}", id),
            Some(user.id),
            &client_ip,
            "DOWNLOAD_OK",
            &format!("Downloaded program '{}' ({})", p.title, p.original_filename),
        );
        p
    };

    let blob_path = state.blob_dir.join(&prog.stored_blob_name);
    let Ok(ciphertext) = fs::read(&blob_path) else {
        return (StatusCode::NOT_FOUND, "Encrypted installer missing").into_response();
    };
    let Ok(plaintext) = crypto::decrypt_bytes(&ciphertext, &prog.nonce_hex, &state.master_key)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
    };

    let safe_name = prog.original_filename.replace('"', "_");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", safe_name),
        )
        .header("X-Content-Type-Options", "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}

pub async fn programs_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/programs").into_response();
    };
    if user.role != "admin" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Only administrators can delete programs",
        )
            .into_response();
    }

    let client_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();
    let existing = db::get_program_by_id(&conn, &id).ok().flatten();
    let folder_id = existing.as_ref().and_then(|p| p.folder_id.clone());
    let title = existing
        .map(|p| p.title)
        .unwrap_or_else(|| id.clone());
    if db::soft_delete_program(&conn, &id).unwrap_or(false) {
        let _ = db::log_audit_event(
            &conn,
            &format!("PROG:{}", id),
            Some(user.id),
            &client_ip,
            "SOFT_DELETED",
            &format!("Deleted program '{}'", title),
        );
        Redirect::to(&programs_redirect_url(
            folder_id.as_deref(),
            "ok",
            "program_deleted",
        ))
        .into_response()
    } else {
        Redirect::to("/programs?err=program_not_found").into_response()
    }
}
