use super::{render_html, translate_flash, DashboardQuery};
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
};
use std::{fs, net::SocketAddr};
use uuid::Uuid;

#[derive(Template)]
#[template(path = "programs.html")]
pub struct ProgramsTemplate {
    pub is_rtl: bool,
    pub client_ip: String,
    pub current_user: Option<db::UserRecord>,
    pub is_admin: bool,
    pub programs: Vec<db::ProgramRecord>,
    pub flash_ok: Option<String>,
    pub flash_err: Option<String>,
}

pub async fn programs_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/programs").into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let is_admin = user.role == "admin";

    let programs = {
        let conn = state.db.lock().unwrap();
        db::list_programs(&conn).unwrap_or_default()
    };

    render_html(ProgramsTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        is_admin,
        programs,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn programs_upload_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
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

    let mut title = String::new();
    let mut category = "Utilities".to_string();
    let mut version = String::new();
    let mut description = String::new();
    let mut filename = String::new();
    let mut file_bytes: Vec<u8> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "title" => {
                if let Ok(v) = field.text().await {
                    title = v.trim().to_string();
                }
            }
            "category" => {
                if let Ok(v) = field.text().await
                    && !v.trim().is_empty()
                {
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
            "file" => {
                filename = field.file_name().unwrap_or("installer.bin").to_string();
                if let Ok(bytes) = field.bytes().await {
                    file_bytes = bytes.to_vec();
                }
            }
            _ => {}
        }
    }

    if file_bytes.is_empty() {
        return Redirect::to("/programs?err=empty_file").into_response();
    }
    if title.is_empty() {
        title = filename.clone();
    }

    let Ok(report) = crypto::inspect_file_security(&filename, &file_bytes) else {
        return Redirect::to("/programs?err=blocked_file").into_response();
    };

    let sha256_hash = crypto::sha256_hex(&file_bytes);
    let Ok((ciphertext, nonce_hex)) = crypto::encrypt_bytes(&file_bytes, &state.master_key) else {
        return Redirect::to("/programs?err=encrypt_failed").into_response();
    };

    let blob_name = format!("prog_{}.enc", Uuid::new_v4());
    let blob_path = state.blob_dir.join(&blob_name);
    if fs::write(&blob_path, &ciphertext).is_err() {
        return Redirect::to("/programs?err=disk_error").into_response();
    }

    let prog_id = crypto::generate_short_code(7);
    let conn = state.db.lock().unwrap();
    if db::create_program(
        &conn,
        &db::NewProgram {
            id: &prog_id,
            title: &title,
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
        return Redirect::to("/programs?err=db_error").into_response();
    }

    Redirect::to("/programs?ok=program_uploaded").into_response()
}

pub async fn programs_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(_user) = extract_auth_user(&state, &headers) else {
        return Redirect::to(&format!("/login?next=/programs/{}/download", id)).into_response();
    };

    let prog = {
        let conn = state.db.lock().unwrap();
        let Some(p) = db::get_program_by_id(&conn, &id).unwrap_or(None) else {
            return (StatusCode::NOT_FOUND, "Program not found").into_response();
        };
        let _ = db::record_program_download(&conn, &id);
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

    let conn = state.db.lock().unwrap();
    if db::soft_delete_program(&conn, &id).unwrap_or(false) {
        Redirect::to("/programs?ok=program_deleted").into_response()
    } else {
        Redirect::to("/programs?err=program_not_found").into_response()
    }
}
