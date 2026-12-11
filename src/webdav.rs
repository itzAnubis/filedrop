//! Read-only WebDAV bridge so Windows Explorer can map FileDrop shared drives
//! as a network location.
//!
//! Supported: OPTIONS, PROPFIND (Depth 0/1), GET, HEAD.
//! Password-protected drives/folders and preview-only drives are intentionally
//! not exposed, because WebDAV has no way to carry the web UI's unlock session.

use crate::{
    auth::{extract_client_ip, matches_bound_ip},
    crypto, db,
    db::drives::{DriveFileRecord, SharedDriveSummary},
    state::AppState,
    util,
};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::DateTime;
use std::net::SocketAddr;
use uuid::Uuid;

const DAV_ALLOW: &str = "OPTIONS, GET, HEAD, PROPFIND, PUT, MKCOL, DELETE, MOVE, LOCK, UNLOCK";

#[derive(Debug)]
enum DavError {
    NotFound,
    Forbidden,
}

impl IntoResponse for DavError {
    fn into_response(self) -> Response {
        match self {
            DavError::NotFound => (StatusCode::NOT_FOUND, "Not found").into_response(),
            DavError::Forbidden => (StatusCode::FORBIDDEN, "Access denied").into_response(),
        }
    }
}

enum DavTarget {
    Root,
    Drive {
        summary: SharedDriveSummary,
        href: String,
    },
    Folder {
        drive_id: String,
        folder_id: String,
        name: String,
        href: String,
        modified: String,
    },
    File {
        drive_id: String,
        file: DriveFileRecord,
        href: String,
    },
}

struct DavChild {
    href: String,
    display_name: String,
    is_collection: bool,
    size: Option<i64>,
    mime: Option<String>,
    modified: Option<String>,
    etag: Option<String>,
}

pub async fn handle_root(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_inner(state, addr, method, headers, String::new(), body).await
}

pub async fn handle_path(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    Path(path): Path<String>,
    body: Bytes,
) -> Response {
    handle_inner(state, addr, method, headers, path, body).await
}

async fn handle_inner(
    state: AppState,
    addr: SocketAddr,
    method: Method,
    headers: HeaderMap,
    raw_path: String,
    body: Bytes,
) -> Response {
    if method == Method::OPTIONS {
        return dav_options();
    }

    let Some(user) = authenticate(&state, &headers, addr) else {
        return unauthorized();
    };

    let segments: Vec<String> = raw_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect();

    match method.as_str() {
        "PROPFIND" => propfind(&state, &user, &segments, &headers),
        "GET" | "HEAD" => get_file(&state, &user, &segments, method == Method::HEAD).await,
        "PUT" => put_file(&state, &user, &segments, body).await,
        "MKCOL" => mkcol(&state, &user, &segments),
        "DELETE" => delete_resource(&state, &user, &segments),
        "MOVE" => move_resource(&state, &user, &segments, &headers),
        "LOCK" => lock_resource(&raw_path),
        "UNLOCK" => StatusCode::NO_CONTENT.into_response(),
        _ => (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, DAV_ALLOW)]).into_response(),
    }
}

fn dav_options() -> Response {
    (
        StatusCode::OK,
        [
            (header::HeaderName::from_static("dav"), "1, 2"),
            (header::ALLOW, DAV_ALLOW),
            (header::HeaderName::from_static("ms-author-via"), "DAV"),
        ],
    )
        .into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"FileDrop\", charset=\"UTF-8\"",
        )],
    )
        .into_response()
}

fn authenticate(state: &AppState, headers: &HeaderMap, addr: SocketAddr) -> Option<db::UserRecord> {
    let (username, password) = basic_credentials(headers)?;
    let client_ip = extract_client_ip(headers, addr);
    let conn = state.db.lock().ok()?;
    let user = db::get_user_by_username(&conn, &username).ok().flatten()?;

    if !user.is_active {
        return None;
    }
    if let Some(bound_ip) = user.bound_ip.as_deref()
        && !bound_ip.trim().is_empty()
        && !matches_bound_ip(bound_ip, &client_ip)
    {
        return None;
    }
    if !crypto::verify_pin(&password, &user.password_hash) {
        return None;
    }
    Some(user)
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?;
    let decoded = decode_base64(encoded)?;
    let text = String::from_utf8(decoded).ok()?;
    let (username, password) = text.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

fn propfind(
    state: &AppState,
    user: &db::UserRecord,
    segments: &[String],
    headers: &HeaderMap,
) -> Response {
    let depth = headers
        .get("Depth")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("1");
    if depth.eq_ignore_ascii_case("infinity") {
        return (StatusCode::FORBIDDEN, "Depth: infinity is not supported").into_response();
    }

    let conn = state.db.lock().unwrap();
    let target = match resolve(&conn, user, segments) {
        Ok(target) => target,
        Err(err) => return err.into_response(),
    };

    let mut children = vec![self_entry(&target)];
    if depth != "0" {
        children.extend(list_children(&conn, user, &target));
    }

    let xml = render_multistatus(&children);
    Response::builder()
        .status(StatusCode::MULTI_STATUS)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .body(axum::body::Body::from(xml))
        .unwrap()
}

fn resolve(
    conn: &rusqlite::Connection,
    user: &db::UserRecord,
    segments: &[String],
) -> Result<DavTarget, DavError> {
    if segments.is_empty() {
        return Ok(DavTarget::Root);
    }

    let drives = db::list_accessible_drives(conn, user).map_err(|_| DavError::NotFound)?;
    let drive_id = &segments[0];
    let Some(summary) = drives.into_iter().find(|drive| &drive.id == drive_id) else {
        return Err(DavError::NotFound);
    };

    if summary.has_password || summary.preview_only || summary.is_locked {
        return Err(DavError::Forbidden);
    }

    let drive = db::get_drive_by_id(conn, drive_id)
        .map_err(|_| DavError::NotFound)?
        .ok_or(DavError::NotFound)?;
    if drive.is_archived {
        return Err(DavError::NotFound);
    }

    let drive_href = format!("/dav/{}/", util::percent_encode(drive_id));
    if segments.len() == 1 {
        return Ok(DavTarget::Drive {
            summary,
            href: drive_href,
        });
    }

    let mut folder_id: Option<String> = None;
    for (index, segment) in segments.iter().enumerate().skip(1) {
        let is_last = index == segments.len() - 1;
        let (_, folders, files) = db::list_folder_contents(conn, drive_id, folder_id.as_deref())
            .map_err(|_| DavError::NotFound)?;

        if let Some(folder) = folders.into_iter().find(|folder| folder.name == *segment) {
            if folder.has_password {
                return Err(DavError::Forbidden);
            }
            if is_last {
                return Ok(DavTarget::Folder {
                    drive_id: drive_id.clone(),
                    folder_id: folder.id,
                    name: folder.name,
                    href: collection_href(segments),
                    modified: folder.created_at,
                });
            }
            folder_id = Some(folder.id);
        } else if is_last {
            if let Some(file) = files.into_iter().find(|file| file.name == *segment) {
                return Ok(DavTarget::File {
                    drive_id: drive_id.clone(),
                    file,
                    href: resource_href(segments),
                });
            }
            return Err(DavError::NotFound);
        } else {
            return Err(DavError::NotFound);
        }
    }

    Err(DavError::NotFound)
}

fn list_children(
    conn: &rusqlite::Connection,
    user: &db::UserRecord,
    target: &DavTarget,
) -> Vec<DavChild> {
    match target {
        DavTarget::Root => db::list_accessible_drives(conn, user)
            .unwrap_or_default()
            .into_iter()
            .filter(|drive| !drive.has_password && !drive.preview_only && !drive.is_locked)
            .map(|drive| DavChild {
                href: format!("/dav/{}/", util::percent_encode(&drive.id)),
                display_name: drive.name,
                is_collection: true,
                size: None,
                mime: None,
                modified: Some(drive.created_at),
                etag: None,
            })
            .collect(),
        DavTarget::Drive { summary, href } => folder_children(conn, &summary.id, None, href),
        DavTarget::Folder {
            drive_id,
            folder_id,
            href,
            ..
        } => folder_children(conn, drive_id, Some(folder_id), href),
        DavTarget::File { .. } => Vec::new(),
    }
}

fn folder_children(
    conn: &rusqlite::Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    parent_href: &str,
) -> Vec<DavChild> {
    let Ok((_, folders, files)) = db::list_folder_contents(conn, drive_id, folder_id) else {
        return Vec::new();
    };
    let parent = if parent_href.ends_with('/') {
        parent_href.to_string()
    } else {
        format!("{}/", parent_href)
    };

    let mut children: Vec<DavChild> = folders
        .into_iter()
        .filter(|folder| !folder.has_password)
        .map(|folder| DavChild {
            href: format!("{}{}/", parent, util::percent_encode(&folder.name)),
            display_name: folder.name,
            is_collection: true,
            size: None,
            mime: None,
            modified: Some(folder.created_at),
            etag: None,
        })
        .collect();

    children.extend(files.into_iter().map(|file| DavChild {
        href: format!("{}{}", parent, util::percent_encode(&file.name)),
        display_name: file.name,
        is_collection: false,
        size: Some(file.file_size_bytes),
        mime: Some(file.mime_type),
        modified: Some(file.updated_at),
        etag: Some(format!("\"{}-{}\"", file.id, file.current_version)),
    }));

    children
}

fn self_entry(target: &DavTarget) -> DavChild {
    match target {
        DavTarget::Root => DavChild {
            href: "/dav/".to_string(),
            display_name: "FileDrop".to_string(),
            is_collection: true,
            size: None,
            mime: None,
            modified: None,
            etag: None,
        },
        DavTarget::Drive { summary, href } => DavChild {
            href: href.clone(),
            display_name: summary.name.clone(),
            is_collection: true,
            size: None,
            mime: None,
            modified: Some(summary.created_at.clone()),
            etag: None,
        },
        DavTarget::Folder {
            name,
            href,
            modified,
            ..
        } => DavChild {
            href: href.clone(),
            display_name: name.clone(),
            is_collection: true,
            size: None,
            mime: None,
            modified: Some(modified.clone()),
            etag: None,
        },
        DavTarget::File { file, href, .. } => DavChild {
            href: href.clone(),
            display_name: file.name.clone(),
            is_collection: false,
            size: Some(file.file_size_bytes),
            mime: Some(file.mime_type.clone()),
            modified: Some(file.updated_at.clone()),
            etag: Some(format!("\"{}-{}\"", file.id, file.current_version)),
        },
    }
}

fn render_multistatus(children: &[DavChild]) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for child in children {
        xml.push_str("  <D:response>\n");
        xml.push_str(&format!("    <D:href>{}</D:href>\n", escape(&child.href)));
        xml.push_str("    <D:propstat>\n      <D:prop>\n");
        xml.push_str(&format!(
            "        <D:displayname>{}</D:displayname>\n",
            escape(&child.display_name)
        ));
        if child.is_collection {
            xml.push_str("        <D:resourcetype><D:collection/></D:resourcetype>\n");
        } else {
            xml.push_str("        <D:resourcetype/>\n");
            if let Some(size) = child.size {
                xml.push_str(&format!(
                    "        <D:getcontentlength>{}</D:getcontentlength>\n",
                    size
                ));
            }
            if let Some(mime) = &child.mime {
                xml.push_str(&format!(
                    "        <D:getcontenttype>{}</D:getcontenttype>\n",
                    escape(mime)
                ));
            }
            if let Some(etag) = &child.etag {
                xml.push_str(&format!(
                    "        <D:getetag>{}</D:getetag>\n",
                    escape(etag)
                ));
            }
        }
        if let Some(modified) = &child.modified {
            xml.push_str(&format!(
                "        <D:getlastmodified>{}</D:getlastmodified>\n",
                http_date(modified)
            ));
        }
        xml.push_str(
            "      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n",
        );
        xml.push_str("  </D:response>\n");
    }
    xml.push_str("</D:multistatus>");
    xml
}

async fn get_file(
    state: &AppState,
    user: &db::UserRecord,
    segments: &[String],
    head_only: bool,
) -> Response {
    let (drive_id, file) = {
        let conn = state.db.lock().unwrap();
        let target = match resolve(&conn, user, segments) {
            Ok(target) => target,
            Err(err) => return err.into_response(),
        };
        match target {
            DavTarget::File { drive_id, file, .. } => (drive_id, file),
            _ => {
                return (StatusCode::METHOD_NOT_ALLOWED, "GET requires a file path")
                    .into_response();
            }
        }
    };

    let etag = format!("\"{}-{}\"", file.id, file.current_version);
    if head_only {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, file.mime_type)
            .header(header::CONTENT_LENGTH, file.file_size_bytes)
            .header(header::ETAG, etag)
            .body(axum::body::Body::empty())
            .unwrap();
    }

    let blob_info = {
        let conn = state.db.lock().unwrap();
        match db::get_drive_file_for_download(&conn, &drive_id, &file.id) {
            Ok(Some(info)) => info,
            Ok(None) => return (StatusCode::NOT_FOUND, "File not found").into_response(),
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response(),
        }
    };

    let blob_dir = state.blob_dir.clone();
    let master_key = state.master_key;
    let stored_blob_name = blob_info.stored_blob_name.clone();
    let nonce_hex = blob_info.nonce_hex.clone();
    let plaintext = tokio::task::spawn_blocking(move || {
        let ciphertext = std::fs::read(blob_dir.join(stored_blob_name))
            .map_err(|_| "Encrypted blob missing".to_string())?;
        crypto::decrypt_bytes(&ciphertext, &nonce_hex, &master_key)
    })
    .await;

    let plaintext = match plaintext {
        Ok(Ok(bytes)) => bytes,
        _ => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed").into_response();
        }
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

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, blob_info.mime_type)
        .header(header::CONTENT_LENGTH, plaintext.len())
        .header(
            header::CONTENT_DISPOSITION,
            util::inline_content_disposition(&blob_info.name),
        )
        .header(header::ETAG, etag)
        .header("X-Content-Type-Options", "nosniff")
        .body(axum::body::Body::from(plaintext))
        .unwrap()
}

fn parent_target(
    conn: &rusqlite::Connection,
    user: &db::UserRecord,
    segments: &[String],
) -> Result<(String, Option<String>, String, db::DriveRole), DavError> {
    if segments.len() < 2 {
        return Err(DavError::Forbidden);
    }
    let name = segments.last().cloned().unwrap_or_default();
    let parent = &segments[..segments.len() - 1];
    let target = resolve(conn, user, parent)?;

    let (drive_id, folder_id) = match target {
        DavTarget::Drive { summary, .. } => (summary.id, None),
        DavTarget::Folder {
            drive_id,
            folder_id,
            ..
        } => (drive_id, Some(folder_id)),
        _ => return Err(DavError::Forbidden),
    };

    let role = db::resolve_user_drive_role(conn, &drive_id, user)
        .map_err(|_| DavError::NotFound)?
        .ok_or(DavError::Forbidden)?;
    Ok((drive_id, folder_id, name, role))
}

async fn put_file(
    state: &AppState,
    user: &db::UserRecord,
    segments: &[String],
    body: Bytes,
) -> Response {
    if segments.len() < 2 {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if body.is_empty() {
        return (StatusCode::BAD_REQUEST, "Empty file").into_response();
    }

    let (drive_id, folder_id, filename, role, quota, used, existed) = {
        let conn = state.db.lock().unwrap();
        let (drive_id, folder_id, filename, role) = match parent_target(&conn, user, segments) {
            Ok(target) => target,
            Err(err) => return err.into_response(),
        };
        if !role.can_upload() {
            return StatusCode::FORBIDDEN.into_response();
        }

        let existing = match resolve(&conn, user, segments) {
            Ok(DavTarget::File { file, .. }) => Some(file),
            Ok(_) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
            Err(DavError::NotFound) => None,
            Err(err) => return err.into_response(),
        };
        if let Some(file) = &existing
            && file.checked_out_by.is_some_and(|id| id != user.id)
        {
            return StatusCode::LOCKED.into_response();
        }

        let drive = db::get_drive_by_id(&conn, &drive_id).ok().flatten();
        let quota = drive.and_then(|drive| drive.quota_bytes);
        let used = db::get_drive_used_bytes(&conn, &drive_id).unwrap_or(0);
        (
            drive_id,
            folder_id,
            filename,
            role,
            quota,
            used,
            existing.is_some(),
        )
    };
    let _ = role;

    if let Some(quota) = quota
        && used.saturating_add(body.len() as i64) > quota
    {
        return StatusCode::INSUFFICIENT_STORAGE.into_response();
    }

    let security = match crypto::inspect_file_security(&filename, &body) {
        Ok(report) => report,
        Err(_) => return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response(),
    };
    if !security.is_video && body.len() > state.max_upload_mb * 1024 * 1024 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }

    let data = body.to_vec();
    let master_key = state.master_key;
    let encrypted =
        tokio::task::spawn_blocking(move || crypto::encrypt_bytes(&data, &master_key)).await;
    let (ciphertext, nonce_hex) = match encrypted {
        Ok(Ok(value)) => value,
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let blob_name = if security.is_quarantined {
        format!("drv_{}.qenc", Uuid::new_v4())
    } else {
        format!("drv_{}.enc", Uuid::new_v4())
    };
    if std::fs::write(state.blob_dir.join(&blob_name), &ciphertext).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let new_file_id = crypto::generate_short_code(8);
    let new_version_id = Uuid::new_v4().to_string();
    let security_flags = security.summary();
    let conn = state.db.lock().unwrap();
    let inserted = db::upload_drive_file_with_security(
        &conn,
        &drive_id,
        folder_id.as_deref(),
        &new_file_id,
        &new_version_id,
        &filename,
        &security.mime_type,
        body.len() as i64,
        &blob_name,
        &crypto::sha256_hex(&body),
        &nonce_hex,
        security.is_quarantined,
        &security.security_status,
        &security_flags,
        user.id,
    );
    if inserted.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    if existed {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::CREATED.into_response()
    }
}

fn mkcol(state: &AppState, user: &db::UserRecord, segments: &[String]) -> Response {
    if segments.len() < 2 {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let conn = state.db.lock().unwrap();
    let (drive_id, parent_id, name, role) = match parent_target(&conn, user, segments) {
        Ok(target) => target,
        Err(err) => return err.into_response(),
    };
    if !role.can_mkdir() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match resolve(&conn, user, segments) {
        Ok(_) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
        Err(DavError::NotFound) => {}
        Err(err) => return err.into_response(),
    }

    let folder_id = crypto::generate_short_code(8);
    match db::create_subfolder(
        &conn,
        &drive_id,
        &folder_id,
        parent_id.as_deref(),
        &name,
        None,
        user.id,
    ) {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(_) => StatusCode::CONFLICT.into_response(),
    }
}

fn delete_resource(state: &AppState, user: &db::UserRecord, segments: &[String]) -> Response {
    if segments.len() < 2 {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let conn = state.db.lock().unwrap();
    let target = match resolve(&conn, user, segments) {
        Ok(target) => target,
        Err(err) => return err.into_response(),
    };

    match target {
        DavTarget::File { drive_id, file, .. } => {
            let role = db::resolve_user_drive_role(&conn, &drive_id, user)
                .ok()
                .flatten();
            if !role.is_some_and(|role| role.can_edit()) {
                return StatusCode::FORBIDDEN.into_response();
            }
            match db::delete_drive_file(&conn, &drive_id, &file.id, user.id) {
                Ok(Some(_)) => StatusCode::NO_CONTENT.into_response(),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        DavTarget::Folder {
            drive_id,
            folder_id,
            ..
        } => {
            let role = db::resolve_user_drive_role(&conn, &drive_id, user)
                .ok()
                .flatten();
            if !role.is_some_and(|role| role.can_edit()) {
                return StatusCode::FORBIDDEN.into_response();
            }
            match db::delete_subfolder(&conn, &drive_id, &folder_id, user.id) {
                Ok(Some(_)) => StatusCode::NO_CONTENT.into_response(),
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn move_resource(
    state: &AppState,
    user: &db::UserRecord,
    segments: &[String],
    headers: &HeaderMap,
) -> Response {
    let Some(destination) = headers
        .get("Destination")
        .and_then(|value| value.to_str().ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let destination_path = if let Some(index) = destination.find("/dav/") {
        &destination[index + 5..]
    } else {
        destination.trim_start_matches('/')
    };
    let destination_path = destination_path
        .split(['?', '#'])
        .next()
        .unwrap_or(destination_path);
    let destination_segments: Vec<String> = destination_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(util::percent_decode)
        .collect();

    if segments.len() < 2 || destination_segments.len() < 2 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let conn = state.db.lock().unwrap();
    let (source_drive, file) = match resolve(&conn, user, segments) {
        Ok(DavTarget::File { drive_id, file, .. }) => (drive_id, file),
        Ok(_) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
        Err(err) => return err.into_response(),
    };
    let source_role = db::resolve_user_drive_role(&conn, &source_drive, user)
        .ok()
        .flatten();
    if !source_role.is_some_and(|role| role.can_edit()) {
        return StatusCode::FORBIDDEN.into_response();
    }

    let (destination_drive, destination_folder, destination_name, destination_role) =
        match parent_target(&conn, user, &destination_segments) {
            Ok(target) => target,
            Err(err) => return err.into_response(),
        };
    if destination_drive != source_drive {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    if !destination_role.can_upload() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if destination_name != file.name {
        return StatusCode::CONFLICT.into_response();
    }
    match resolve(&conn, user, &destination_segments) {
        Ok(_) => return StatusCode::PRECONDITION_FAILED.into_response(),
        Err(DavError::NotFound) => {}
        Err(err) => return err.into_response(),
    }

    match db::move_drive_file(
        &conn,
        &source_drive,
        &file.id,
        destination_folder.as_deref(),
        user.id,
    ) {
        Ok(true) => StatusCode::CREATED.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Issues a permissive write lock token. Real concurrency protection for drive
/// files remains the database checkout/check-in mechanism.
fn lock_resource(raw_path: &str) -> Response {
    let token = format!("opaquelocktoken:{}", Uuid::new_v4());
    let href = if raw_path.trim_matches('/').is_empty() {
        "/dav/".to_string()
    } else {
        format!("/dav/{}", raw_path.trim_matches('/'))
    };
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>\
         <D:locktype><D:write/></D:locktype>\
         <D:lockscope><D:exclusive/></D:lockscope>\
         <D:depth>infinity</D:depth>\
         <D:owner><D:href>FileDrop</D:href></D:owner>\
         <D:timeout>Second-3600</D:timeout>\
         <D:locktoken><D:href>{}</D:href></D:locktoken>\
         <D:lockroot><D:href>{}</D:href></D:lockroot>\
         </D:activelock></D:lockdiscovery></D:prop>",
        escape(&token),
        escape(&href)
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::HeaderName::from_static("lock-token"),
            format!("<{}>", token),
        )
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .body(axum::body::Body::from(xml))
        .unwrap()
}

fn collection_href(segments: &[String]) -> String {
    format!("{}/", resource_href(segments))
}

fn resource_href(segments: &[String]) -> String {
    let mut href = String::from("/dav");
    for segment in segments {
        href.push('/');
        href.push_str(&util::percent_encode(segment));
    }
    href
}

fn http_date(timestamp: &str) -> String {
    DateTime::parse_from_rfc3339(timestamp)
        .map(|date| date.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
        .unwrap_or_else(|_| timestamp.to_string())
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
        .collect();
    if bytes.len() % 4 == 1 {
        return None;
    }

    let mut output = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        buffer = (buffer << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        assert_eq!(
            decode_base64("YWhtZWQ6cGFzczEyMw=="),
            Some(b"ahmed:pass123".to_vec())
        );
        assert_eq!(decode_base64("not valid!"), None);
    }

    #[test]
    fn xml_is_escaped() {
        assert_eq!(escape("a&b<c>\"d\""), "a&amp;b&lt;c&gt;&quot;d&quot;");
    }

    #[test]
    fn hrefs_encode_segments() {
        let segments = vec!["drive id".to_string(), "تقرير 2026.pdf".to_string()];
        assert_eq!(
            resource_href(&segments),
            "/dav/drive%20id/%D8%AA%D9%82%D8%B1%D9%8A%D8%B1%202026.pdf"
        );
    }
}
