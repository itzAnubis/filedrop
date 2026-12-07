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
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::DateTime;
use std::net::SocketAddr;

const DAV_ALLOW: &str = "OPTIONS, GET, HEAD, PROPFIND";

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
) -> Response {
    handle_inner(state, addr, method, headers, String::new()).await
}

pub async fn handle_path(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    handle_inner(state, addr, method, headers, path).await
}

async fn handle_inner(
    state: AppState,
    addr: SocketAddr,
    method: Method,
    headers: HeaderMap,
    raw_path: String,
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
        "GET" | "HEAD" => {
            get_file(&state, &user, &segments, method == Method::HEAD).await
        }
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, DAV_ALLOW)],
        )
            .into_response(),
    }
}

fn dav_options() -> Response {
    (
        StatusCode::OK,
        [
            (header::HeaderName::from_static("dav"), "1"),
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

fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    addr: SocketAddr,
) -> Option<db::UserRecord> {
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
        let (_, folders, files) =
            db::list_folder_contents(conn, drive_id, folder_id.as_deref())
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
            xml.push_str(
                "        <D:resourcetype><D:collection/></D:resourcetype>\n",
            );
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
        xml.push_str("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n");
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
            DavTarget::File {
                drive_id, file, ..
            } => (drive_id, file),
            _ => return (StatusCode::METHOD_NOT_ALLOWED, "GET requires a file path").into_response(),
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
