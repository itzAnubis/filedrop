use super::*;
use std::net::SocketAddr;

fn new_transfer<'a>(id: &'a str, sender_id: i64, blob: &'a str) -> db::NewTransfer<'a> {
    db::NewTransfer {
        id,
        sender_id,
        sender_ip: "127.0.0.1",
        original_filename: "report.txt",
        mime_type: "text/plain",
        file_size_bytes: 12,
        stored_blob_name: blob,
        sha256_hash: "abc123",
        nonce_hex: "00112233445566778899aabb",
        is_sanitized: false,
        is_quarantined: false,
        security_status: "CLEAN",
        security_flags: "",
        visibility_mode: "link_only",
        target_department: None,
        pin_hash: None,
        max_downloads: None,
        note: None,
        expires_at: "2099-01-01T00:00:00.000Z",
        recipient_user_ids: &[],
        parent_transfer_id: None,
        thread_id: None,
    }
}

#[test]
fn test_content_disposition_sanitizes_and_encodes() {
    let value = crate::util::content_disposition("تقرير \"سري\"\r\n.pdf");
    assert!(value.starts_with("attachment; filename=\""));
    assert!(!value.contains('\r'));
    assert!(!value.contains('\n'));
    assert!(value.contains("filename*=UTF-8''"));
    assert!(value.contains("%D8%AA")); // Arabic letter ta
    assert!(value.ends_with(".pdf"));
}

#[test]
fn test_session_token_epoch_roundtrip_and_expiry() {
    let key = [7u8; 32];
    let token = crypto::sign_session_token(42, 2_000_000_000, 3, &key);

    assert_eq!(
        crypto::verify_session_token(&token, 1_900_000_000, &key),
        Some((42, 3))
    );
    assert_eq!(
        crypto::verify_session_token(&token, 2_100_000_000, &key),
        None
    );
    assert_eq!(
        crypto::verify_session_token(&token, 1_900_000_000, &[8u8; 32]),
        None
    );
}

#[test]
fn test_password_change_bumps_session_epoch() {
    let conn = db::open_db(":memory:").unwrap();
    let hash = crypto::hash_pin("old-password").unwrap();
    let user_id =
        db::create_user(&conn, "epoch_user", "Epoch User", "IT", "user", None, &hash).unwrap();

    let before = db::get_user_by_id(&conn, user_id)
        .unwrap()
        .unwrap()
        .session_epoch;
    let new_hash = crypto::hash_pin("new-password").unwrap();
    assert!(db::update_user_password(&conn, user_id, &new_hash).unwrap());
    let after = db::get_user_by_id(&conn, user_id)
        .unwrap()
        .unwrap()
        .session_epoch;

    assert_eq!(after, before + 1);
}

#[test]
fn test_transfer_trash_roundtrip() {
    let conn = db::open_db(":memory:").unwrap();
    let hash = crypto::hash_pin("pass").unwrap();
    let user_id =
        db::create_user(&conn, "trash_user", "Trash User", "IT", "user", None, &hash).unwrap();

    db::create_transfer(
        &conn,
        &new_transfer("drop_trash", user_id, "blob_trash.enc"),
    )
    .unwrap();
    assert!(db::soft_delete_transfer(&conn, "drop_trash", user_id, "127.0.0.1").unwrap());

    let trash = db::list_deleted_transfers(&conn, user_id).unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].id, "drop_trash");

    assert!(db::restore_deleted_transfer(&conn, "drop_trash", user_id, "127.0.0.1").unwrap());
    assert!(
        db::list_deleted_transfers(&conn, user_id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn test_sender_vault_pagination() {
    let conn = db::open_db(":memory:").unwrap();
    let hash = crypto::hash_pin("pass").unwrap();
    let user_id =
        db::create_user(&conn, "page_user", "Page User", "IT", "user", None, &hash).unwrap();

    for i in 0..3 {
        let id = format!("drop_page_{}", i);
        let blob = format!("blob_page_{}.enc", i);
        db::create_transfer(&conn, &new_transfer(&id, user_id, &blob)).unwrap();
    }

    let first = db::list_sender_vault_page(&conn, user_id, 2, 0).unwrap();
    let second = db::list_sender_vault_page(&conn, user_id, 2, 2).unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(second.len(), 1);
    assert!(
        first
            .iter()
            .all(|item| !second.iter().any(|other| other.id == item.id))
    );
}

#[tokio::test]
async fn test_webdav_requires_basic_auth_and_returns_multistatus() {
    let (app, temp_dir) = setup_test_app();
    let addr = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000)));

    let options = Request::builder()
        .method("OPTIONS")
        .uri("/dav/")
        .extension(addr)
        .body(Body::empty())
        .unwrap();
    let options_resp = app.clone().oneshot(options).await.unwrap();
    assert_eq!(options_resp.status(), StatusCode::OK);
    assert_eq!(options_resp.headers().get("dav").unwrap(), "1, 2");

    let unauthorized = Request::builder()
        .method("PROPFIND")
        .uri("/dav/")
        .header("Depth", "0")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::empty())
        .unwrap();
    let unauthorized_resp = app.clone().oneshot(unauthorized).await.unwrap();
    assert_eq!(unauthorized_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(unauthorized_resp.headers().contains_key("www-authenticate"));

    let propfind = Request::builder()
        .method("PROPFIND")
        .uri("/dav/")
        .header("Depth", "0")
        .header("Authorization", "Basic YWhtZWQ6cGFzczEyMw==")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::empty())
        .unwrap();
    let propfind_resp = app.oneshot(propfind).await.unwrap();
    assert_eq!(propfind_resp.status(), StatusCode::MULTI_STATUS);
    let body = axum::body::to_bytes(propfind_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let xml = String::from_utf8(body.to_vec()).unwrap();
    assert!(xml.contains("<D:multistatus"));
    assert!(xml.contains("FileDrop"));

    let _ = fs::remove_dir_all(temp_dir);
}

#[tokio::test]
async fn test_webdav_write_methods_roundtrip() {
    let (app, state, temp_dir) = setup_test_app_with_state();
    {
        let conn = state.db.lock().unwrap();
        db::create_shared_drive(
            &conn,
            "davdrive",
            "DAV Drive",
            "",
            1,
            None,
            false,
            &[("IT_Systems".to_string(), db::DriveRole::Manager)],
        )
        .unwrap();
    }

    let auth = "Basic YWhtZWQ6cGFzczEyMw==";
    let connect = || ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000)));

    let mkcol = Request::builder()
        .method("MKCOL")
        .uri("/dav/davdrive/sub")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(mkcol).await.unwrap().status(),
        StatusCode::CREATED
    );

    let put = Request::builder()
        .method("PUT")
        .uri("/dav/davdrive/sub/note.txt")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::from("hello webdav"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(put).await.unwrap().status(),
        StatusCode::CREATED
    );

    let overwrite = Request::builder()
        .method("PUT")
        .uri("/dav/davdrive/sub/note.txt")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::from("hello again"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(overwrite).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );

    let get = Request::builder()
        .method("GET")
        .uri("/dav/davdrive/sub/note.txt")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&body[..], b"hello again");

    let mkcol_other = Request::builder()
        .method("MKCOL")
        .uri("/dav/davdrive/other")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(mkcol_other).await.unwrap().status(),
        StatusCode::CREATED
    );

    let mv = Request::builder()
        .method("MOVE")
        .uri("/dav/davdrive/sub/note.txt")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .header(
            "Destination",
            "http://localhost/dav/davdrive/other/note.txt",
        )
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(mv).await.unwrap().status(),
        StatusCode::CREATED
    );

    let delete = Request::builder()
        .method("DELETE")
        .uri("/dav/davdrive/other/note.txt")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(delete).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );

    let get_deleted = Request::builder()
        .method("GET")
        .uri("/dav/davdrive/other/note.txt")
        .header("Host", "localhost")
        .header("Authorization", auth)
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(get_deleted).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

    let _ = fs::remove_dir_all(temp_dir);
}

#[tokio::test]
async fn test_sse_endpoint_requires_auth_and_streams() {
    let (app, temp_dir) = setup_test_app();
    let connect = || ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000)));

    let unauthorized = Request::builder()
        .method("GET")
        .uri("/api/events")
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unauthorized).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let login = Request::builder()
        .method("POST")
        .uri("/login")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .extension(connect())
        .body(Body::from("username=ahmed&password=pass123&next=/"))
        .unwrap();
    let login_resp = app.clone().oneshot(login).await.unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let sse = Request::builder()
        .method("GET")
        .uri("/api/events")
        .header(header::COOKIE, cookie)
        .extension(connect())
        .body(Body::empty())
        .unwrap();
    let sse_resp = app.oneshot(sse).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(
        sse_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );

    let _ = fs::remove_dir_all(temp_dir);
}

#[tokio::test]
async fn test_same_origin_middleware_rejects_cross_origin_post() {
    let (app, temp_dir) = setup_test_app();

    let cross_origin = Request::builder()
        .method("POST")
        .uri("/login")
        .header("Host", "localhost")
        .header("Origin", "http://evil.example")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::from("username=x&password=y"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(cross_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let same_origin = Request::builder()
        .method("POST")
        .uri("/login")
        .header("Host", "localhost")
        .header("Origin", "http://localhost")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::from("username=x&password=y"))
        .unwrap();
    assert_ne!(
        app.oneshot(same_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let _ = fs::remove_dir_all(temp_dir);
}
