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
    assert_eq!(crypto::verify_session_token(&token, 2_100_000_000, &key), None);
    assert_eq!(
        crypto::verify_session_token(&token, 1_900_000_000, &[8u8; 32]),
        None
    );
}

#[test]
fn test_password_change_bumps_session_epoch() {
    let conn = db::open_db(":memory:").unwrap();
    let hash = crypto::hash_pin("old-password").unwrap();
    let user_id = db::create_user(&conn, "epoch_user", "Epoch User", "IT", "user", None, &hash).unwrap();

    let before = db::get_user_by_id(&conn, user_id).unwrap().unwrap().session_epoch;
    let new_hash = crypto::hash_pin("new-password").unwrap();
    assert!(db::update_user_password(&conn, user_id, &new_hash).unwrap());
    let after = db::get_user_by_id(&conn, user_id).unwrap().unwrap().session_epoch;

    assert_eq!(after, before + 1);
}

#[test]
fn test_transfer_trash_roundtrip() {
    let conn = db::open_db(":memory:").unwrap();
    let hash = crypto::hash_pin("pass").unwrap();
    let user_id = db::create_user(&conn, "trash_user", "Trash User", "IT", "user", None, &hash).unwrap();

    db::create_transfer(&conn, &new_transfer("drop_trash", user_id, "blob_trash.enc")).unwrap();
    assert!(db::soft_delete_transfer(&conn, "drop_trash", user_id, "127.0.0.1").unwrap());

    let trash = db::list_deleted_transfers(&conn, user_id).unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].id, "drop_trash");

    assert!(db::restore_deleted_transfer(&conn, "drop_trash", user_id, "127.0.0.1").unwrap());
    assert!(db::list_deleted_transfers(&conn, user_id).unwrap().is_empty());
}

#[test]
fn test_sender_vault_pagination() {
    let conn = db::open_db(":memory:").unwrap();
    let hash = crypto::hash_pin("pass").unwrap();
    let user_id = db::create_user(&conn, "page_user", "Page User", "IT", "user", None, &hash).unwrap();

    for i in 0..3 {
        let id = format!("drop_page_{}", i);
        let blob = format!("blob_page_{}.enc", i);
        db::create_transfer(&conn, &new_transfer(&id, user_id, &blob)).unwrap();
    }

    let first = db::list_sender_vault_page(&conn, user_id, 2, 0).unwrap();
    let second = db::list_sender_vault_page(&conn, user_id, 2, 2).unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(second.len(), 1);
    assert!(first.iter().all(|item| !second.iter().any(|other| other.id == item.id)));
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
    assert_eq!(options_resp.headers().get("dav").unwrap(), "1");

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
