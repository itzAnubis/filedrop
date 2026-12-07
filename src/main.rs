mod api;
mod auth;
mod crypto;
mod db;
mod state;
mod transfer_service;
mod ui;

use axum::{
    extract::DefaultBodyLimit,
    routing::{delete, get, post},
    Router,
};
use state::AppState;
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

fn build_router_with_limit(state: AppState) -> Router {
    Router::new()
        // Static embedded assets & language toggle
        .route("/static/{*path}", get(ui::serve_static))
        .route("/lang/{code}", get(auth::switch_language))
        // Web UI routes
        .route("/", get(ui::dashboard_page))
        .route("/search", get(ui::search_page))
        .route("/account/password", get(ui::account_password_page).post(ui::account_password_submit))
        .route("/manual", get(ui::manual_page))
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route("/logout", post(auth::logout_submit).get(auth::logout_submit))
        .route("/upload", post(ui::ui_upload_transfer))
        .route("/d/{id}", get(ui::drop_gate_page))
        .route("/d/{id}/download", post(ui::ui_download_transfer))
        .route("/d/{id}/reply", post(ui::ui_reply_transfer))
        .route("/d/{id}/archive", post(ui::ui_archive_transfer))
        .route("/d/{id}/restore", post(ui::ui_restore_transfer))
        .route("/d/{id}/revoke", post(ui::ui_revoke_transfer))
        .route("/d/{id}/delete", post(ui::ui_soft_delete_transfer))
        // Shared Drives (v2)
        .route("/drives", get(ui::drives_list_page).post(ui::create_drive_handler))
        .route("/drives/{id}", get(ui::drive_root_page))
        .route("/drives/{id}/zip", get(ui::drive_zip_root_handler))
        .route("/drives/{id}/download-zip", post(ui::drive_zip_selected_handler))
        .route("/drives/{id}/trash", get(ui::drive_trash_page))
        .route("/drives/{id}/rename", post(ui::drive_rename_handler))
        .route("/drives/{id}/delete", post(ui::drive_delete_handler))
        .route("/drives/{id}/folder/{fid}", get(ui::drive_folder_page))
        .route("/drives/{id}/folder/{fid}/zip", get(ui::drive_zip_folder_handler))
        .route("/drives/{id}/folder/{fid}/restore", post(ui::drive_folder_restore_handler))
        .route("/drives/{id}/folder/{fid}/unlock", post(ui::folder_unlock_handler))
        .route("/drives/{id}/folder/{fid}/lock", post(ui::folder_lock_handler))
        .route("/drives/{id}/folder/{fid}/rename", post(ui::folder_rename_handler))
        .route("/drives/{id}/folder/{fid}/delete", post(ui::folder_delete_handler))
        .route("/drives/{id}/unlock", post(ui::drive_unlock_handler))
        .route("/drives/{id}/lock", post(ui::drive_lock_handler))
        .route("/drives/{id}/reset-lock", post(ui::drive_reset_lock_handler))
        .route("/drives/{id}/mkdir", post(ui::drive_mkdir_handler))
        .route("/drives/{id}/upload", post(ui::drive_upload_handler))
        .route("/drives/{id}/files/{file_id}/preview", get(ui::drive_file_preview_page))
        .route("/drives/{id}/files/{file_id}/inline", get(ui::drive_file_inline_handler))
        .route("/drives/{id}/files/{file_id}/download", get(ui::drive_file_download_handler))
        .route("/drives/{id}/files/{file_id}/delete", post(ui::drive_file_delete_handler))
        .route("/drives/{id}/files/{file_id}/restore", post(ui::drive_file_restore_handler))
        .route("/drives/{id}/files/{file_id}/move", post(ui::drive_file_move_handler))
        .route("/drives/{id}/files/{file_id}/checkout", post(ui::drive_file_checkout_handler))
        .route("/drives/{id}/files/{file_id}/checkin", post(ui::drive_file_checkin_handler))
        .route("/drives/{id}/files/{file_id}/versions", get(ui::drive_file_versions_page))
        .route("/drives/{id}/files/{file_id}/versions/{ver}/download", get(ui::drive_file_version_download_handler))
        .route("/drives/{id}/files/{file_id}/versions/{ver}/rollback", post(ui::drive_file_version_rollback_handler))
        // Software / Programs Library (Admin upload/delete/folders, all users browse & download)
        .route("/programs", get(ui::programs_page))
        .route("/programs/mkdir", post(ui::programs_mkdir_handler))
        .route("/programs/folder/{id}/delete", post(ui::programs_folder_delete_handler))
        .route("/programs/upload", post(ui::programs_upload_handler))
        .route("/programs/{id}/download", get(ui::programs_download_handler))
        .route("/programs/{id}/delete", post(ui::programs_delete_handler))
        .route("/admin/audit", get(ui::admin_audit_page))
        .route("/admin/audit/export", get(ui::admin_audit_export_csv))
        .route("/admin/stats", get(ui::admin_stats_page))
        .route("/admin/stats/purge-blobs", post(ui::admin_purge_blobs))
        .route("/admin/stats/backup-db", get(ui::admin_backup_db))
        .route("/admin/users", get(ui::admin_users_page).post(ui::admin_create_user))
        .route("/admin/users/bulk", post(ui::admin_bulk_users))
        .route("/admin/users/{id}/update", post(ui::admin_update_user))
        .route("/admin/users/{id}/toggle", post(ui::admin_toggle_user))
        .route("/admin/users/{id}/delete", post(ui::admin_delete_user))
        .route("/admin/departments/delete", post(ui::admin_delete_department))
        // JSON API routes
        .route("/api/health", get(api::health_check))
        .route("/api/unread-count", get(api::unread_inbox_count))
        .route("/api/transfers", post(api::upload_transfer))
        .route("/api/inbox", get(api::get_inbox))
        .route("/api/sent", get(api::get_sent))
        .route("/api/transfers/{id}/download", post(api::download_transfer))
        .route("/api/transfers/{id}", delete(api::soft_delete_handler))
        // Disable global body cap so video uploads have no size limit;
        // non-video files are capped at `state.max_upload_mb` inside the upload handlers.
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

#[cfg(test)]
fn build_router(state: AppState) -> Router {
    build_router_with_limit(state)
}

#[tokio::main]
async fn main() {
    let cfg = state::AppConfig::load();
    fs::create_dir_all(&cfg.blob_dir).expect("Failed to create blob storage directory");
    if let Some(parent) = std::path::Path::new(&cfg.db_path).parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).expect("Failed to create database directory");
    }

    let conn = db::open_db(&cfg.db_path).expect("Failed to initialize SQLite database");
    state::seed_default_users(&conn);

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        blob_dir: cfg.blob_dir.clone(),
        master_key: cfg.master_key,
        max_upload_mb: cfg.max_upload_mb,
        login_failures: Arc::new(Mutex::new(HashMap::new())),
    };

    // Background Reaper: archives expired/exhausted transfers periodically
    let reaper_db = Arc::clone(&state.db);
    let reaper_secs = cfg.reaper_interval_secs;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(StdDuration::from_secs(reaper_secs));
        loop {
            interval.tick().await;
            if let Ok(conn) = reaper_db.lock() {
                let _ = db::sync_archived_transfers(&conn);
            }
        }
    });

    let app = build_router_with_limit(state);
    println!("FileDrop Vault listening on http://{}", cfg.bind_addr);

    let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{header, Request, StatusCode};
    use std::path::PathBuf;
    use tower::ServiceExt;
    use uuid::Uuid;

    fn setup_test_app_with_state() -> (Router, AppState, PathBuf) {
        let temp_dir = std::env::temp_dir().join(format!("filedrop_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();

        let conn = db::open_db(":memory:").unwrap();
        let h1 = crypto::hash_pin("pass123").unwrap();
        db::create_user(&conn, "ahmed", "Ahmed", "IT_Systems", "officer", None, &h1).unwrap(); // id = 1
        db::create_user(&conn, "youssef", "Youssef", "Logistics", "user", None, &h1).unwrap(); // id = 2
        db::create_user(&conn, "intruder", "Other", "Finance", "user", None, &h1).unwrap(); // id = 3

        let state = AppState {
            db: Arc::new(Mutex::new(conn)),
            blob_dir: temp_dir.clone(),
            master_key: [0x11u8; 32],
            max_upload_mb: 250,
            login_failures: Arc::new(Mutex::new(HashMap::new())),
        };
        let router = build_router(state.clone());
        (router, state, temp_dir)
    }

    fn setup_test_app() -> (Router, PathBuf) {
        let (router, _state, temp_dir) = setup_test_app_with_state();
        (router, temp_dir)
    }

    #[tokio::test]
    async fn test_end_to_end_upload_pin_download_and_archive() {
        let (app, temp_dir) = setup_test_app();

        let boundary = "BOUNDARY123";
        let body_str = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"pin\"\r\n\r\n7788\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"max_downloads\"\r\n\r\n1\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"orders.txt\"\r\nContent-Type: text/plain\r\n\r\nTop secret unit movement\r\n\
             --{b}--\r\n",
            b = boundary
        );

        let upload_req = Request::builder()
            .method("POST")
            .uri("/api/transfers")
            .header("X-User-Id", "1")
            .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from(body_str))
            .unwrap();

        let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
        assert_eq!(upload_resp.status(), StatusCode::CREATED);

        let bytes = axum::body::to_bytes(upload_resp.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let transfer_id = created["id"].as_str().unwrap();

        let forbidden_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "3")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(forbidden_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        let wrong_pin_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"0000"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(wrong_pin_req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let ok_req = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let downloaded = axum::body::to_bytes(ok_resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&downloaded[..], b"Top secret unit movement");

        let second_try = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::from(r#"{"pin":"7788"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(second_try).await.unwrap().status(), StatusCode::GONE);

        let sender_copy = Request::builder()
            .method("POST")
            .uri(format!("/api/transfers/{}/download", transfer_id))
            .header("X-User-Id", "1")
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(sender_copy).await.unwrap().status(), StatusCode::OK);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_session_login_dashboard_and_audit_rbac() {
        let (app, temp_dir) = setup_test_app();

        let login_req = Request::builder()
            .method("POST")
            .uri("/login")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::from("username=ahmed&password=pass123&next=/"))
            .unwrap();
        let login_resp = app.clone().oneshot(login_req).await.unwrap();
        assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);

        let set_cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        let session_kv = set_cookie.split(';').next().unwrap().to_string();

        let dash_req = Request::builder()
            .method("GET")
            .uri("/")
            .header(header::COOKIE, &session_kv)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::empty())
            .unwrap();
        let dash_resp = app.clone().oneshot(dash_req).await.unwrap();
        assert_eq!(dash_resp.status(), StatusCode::OK);

        let audit_req = Request::builder()
            .method("GET")
            .uri("/admin/audit")
            .header(header::COOKIE, &session_kv)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(audit_req).await.unwrap().status(), StatusCode::OK);

        let users_req = Request::builder()
            .method("GET")
            .uri("/admin/users")
            .header(header::COOKIE, &session_kv)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(users_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_per_recipient_view_and_download_tracking() {
        let (app, temp_dir) = setup_test_app();

        // Login as user 2 (youssef)
        let login_req = Request::builder()
            .method("POST")
            .uri("/login")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 20], 5555))))
            .body(Body::from("username=youssef&password=pass123&next=/"))
            .unwrap();
        let login_resp = app.clone().oneshot(login_req).await.unwrap();
        let cookie_youssef = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // User 1 uploads to User 2
        let boundary = "B999";
        let body_str = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"brief.txt\"\r\nContent-Type: text/plain\r\n\r\nHello Youssef\r\n\
             --{b}--\r\n",
            b = boundary
        );
        let upload_req = Request::builder()
            .method("POST")
            .uri("/api/transfers")
            .header("X-User-Id", "1")
            .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from(body_str))
            .unwrap();
        let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(upload_resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        let tid = created["id"].as_str().unwrap();

        // User 2 opens /d/{tid} -> records first_viewed_at
        let gate_req = Request::builder()
            .method("GET")
            .uri(format!("/d/{}", tid))
            .header(header::COOKIE, &cookie_youssef)
            .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 20], 5555))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(gate_req).await.unwrap().status(), StatusCode::OK);

        // User 2 downloads twice
        for _ in 0..2 {
            let dl_req = Request::builder()
                .method("POST")
                .uri(format!("/api/transfers/{}/download", tid))
                .header("X-User-Id", "2")
                .header("Content-Type", "application/json")
                .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 20], 5555))))
                .body(Body::from("{}"))
                .unwrap();
            assert_eq!(app.clone().oneshot(dl_req).await.unwrap().status(), StatusCode::OK);
        }

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_shared_drive_end_to_end() {
        let (app, temp_dir) = setup_test_app();

        // 1. Officer (id=1, IT_Systems) creates a password-protected drive shared with Logistics
        let create_req = Request::builder()
            .method("POST")
            .uri("/drives")
            .header("X-User-Id", "1")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from(
                "name=Ops+Vault&description=Joint&departments=Logistics&department_role=contribute&password=drv99",
            ))
            .unwrap();
        let create_resp = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(create_resp.status(), StatusCode::SEE_OTHER);
        let loc = create_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        let drive_id = loc.trim_start_matches("/drives/").split('?').next().unwrap().to_string();

        // 2. Intruder (id=3, Finance) is denied access to the drive
        let denied_req = Request::builder()
            .method("GET")
            .uri(format!("/drives/{}", drive_id))
            .header("X-User-Id", "3")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
            .body(Body::empty())
            .unwrap();
        let denied_resp = app.clone().oneshot(denied_req).await.unwrap();
        assert_eq!(denied_resp.status(), StatusCode::SEE_OTHER);
        assert!(denied_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("forbidden"));

        // 3. Youssef (id=2, Logistics) unlocks the drive with password
        let unlock_req = Request::builder()
            .method("POST")
            .uri(format!("/drives/{}/unlock", drive_id))
            .header("X-User-Id", "2")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5003))))
            .body(Body::from("password=drv99"))
            .unwrap();
        let unlock_resp = app.clone().oneshot(unlock_req).await.unwrap();
        assert_eq!(unlock_resp.status(), StatusCode::SEE_OTHER);
        let drive_cookie = unlock_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 4. Youssef creates a subfolder
        let mkdir_req = Request::builder()
            .method("POST")
            .uri(format!("/drives/{}/mkdir", drive_id))
            .header("X-User-Id", "2")
            .header(header::COOKIE, &drive_cookie)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5003))))
            .body(Body::from("name=Manifests&parent_id="))
            .unwrap();
        assert_eq!(app.clone().oneshot(mkdir_req).await.unwrap().status(), StatusCode::SEE_OTHER);

        // 5. Youssef uploads a file into the drive root
        let boundary = "----DRIVEBOUNDARY123";
        let body_str = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"folder_id\"\r\n\r\n\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"brief.txt\"\r\nContent-Type: text/plain\r\n\r\nTop Secret Logistics Brief\r\n--{b}--\r\n",
            b = boundary
        );
        let upload_req = Request::builder()
            .method("POST")
            .uri(format!("/drives/{}/upload", drive_id))
            .header("X-User-Id", "2")
            .header(header::COOKIE, &drive_cookie)
            .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5003))))
            .body(Body::from(body_str))
            .unwrap();
        let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
        assert_eq!(upload_resp.status(), StatusCode::SEE_OTHER);

        // 6. Youssef views the drive root and sees both Manifests folder and brief.txt
        let view_req = Request::builder()
            .method("GET")
            .uri(format!("/drives/{}", drive_id))
            .header("X-User-Id", "2")
            .header(header::COOKIE, &drive_cookie)
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5003))))
            .body(Body::empty())
            .unwrap();
        let view_resp = app.clone().oneshot(view_req).await.unwrap();
        assert_eq!(view_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(view_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(html.contains("Manifests"));
        assert!(html.contains("brief.txt"));

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_admin_update_user_and_multi_department() {
        let (app, temp_dir) = setup_test_app();

        // Make user 1 admin so it can manage users
        let h_admin = crypto::hash_pin("AdminPass1").unwrap();
        let conn = db::open_db(":memory:").unwrap();
        db::create_user(&conn, "super", "Super Admin", "IT_Systems, Command", "admin", None, &h_admin).unwrap();
        let depts = db::list_departments(&conn).unwrap();
        assert!(depts.contains(&"IT_Systems".to_string()));
        assert!(depts.contains(&"Command".to_string()));
        assert!(db::transfers::department_matches(Some("Command"), "IT_Systems, Command"));
        assert!(db::transfers::department_matches(Some("Logistics, Command"), "IT_Systems, Command"));
        assert!(!db::transfers::department_matches(Some("Finance"), "IT_Systems, Command"));

        // Verify update_user + password reset via DB
        let u = db::get_user_by_username(&conn, "super").unwrap().unwrap();
        let h_new = crypto::hash_pin("NewPass999").unwrap();
        assert!(db::update_user_with_mac(
            &conn,
            u.id,
            "Super Admin Updated",
            "Finance, Operations",
            "admin",
            Some("10.0.0.5"),
            Some("AA:BB:CC:DD:EE:FF"),
            Some(&h_new)
        )
        .unwrap());

        let updated = db::get_user_by_id(&conn, u.id).unwrap().unwrap();
        assert_eq!(updated.full_name, "Super Admin Updated");
        assert_eq!(updated.department, "Finance, Operations");
        assert_eq!(updated.bound_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(updated.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert!(crypto::verify_pin("NewPass999", &updated.password_hash));
        assert!(!crypto::verify_pin("AdminPass1", &updated.password_hash));

        // Verify /admin/users/{id}/update endpoint rejects non-admin (id=2 is user)
        let forbidden_req = Request::builder()
            .method("POST")
            .uri("/admin/users/2/update")
            .header("X-User-Id", "2")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
            .body(Body::from("full_name=Hack&departments=IT_Systems&role=admin"))
            .unwrap();
        assert_eq!(app.oneshot(forbidden_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_all_transfer_visibility_modes_and_isolation() {
        let (app, state, temp_dir) = setup_test_app_with_state();
        let h = crypto::hash_pin("pass123").unwrap();
        let (admin_id, u_ar1, u_ar2) = {
            let conn = state.db.lock().unwrap();
            let a = db::create_user(&conn, "sysadmin", "Sys Admin", "IT_Systems", "admin", None, &h).unwrap();
            let r1 = db::create_user(&conn, "shaker", "Shaker", "تخطيط، نظم", "user", None, &h).unwrap();
            let r2 = db::create_user(&conn, "fin_ar", "Maged", "مالية", "user", None, &h).unwrap();
            (a, r1, r2)
        };

        // 1. specific_users (with duplicate recipient_ids & max_downloads = 1)
        let boundary = "VISBOUNDARY1";
        let body_spec = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2,2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"max_downloads\"\r\n\r\n1\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"spec.txt\"\r\nContent-Type: text/plain\r\n\r\nSpecific content\r\n--{b}--\r\n",
            b = boundary
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(body_spec))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let created_spec: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        let tid_spec = created_spec["id"].as_str().unwrap();

        // Sender downloads own copy -> must NOT appear in sender's Inbox or Recipient Activity, and must NOT consume max_downloads
        let sender_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid_spec))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sender_dl.status(), StatusCode::OK);

        // Admin views gate & downloads -> must NOT grant Admin explicit access in Admin's Inbox and must NOT consume max_downloads
        let admin_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid_spec))
                    .header("X-User-Id", admin_id.to_string())
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_dl.status(), StatusCode::OK);

        // Verify neither sender nor admin appears in their own Inbox for this specific_users drop
        {
            let conn = state.db.lock().unwrap();
            let sender_inbox = db::list_recipient_inbox(&conn, 1, "IT_Systems").unwrap();
            assert!(!sender_inbox.iter().any(|t| t.id == tid_spec));
            let admin_inbox = db::list_recipient_inbox(&conn, admin_id, "IT_Systems").unwrap();
            assert!(!admin_inbox.iter().any(|t| t.id == tid_spec));
            assert!(!db::is_explicit_recipient(&conn, tid_spec, admin_id));
            let recips = db::list_transfer_recipients(&conn, tid_spec).unwrap();
            assert!(!recips.iter().any(|r| r.user_id == 1));
        }

        // Recipient 2 still sees it in Inbox and can download (1st recipient download)
        let r2_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid_spec))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2_dl.status(), StatusCode::OK);

        // 2. department mode with Arabic comma separator
        let body_dept = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\ndepartment\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"target_departments\"\r\n\r\nلوجستيات، نظم\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"dept.txt\"\r\nContent-Type: text/plain\r\n\r\nDept content\r\n--{b}--\r\n",
            b = boundary
        );
        let resp_dept = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(body_dept))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_dept.status(), StatusCode::CREATED);
        let tid_dept = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(resp_dept.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // u_ar1 ("تخطيط، نظم") matches "نظم" -> 200 OK; u_ar2 ("مالية") -> 403 FORBIDDEN
        let dl_ar1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid_dept))
                    .header("X-User-Id", u_ar1.to_string())
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_ar1.status(), StatusCode::OK);

        let dl_ar2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid_dept))
                    .header("X-User-Id", u_ar2.to_string())
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5003))))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_ar2.status(), StatusCode::FORBIDDEN);

        // 3. link_only mode: not in unrelated user's Inbox, but downloadable by any logged-in user
        let body_link = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nlink_only\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"link.txt\"\r\nContent-Type: text/plain\r\n\r\nLink secret\r\n--{b}--\r\n",
            b = boundary
        );
        let resp_link = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(body_link))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_link.status(), StatusCode::CREATED);
        let tid_link = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(resp_link.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        {
            let conn = state.db.lock().unwrap();
            let u3_inbox = db::list_recipient_inbox(&conn, 3, "Finance").unwrap();
            assert!(!u3_inbox.iter().any(|t| t.id == tid_link));
        }

        let dl_link = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid_link))
                    .header("X-User-Id", "3")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5004))))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_link.status(), StatusCode::OK);

        // 4. Empty recipients / empty departments rejected cleanly
        let body_empty_recip = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--{b}--\r\n",
            b = boundary
        );
        let empty_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(body_empty_recip))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_pin_lockout_restore_and_exhausted_restore_lifecycle() {
        let (app, _state, temp_dir) = setup_test_app_with_state();

        let boundary = "LOCKBOUND1";
        let body_str = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"pin\"\r\n\r\n7788\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"max_downloads\"\r\n\r\n1\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pin.txt\"\r\nContent-Type: text/plain\r\n\r\nSecret PIN Payload\r\n--{b}--\r\n",
            b = boundary
        );
        let upload_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(body_str))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_resp.status(), StatusCode::CREATED);
        let tid = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(upload_resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 5 wrong PIN attempts -> locks & archives transfer
        for _ in 0..5 {
            let bad = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/transfers/{}/download", tid))
                        .header("X-User-Id", "2")
                        .header("Content-Type", "application/json")
                        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                        .body(Body::from(r#"{"pin":"0000"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        }

        // Next attempt returns 410 GONE (since locked transfer is also auto-archived for sender restore)
        let blocked = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from(r#"{"pin":"7788"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::GONE);

        // Sender restores -> unlocks & un-archives
        let restore1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/restore", tid))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(restore1.status(), StatusCode::OK);

        // Recipient downloads 1st time with valid PIN -> 200 OK, hits max_downloads=1 & auto-archives
        let dl1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from(r#"{"pin":"7788"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl1.status(), StatusCode::OK);

        // 2nd download fails (exhausted/archived) until sender restores
        let dl_exhausted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from(r#"{"pin":"7788"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_exhausted.status(), StatusCode::GONE);

        // Sender restores again -> grants +1 download (max_downloads becomes 2)
        let restore2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/restore", tid))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(restore2.status(), StatusCode::OK);

        let dl2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/transfers/{}/download", tid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/json")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from(r#"{"pin":"7788"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl2.status(), StatusCode::OK);

        // Sender revokes -> permanent; restore cannot un-revoke
        let rev = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/revoke", tid))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rev.status(), StatusCode::OK);

        let restore_after_revoke = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/restore", tid))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(restore_after_revoke.status(), StatusCode::BAD_REQUEST);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_bound_ip_and_shared_drive_lock_reset_and_preview_only() {
        let (app, state, temp_dir) = setup_test_app_with_state();
        let h_pw = crypto::hash_pin("ippass123").unwrap();
        {
            let conn = state.db.lock().unwrap();
            db::create_user(&conn, "bounduser", "Bound User", "IT_Systems", "user", Some("10.10.10.5"), &h_pw)
                .unwrap();
        }

        // 1. Bound IP blocks login from wrong IP (returns 200 OK login error page without Set-Cookie)
        let bad_ip_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("username=bounduser&password=ippass123"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ip_login.status(), StatusCode::OK);
        assert!(bad_ip_login.headers().get(header::SET_COOKIE).is_none());

        // Succeeds from exact bound IP 10.10.10.5
        let good_ip_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([10, 10, 10, 5], 5000))))
                    .body(Body::from("username=bounduser&password=ippass123"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(good_ip_login.status(), StatusCode::SEE_OTHER);
        assert!(good_ip_login.headers().get(header::SET_COOKIE).is_some());

        // 2. Preview-only password-protected Shared Drive
        let create_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/drives")
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(
                        "name=PreviewVault&departments=Logistics&department_role=read_only&password=secpin&preview_only=1",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::SEE_OTHER);
        let drive_id = create_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .trim_start_matches("/drives/")
            .split('?')
            .next()
            .unwrap()
            .to_string();

        // Unlock drive as manager (id=1) & upload file v1
        let mgr_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/unlock", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("password=secpin"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let mgr_cookie = mgr_unlock
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let boundary = "PVBOUND1";
        let up_body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"policy.txt\"\r\nContent-Type: text/plain\r\n\r\nPreview policy\r\n--{b}--\r\n",
            b = boundary
        );
        let up_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/upload", drive_id))
                    .header("X-User-Id", "1")
                    .header(header::COOKIE, &mgr_cookie)
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(up_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_resp.status(), StatusCode::SEE_OTHER);

        let file_id: String = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
                "SELECT id FROM drive_files WHERE drive_id = ?1 LIMIT 1",
                rusqlite::params![drive_id],
                |r| r.get(0),
            )
            .unwrap()
        };

        // ReadOnly user (id=2, Logistics) unlocks, sees gate, tries raw download -> redirected with preview_only_drive
        let ro_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/unlock", drive_id))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from("password=secpin"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let ro_cookie = ro_unlock
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let ro_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/download", drive_id, file_id))
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, &ro_cookie)
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_dl.status(), StatusCode::SEE_OTHER);
        assert!(ro_dl
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("preview_only_drive"));

        // Manager can download raw file -> 200 OK
        let mgr_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/download", drive_id, file_id))
                    .header("X-User-Id", "1")
                    .header(header::COOKIE, &mgr_cookie)
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mgr_dl.status(), StatusCode::OK);

        // 3. 5 wrong drive password attempts lock the drive; Manager resets lock and unlocks again
        for _ in 0..5 {
            let _ = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/drives/{}/unlock", drive_id))
                        .header("X-User-Id", "2")
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                        .body(Body::from("password=wrong"))
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        {
            let conn = state.db.lock().unwrap();
            assert!(db::get_drive_by_id(&conn, &drive_id).unwrap().unwrap().is_locked);
        }

        // Even valid password fails while locked
        let while_locked = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/unlock", drive_id))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from("password=secpin"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(while_locked
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_locked"));

        // Non-manager cannot reset lock
        let non_mgr_reset = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/reset-lock", drive_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(non_mgr_reset
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("forbidden"));

        // Manager resets lock -> unlock works again
        let mgr_reset = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/reset-lock", drive_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(mgr_reset
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_unlocked"));

        let after_reset = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/unlock", drive_id))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from("password=secpin"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(after_reset.headers().get(header::SET_COOKIE).is_some());

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_folder_pin_rename_old_name_delete_and_preview() {
        let (app, state, temp_dir) = setup_test_app_with_state();

        // 1. Create a Preview-Only Shared Drive without a drive-level password
        let create_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/drives")
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(
                        "name=Alpha+Drive&description=Ops&departments=Logistics&department_role=read_only&password=&preview_only=1",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::SEE_OTHER);
        let loc = create_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let drive_id = loc
            .strip_prefix("/drives/")
            .unwrap()
            .split('?')
            .next()
            .unwrap()
            .to_string();

        // 2. Manager (id=1) creates an open folder ("OpenDocs") at drive root
        let mkdir_open = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/mkdir", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=OpenDocs&parent_id=&folder_password="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mkdir_open.status(), StatusCode::SEE_OTHER);

        let open_fid: String = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
                "SELECT id FROM drive_folders WHERE drive_id = ?1 AND name = 'OpenDocs'",
                rusqlite::params![drive_id],
                |r| r.get(0),
            )
            .unwrap()
        };

        // Upload "open_notes.txt" into OpenDocs
        let boundary = "DRV_BOUNDARY";
        let open_upload_body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"folder_id\"\r\n\r\n{fid}\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"open_notes.txt\"\r\nContent-Type: text/plain\r\n\r\nPublic Ops Notes\r\n\
             --{b}--\r\n",
            b = boundary,
            fid = open_fid
        );
        let up_open = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/upload", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(open_upload_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_open.status(), StatusCode::SEE_OTHER);

        let open_file_id: String = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
                "SELECT id FROM drive_files WHERE drive_id = ?1 AND name = 'open_notes.txt'",
                rusqlite::params![drive_id],
                |r| r.get(0),
            )
            .unwrap()
        };

        // ReadOnly user (id=2) can preview open file immediately without any password/PIN, even in preview_only drive
        let ro_preview_open = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/preview", drive_id, open_file_id))
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, "filedrop_lang=en")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_preview_open.status(), StatusCode::OK);
        let preview_html = String::from_utf8_lossy(
            &axum::body::to_bytes(ro_preview_open.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .to_string();
        assert!(preview_html.contains("Public Ops Notes"));
        assert!(preview_html.contains("Preview-Only Mode"));

        // 3. Create a PIN-protected subfolder ("SecretPlans", PIN "4321") INSIDE OpenDocs
        let mkdir_pin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/mkdir", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(format!(
                        "name=SecretPlans&parent_id={}&folder_password=4321",
                        open_fid
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mkdir_pin.status(), StatusCode::SEE_OTHER);

        let secret_fid: String = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
                "SELECT id FROM drive_folders WHERE drive_id = ?1 AND name = 'SecretPlans'",
                rusqlite::params![drive_id],
                |r| r.get(0),
            )
            .unwrap()
        };

        // Manager unlocks SecretPlans and uploads "pin_notes.txt"
        let mgr_unlock_fld = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/folder/{}/unlock", drive_id, secret_fid))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("password=4321"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let mgr_fld_cookie = mgr_unlock_fld
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let pin_upload_body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"folder_id\"\r\n\r\n{fid}\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"pin_notes.txt\"\r\nContent-Type: text/plain\r\n\r\nConfidential Plan V1\r\n\
             --{b}--\r\n",
            b = boundary,
            fid = secret_fid
        );
        let up_pin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/upload", drive_id))
                    .header("X-User-Id", "1")
                    .header(header::COOKIE, &mgr_fld_cookie)
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(pin_upload_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_pin.status(), StatusCode::SEE_OTHER);

        let pin_file_id: String = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
                "SELECT id FROM drive_files WHERE drive_id = ?1 AND name = 'pin_notes.txt'",
                rusqlite::params![drive_id],
                |r| r.get(0),
            )
            .unwrap()
        };

        // ReadOnly user (id=2) tries to view SecretPlans or preview pin_notes.txt WITHOUT folder PIN -> gated!
        let locked_fld_view = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/folder/{}", drive_id, secret_fid))
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, "filedrop_lang=en")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_fld_view.status(), StatusCode::OK);
        let locked_fld_html = String::from_utf8_lossy(
            &axum::body::to_bytes(locked_fld_view.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .to_string();
        assert!(locked_fld_html.contains("Unlock Subfolder"));
        assert!(!locked_fld_html.contains("pin_notes.txt"));

        let locked_preview = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/preview", drive_id, pin_file_id))
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, "filedrop_lang=en")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_preview.status(), StatusCode::OK);
        let locked_preview_html = String::from_utf8_lossy(
            &axum::body::to_bytes(locked_preview.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .to_string();
        assert!(locked_preview_html.contains(&format!("/drives/{}/folder/{}/unlock", drive_id, secret_fid)));
        assert!(!locked_preview_html.contains("Confidential Plan V1"));

        let locked_inline = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/inline", drive_id, pin_file_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_inline.status(), StatusCode::FORBIDDEN);

        // Wrong PIN rejected
        let wrong_fld_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/folder/{}/unlock", drive_id, secret_fid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from(format!(
                        "password=0000&return_to=/drives/{}/files/{}/preview",
                        drive_id, pin_file_id
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_fld_unlock.status(), StatusCode::SEE_OTHER);
        assert!(wrong_fld_unlock
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("invalid_folder_pw"));
        assert!(wrong_fld_unlock.headers().get(header::SET_COOKIE).is_none());

        // Right PIN grants folder cookie + preview access
        let ro_fld_unlock = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/folder/{}/unlock", drive_id, secret_fid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::from(format!(
                        "password=4321&return_to=/drives/{}/files/{}/preview",
                        drive_id, pin_file_id
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_fld_unlock.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            ro_fld_unlock.headers().get(header::LOCATION).unwrap().to_str().unwrap(),
            format!("/drives/{}/files/{}/preview", drive_id, pin_file_id)
        );
        let ro_fld_cookie = ro_fld_unlock
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let unlocked_preview = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/preview", drive_id, pin_file_id))
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, format!("filedrop_lang=en; {}", ro_fld_cookie))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlocked_preview.status(), StatusCode::OK);
        let unlocked_preview_html = String::from_utf8_lossy(
            &axum::body::to_bytes(unlocked_preview.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .to_string();
        assert!(unlocked_preview_html.contains("Confidential Plan V1"));

        let unlocked_inline = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/inline", drive_id, pin_file_id))
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, &ro_fld_cookie)
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlocked_inline.status(), StatusCode::OK);
        assert_eq!(
            &axum::body::to_bytes(unlocked_inline.into_body(), usize::MAX)
                .await
                .unwrap()[..],
            b"Confidential Plan V1"
        );

        // Verify preview_count incremented in DB
        {
            let conn = state.db.lock().unwrap();
            let pcount: i64 = conn
                .query_row(
                    "SELECT preview_count FROM drive_file_versions WHERE file_id = ?1",
                    rusqlite::params![pin_file_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(pcount, 1);
        }

        // 4. Rename OpenDocs -> UpdatedDocs and verify old name displays in both English & Arabic
        let rename_fld = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/folder/{}/rename", drive_id, open_fid))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(format!("name=UpdatedDocs&return_to=/drives/{}", drive_id)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rename_fld.status(), StatusCode::SEE_OTHER);

        let root_ar = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}", drive_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let root_ar_html = String::from_utf8_lossy(
            &axum::body::to_bytes(root_ar.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .to_string();
        assert!(root_ar_html.contains("UpdatedDocs"));
        assert!(root_ar_html.contains("(سابقاً: OpenDocs)"));

        // 5. Rename Shared Drive Alpha Drive -> Omega Drive and verify old name renders on /drives and breadcrumbs
        let rename_drv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/rename", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=Omega+Drive&return_to=/drives"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rename_drv.status(), StatusCode::SEE_OTHER);

        let drives_en = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/drives")
                    .header("X-User-Id", "2")
                    .header(header::COOKIE, "filedrop_lang=en")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5001))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let drives_en_html = String::from_utf8_lossy(
            &axum::body::to_bytes(drives_en.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .to_string();
        assert!(drives_en_html.contains("Omega Drive"));
        assert!(drives_en_html.contains("(formerly: Alpha Drive)"));

        // 6. Soft-delete file open_notes.txt, then subfolder SecretPlans, then the Shared Drive itself
        let del_file = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/delete", drive_id, open_file_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_file.status(), StatusCode::SEE_OTHER);

        let del_fld = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/folder/{}/delete", drive_id, secret_fid))
                    .header("X-User-Id", "1")
                    .header(header::COOKIE, &mgr_fld_cookie)
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_fld.status(), StatusCode::SEE_OTHER);

        {
            let conn = state.db.lock().unwrap();
            assert!(db::get_drive_file_for_download(&conn, &drive_id, &open_file_id).unwrap().is_none());
            assert!(db::get_drive_file_for_download(&conn, &drive_id, &pin_file_id).unwrap().is_none());
            assert!(db::get_subfolder_by_id(&conn, &drive_id, &secret_fid).unwrap().is_none());
        }

        let del_drv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/delete", drive_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_drv.status(), StatusCode::SEE_OTHER);
        assert!(del_drv
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_deleted"));

        {
            let conn = state.db.lock().unwrap();
            assert!(db::get_drive_by_id(&conn, &drive_id).unwrap().is_none());
            let events = db::list_drive_events(&conn, &drive_id, 50).unwrap();
            assert!(events.iter().any(|e| e.action == "RENAME"));
            assert!(events.iter().any(|e| e.action == "DELETE"));
            assert!(events.iter().any(|e| e.action == "PREVIEW"));
        }

        let after_del_get = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}", drive_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_del_get.status(), StatusCode::SEE_OTHER);
        assert!(after_del_get
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_not_found"));

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_conditional_live_refresh_204_and_200_on_change() {
        let (app, state, temp_dir) = setup_test_app_with_state();

        // 1. Upload a transfer via API
        let boundary = "----LivePollBoundary99";
        let mp = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nlink_only\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"expires_in_hours\"\r\n\r\n24\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"live_report.txt\"\r\nContent-Type: text/plain\r\n\r\nlive-refresh-payload\r\n\
             --{b}--\r\n",
            b = boundary
        );
        let up_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_res.status(), StatusCode::CREATED);
        let up_body = axum::body::to_bytes(up_res.into_body(), usize::MAX).await.unwrap();
        let up_json: serde_json::Value = serde_json::from_slice(&up_body).unwrap();
        let tid = up_json["id"].as_str().unwrap().to_string();

        // 2. Check current state_ver for transfers
        let ver1 = {
            let conn = state.db.lock().unwrap();
            db::get_transfers_state_version(&conn)
        };
        assert!(ver1 > 0);

        // 3. Polling GET / with matching X-State-Ver returns 204 No Content (0 bytes)
        let poll_dash_unchanged = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .header("X-User-Id", "1")
                    .header("HX-Request", "true")
                    .header("X-State-Ver", ver1.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_dash_unchanged.status(), StatusCode::NO_CONTENT);

        // Polling GET /d/{tid} with matching X-State-Ver returns 204 No Content
        let poll_drop_unchanged = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/d/{}", tid))
                    .header("X-User-Id", "1")
                    .header("HX-Request", "true")
                    .header("X-State-Ver", ver1.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_drop_unchanged.status(), StatusCode::NO_CONTENT);

        // 4. Trigger a state change (download the file as user 2)
        let dl_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/download", tid))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(""))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_res.status(), StatusCode::OK);

        // 5. Polling GET / and GET /d/{tid} with stale X-State-Ver (ver1) now returns 200 OK with updated HTML & new state_ver
        let poll_dash_changed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .header("X-User-Id", "1")
                    .header("HX-Request", "true")
                    .header("X-State-Ver", ver1.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_dash_changed.status(), StatusCode::OK);
        let dash_html = String::from_utf8(
            axum::body::to_bytes(poll_dash_changed.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let ver2 = {
            let conn = state.db.lock().unwrap();
            db::get_transfers_state_version(&conn)
        };
        assert!(ver2 > ver1);
        assert!(dash_html.contains(&format!("\"X-State-Ver\": \"{}\"", ver2)));

        // 6. Test Shared Drives conditional 204 No Content and 200 OK on change
        let create_drv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/drives")
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(
                        "name=LiveDrive&departments=Logistics&department_role=editor",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_drv.status(), StatusCode::SEE_OTHER);
        let drive_id = create_drv
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .trim_start_matches("/drives/")
            .split('?')
            .next()
            .unwrap()
            .to_string();

        let drv_ver1 = {
            let conn = state.db.lock().unwrap();
            db::get_drives_state_version(&conn, Some(&drive_id))
        };
        assert!(drv_ver1 > 0);

        let poll_drive_unchanged = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}", drive_id))
                    .header("X-User-Id", "1")
                    .header("HX-Request", "true")
                    .header("X-State-Ver", drv_ver1.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_drive_unchanged.status(), StatusCode::NO_CONTENT);

        // Create a folder inside drive -> state version advances -> stale X-State-Ver returns 200 OK
        let mkdir_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/mkdir", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=LiveSubfolder&parent_folder_id="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mkdir_res.status(), StatusCode::SEE_OTHER);

        let poll_drive_changed = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}", drive_id))
                    .header("X-User-Id", "1")
                    .header("HX-Request", "true")
                    .header("X-State-Ver", drv_ver1.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_drive_changed.status(), StatusCode::OK);
        let drv_html = String::from_utf8(
            axum::body::to_bytes(poll_drive_changed.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(drv_html.contains("LiveSubfolder"));

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_preferred_lan_ip_1_55_2_or_192_168_1_and_mac_saving() {
        let (app, state, temp_dir) = setup_test_app_with_state();

        // 1. Test preferred IP selection: 1.55.2.* is prioritized first, 192.168.1.* second
        assert_eq!(
            auth::select_preferred_ip(["10.0.0.1", "192.168.1.45", "1.55.2.99"]).as_deref(),
            Some("1.55.2.99")
        );
        assert_eq!(
            auth::select_preferred_ip(["10.0.0.1", "192.168.1.45", "172.16.0.5"]).as_deref(),
            Some("192.168.1.45")
        );
        assert_eq!(
            auth::normalize_mac_address("aa-bb-cc-dd-ee-01").as_deref(),
            Some("AA:BB:CC:DD:EE:01")
        );

        // 2. Create user restricted to 1.55.2.*, 192.168.1.* wildcard bound_ip
        let h_pw = crypto::hash_pin("lanpass123").unwrap();
        let lan_uid = {
            let conn = state.db.lock().unwrap();
            db::create_user(
                &conn,
                "lan_operator",
                "LAN Operator",
                "IT_Systems",
                "user",
                Some("1.55.2.*, 192.168.1.*"),
                &h_pw,
            )
            .unwrap()
        };

        // Login from 10.0.0.50 (outside 1.55.2.* and 192.168.1.*) -> blocked
        let bad_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 50], 5000))))
                    .body(Body::from("username=lan_operator&password=lanpass123"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(bad_login.headers().get(header::SET_COOKIE).is_none());

        // Login with X-Forwarded-For containing "10.0.0.1, 192.168.1.77" and MAC "aa-11-22-33-44-55"
        let ok_login_192 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("X-Forwarded-For", "10.0.0.1, 192.168.1.77")
                    .header("X-Client-Mac", "aa-11-22-33-44-55")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("username=lan_operator&password=lanpass123"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_login_192.status(), StatusCode::SEE_OTHER);
        assert!(ok_login_192.headers().get(header::SET_COOKIE).is_some());

        {
            let conn = state.db.lock().unwrap();
            let u = db::get_user_by_id(&conn, lan_uid).unwrap().unwrap();
            assert_eq!(u.last_ip.as_deref(), Some("192.168.1.77"));
            assert_eq!(u.mac_address.as_deref(), Some("AA:11:22:33:44:55"));
        }

        // Subsequent request from 127.0.0.1 does NOT overwrite the saved 192.168.1.77 IP!
        let dash_loopback = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .header("X-User-Id", lan_uid.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dash_loopback.status(), StatusCode::OK);
        {
            let conn = state.db.lock().unwrap();
            let u = db::get_user_by_id(&conn, lan_uid).unwrap().unwrap();
            assert_eq!(u.last_ip.as_deref(), Some("192.168.1.77"));
            assert_eq!(u.mac_address.as_deref(), Some("AA:11:22:33:44:55"));
        }

        // Uploading from 1.55.2.33 updates last_ip to 1.55.2.33 and records sender_mac + audit actor_mac
        let boundary = "----LanMacBoundary77";
        let mp = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nlink_only\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"expires_in_hours\"\r\n\r\n24\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"lan_test.txt\"\r\nContent-Type: text/plain\r\n\r\nlan-mac-content\r\n\
             --{b}--\r\n",
            b = boundary
        );
        let up_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", lan_uid.to_string())
                    .header("X-Client-Mac", "bb:22:33:44:55:66")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([1, 55, 2, 33], 5000))))
                    .body(Body::from(mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_res.status(), StatusCode::CREATED);
        let up_bytes = axum::body::to_bytes(up_res.into_body(), usize::MAX).await.unwrap();
        let up_json: serde_json::Value = serde_json::from_slice(&up_bytes).unwrap();
        let tid = up_json["id"].as_str().unwrap();

        {
            let conn = state.db.lock().unwrap();
            let u = db::get_user_by_id(&conn, lan_uid).unwrap().unwrap();
            assert_eq!(u.last_ip.as_deref(), Some("1.55.2.33"));
            assert_eq!(u.mac_address.as_deref(), Some("BB:22:33:44:55:66"));

            let gate = db::get_transfer_gate_info(&conn, tid).unwrap().unwrap();
            assert_eq!(gate.sender_ip, "1.55.2.33");
            assert_eq!(gate.sender_mac.as_deref(), Some("BB:22:33:44:55:66"));

            let logs = db::list_audit_logs(&conn, 10).unwrap();
            let latest = logs.iter().find(|l| l.transfer_id == tid).unwrap();
            assert_eq!(latest.actor_ip, "1.55.2.33");
            assert_eq!(latest.actor_mac.as_deref(), Some("BB:22:33:44:55:66"));
        }

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_video_unlimited_size_and_exe_quarantine_and_sus_flags() {
        let temp_dir = std::env::temp_dir().join(format!("filedrop_vid_exe_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();
        let conn = db::open_db(":memory:").unwrap();
        let h1 = crypto::hash_pin("pass123").unwrap();
        db::create_user(&conn, "ahmed", "Ahmed", "IT_Systems", "officer", None, &h1).unwrap(); // id = 1
        db::create_user(&conn, "youssef", "Youssef", "Logistics", "user", None, &h1).unwrap(); // id = 2

        let state = AppState {
            db: Arc::new(Mutex::new(conn)),
            blob_dir: temp_dir.clone(),
            master_key: [0x22u8; 32],
            max_upload_mb: 1, // 1 MB cap for non-videos
            login_failures: Arc::new(Mutex::new(HashMap::new())),
        };
        let app = build_router(state.clone());

        // 1. Upload a 2 MB video (.mp4) -> must succeed despite 1 MB max_upload_mb
        let boundary = "----VideoBoundary1";
        let mut vid_mp = Vec::new();
        vid_mp.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"briefing.mp4\"\r\nContent-Type: video/mp4\r\n\r\n",
                b = boundary
            )
            .as_bytes(),
        );
        vid_mp.extend_from_slice(b"\x00\x00\x00\x18ftypmp42");
        vid_mp.resize(vid_mp.len() + 2 * 1024 * 1024, 0xAA);
        vid_mp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

        let vid_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(vid_mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(vid_res.status(), StatusCode::CREATED);

        // 2. Upload a 2 MB non-video (.bin) -> must be rejected with 413 PAYLOAD_TOO_LARGE
        let mut bin_mp = Vec::new();
        bin_mp.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nlink_only\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                b = boundary
            )
            .as_bytes(),
        );
        bin_mp.resize(bin_mp.len() + 2 * 1024 * 1024, 0x55);
        bin_mp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

        let bin_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(bin_mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bin_res.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Upload a .exe with suspicious PE indicator -> quarantined + flagged for both sender and receiver
        let mut exe_mp = Vec::new();
        exe_mp.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"utility.exe\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                b = boundary
            )
            .as_bytes(),
        );
        exe_mp.extend_from_slice(b"MZ\x90\x00\x03\x00ShellExecute powershell");
        exe_mp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
        let exe_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(exe_mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exe_res.status(), StatusCode::CREATED);
        let exe_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(exe_res.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(exe_json["is_quarantined"], true);
        assert_eq!(exe_json["security_status"], "QUARANTINED");
        let exe_tid = exe_json["id"].as_str().unwrap().to_string();

        // Both sender (1) and receiver (2) see the quarantine badge & flags on dashboard and drop gate
        for uid in ["1", "2"] {
            let dash = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/")
                        .header("X-User-Id", uid)
                        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let dash_html = String::from_utf8(
                axum::body::to_bytes(dash.into_body(), usize::MAX).await.unwrap().to_vec(),
            )
            .unwrap();
            assert!(dash_html.contains("QUARANTINED") || dash_html.contains("حجر أمني"));
            assert!(dash_html.contains("ShellExecute"));

            let gate = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/d/{}", exe_tid))
                        .header("X-User-Id", uid)
                        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let gate_html = String::from_utf8(
                axum::body::to_bytes(gate.into_body(), usize::MAX).await.unwrap().to_vec(),
            )
            .unwrap();
            assert!(gate_html.contains("ShellExecute"));
            assert!(gate_html.contains("powershell"));
        }

        // 4. Shared Drive: upload .exe -> quarantined, inline preview blocked (403), preview page shows quarantine warning
        let create_drv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/drives")
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=SecDrive&departments=Logistics&department_role=editor"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let drive_id = create_drv
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .trim_start_matches("/drives/")
            .split('?')
            .next()
            .unwrap()
            .to_string();

        let mut drv_exe_mp = Vec::new();
        drv_exe_mp.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"patch.exe\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                b = boundary
            )
            .as_bytes(),
        );
        drv_exe_mp.extend_from_slice(b"MZ\x90\x00\x03\x00WinExec");
        drv_exe_mp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
        let drv_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/upload", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(drv_exe_mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drv_up.status(), StatusCode::SEE_OTHER);
        assert!(drv_up
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_uploaded_flagged"));

        let file_id = {
            let conn = state.db.lock().unwrap();
            let (_bc, _flds, fls) = db::list_folder_contents(&conn, &drive_id, None).unwrap();
            assert_eq!(fls.len(), 1);
            assert!(fls[0].is_quarantined);
            assert_eq!(fls[0].security_status, "QUARANTINED");
            assert!(fls[0].security_flags.contains("WinExec"));
            fls[0].id.clone()
        };

        let inline_blocked = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/files/{}/inline", drive_id, file_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inline_blocked.status(), StatusCode::FORBIDDEN);

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_multi_file_upload_and_programs_library_rbac() {
        let (app, state, temp_dir) = setup_test_app_with_state();

        // Create an admin user
        let h_pw = crypto::hash_pin("AdminPass1").unwrap();
        let admin_id = {
            let conn = state.db.lock().unwrap();
            db::create_user(&conn, "superadmin", "Super Admin", "IT_Systems", "admin", None, &h_pw)
                .unwrap()
        };

        // 1. Multi-file upload (2 files in one POST /upload)
        let boundary = "----MultiBoundary42";
        let mp = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"alpha.txt\"\r\nContent-Type: text/plain\r\n\r\nAlpha Content\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"beta.txt\"\r\nContent-Type: text/plain\r\n\r\nBeta Content\r\n\
             --{b}--\r\n",
            b = boundary
        );
        let up_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/upload")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_res.status(), StatusCode::SEE_OTHER);
        assert!(up_res
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("uploaded_multi:2:0"));

        {
            let conn = state.db.lock().unwrap();
            let inbox = db::list_recipient_inbox(&conn, 2, "Logistics").unwrap();
            assert_eq!(inbox.len(), 2);
            let names: Vec<&str> = inbox.iter().map(|t| t.original_filename.as_str()).collect();
            assert!(names.contains(&"alpha.txt"));
            assert!(names.contains(&"beta.txt"));
        }

        // 2. Programs Library RBAC: non-admin cannot upload (403)
        let mut prog_mp = Vec::new();
        prog_mp.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nGoogle Chrome\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"category\"\r\n\r\nBrowser\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n130.0\r\n\
                 --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ChromeSetup.exe\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                b = boundary
            )
            .as_bytes(),
        );
        prog_mp.extend_from_slice(b"MZ\x90\x00\x03\x00ChromeInstallerPayload");
        prog_mp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

        let non_admin_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/programs/upload")
                    .header("X-User-Id", "2")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(prog_mp.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_admin_up.status(), StatusCode::FORBIDDEN);

        // Non-admin GET /programs does not show upload form
        let user_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/programs")
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(user_page.status(), StatusCode::OK);
        let user_html = String::from_utf8(
            axum::body::to_bytes(user_page.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(!user_html.contains("action=\"/programs/upload\""));

        // Admin uploads ChromeSetup.exe -> succeeds
        let admin_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/programs/upload")
                    .header("X-User-Id", admin_id.to_string())
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(prog_mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_up.status(), StatusCode::SEE_OTHER);
        assert!(admin_up
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("program_uploaded"));

        let prog_id = {
            let conn = state.db.lock().unwrap();
            let list = db::list_programs_filtered(&conn, None, None, "name_asc").unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].title, "Google Chrome");
            list[0].id.clone()
        };

        // Regular user (id=2) can download the program
        let user_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/programs/{}/download", prog_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(user_dl.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(user_dl.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&dl_bytes[..], b"MZ\x90\x00\x03\x00ChromeInstallerPayload");

        // Non-admin cannot delete program (403)
        let non_admin_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/programs/{}/delete", prog_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_admin_del.status(), StatusCode::FORBIDDEN);

        // Admin deletes program -> succeeds
        let admin_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/programs/{}/delete", prog_id))
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_del.status(), StatusCode::SEE_OTHER);

        {
            let conn = state.db.lock().unwrap();
            assert!(db::list_programs_filtered(&conn, None, None, "name_asc")
                .unwrap()
                .is_empty());
        }

        // 3. Program Folders + Custom Category + Sorting + RBAC
        let non_admin_mkdir = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/programs/mkdir")
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=Office&parent_id="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_admin_mkdir.status(), StatusCode::FORBIDDEN);

        let admin_mkdir = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/programs/mkdir")
                    .header("X-User-Id", admin_id.to_string())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=Office+Suite&parent_id="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_mkdir.status(), StatusCode::SEE_OTHER);

        let folder_id = {
            let conn = state.db.lock().unwrap();
            let flds = db::list_program_subfolders(&conn, None, "name_asc").unwrap();
            assert_eq!(flds.len(), 1);
            assert_eq!(flds[0].name, "Office Suite");
            flds[0].id.clone()
        };

        // Upload two programs into Office Suite with custom category
        for (ptitle, fname, payload) in [
            ("Word 2021", "word.exe", b"MZword".as_slice()),
            ("Excel 2021", "excel.exe", b"MZexcel_longer_payload".as_slice()),
        ] {
            let mut fmp = Vec::new();
            fmp.extend_from_slice(
                format!(
                    "--{b}\r\nContent-Disposition: form-data; name=\"folder_id\"\r\n\r\n{fid}\r\n\
                     --{b}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{t}\r\n\
                     --{b}\r\nContent-Disposition: form-data; name=\"category\"\r\n\r\nCustomOfficeCat\r\n\
                     --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{f}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                    b = boundary,
                    fid = folder_id,
                    t = ptitle,
                    f = fname
                )
                .as_bytes(),
            );
            fmp.extend_from_slice(payload);
            fmp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/programs/upload")
                        .header("X-User-Id", admin_id.to_string())
                        .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                        .body(Body::from(fmp))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::SEE_OTHER);
        }

        // Verify sorting by name_desc & size_desc inside folder
        {
            let conn = state.db.lock().unwrap();
            let by_name_desc =
                db::list_programs_filtered(&conn, Some(&folder_id), Some("CustomOfficeCat"), "name_desc")
                    .unwrap();
            assert_eq!(by_name_desc.len(), 2);
            assert_eq!(by_name_desc[0].title, "Word 2021");
            assert_eq!(by_name_desc[1].title, "Excel 2021");

            let by_size_desc =
                db::list_programs_filtered(&conn, Some(&folder_id), None, "size_desc").unwrap();
            assert_eq!(by_size_desc[0].title, "Excel 2021");
        }

        // Non-admin cannot delete folder (403); admin deletes folder and cascades to programs
        let non_admin_fdel = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/programs/folder/{}/delete", folder_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(non_admin_fdel.status(), StatusCode::FORBIDDEN);

        let admin_fdel = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/programs/folder/{}/delete", folder_id))
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_fdel.status(), StatusCode::SEE_OTHER);

        {
            let conn = state.db.lock().unwrap();
            assert!(db::list_program_subfolders(&conn, None, "name_asc").unwrap().is_empty());
            assert!(db::list_programs_filtered(&conn, Some(&folder_id), None, "name_asc")
                .unwrap()
                .is_empty());

            let logs = db::list_audit_logs(&conn, 50).unwrap();
            assert!(logs.iter().any(|l| l.transfer_id == "PROGRAMS_PAGE" && l.action == "VIEW"));
            assert!(logs.iter().any(|l| l.transfer_id.starts_with("PROG:") && l.action == "UPLOAD"));
            assert!(logs.iter().any(|l| l.transfer_id.starts_with("PROG:") && l.action == "DOWNLOAD_OK"));
            assert!(logs.iter().any(|l| l.transfer_id.starts_with("PROG_FOLDER:") && l.action == "SOFT_DELETED"));
            assert!(db::verify_audit_chain(&conn).unwrap().is_ok());
        }

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_audit_search_csv_storage_purge_bulk_users_and_reply_threads() {
        let (app, state, temp_dir) = setup_test_app_with_state();

        // Create an admin user (id=4)
        let admin_id = {
            let conn = state.db.lock().unwrap();
            let h = crypto::hash_pin("AdminPass1").unwrap();
            db::create_user(&conn, "rootadmin", "Root Admin", "IT_Systems", "admin", None, &h).unwrap()
        };

        // 1. User 1 sends initial file to User 2
        let boundary = "THREADBOUND1";
        let body_initial = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"visibility_mode\"\r\n\r\nspecific_users\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nInitial draft\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"draft_v1.txt\"\r\nContent-Type: text/plain\r\n\r\nDraft V1\r\n--{b}--\r\n",
            b = boundary
        );
        let up_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/transfers")
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5000))))
                    .body(Body::from(body_initial))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_resp.status(), StatusCode::CREATED);
        let tid1 = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(up_resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Unauthorized user (id=3) cannot reply to tid1
        let body_reply = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nReviewed v2\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"draft_v2.txt\"\r\nContent-Type: text/plain\r\n\r\nDraft V2\r\n--{b}--\r\n",
            b = boundary
        );
        let unauth_reply = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/reply", tid1))
                    .header("X-User-Id", "3")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 30], 5000))))
                    .body(Body::from(body_reply.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_reply.status(), StatusCode::SEE_OTHER);
        assert!(unauth_reply
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("reply_forbidden"));

        // 3. Recipient (id=2) replies with draft_v2.txt -> redirected to new drop in same thread
        let ok_reply = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/d/{}/reply", tid1))
                    .header("X-User-Id", "2")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 20], 5000))))
                    .body(Body::from(body_reply))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_reply.status(), StatusCode::SEE_OTHER);
        let loc = ok_reply.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert!(loc.contains("ok=reply_sent:"));
        let tid2 = loc.trim_start_matches("/d/").split('?').next().unwrap().to_string();
        assert_ne!(tid1, tid2);

        // User 1 should now see tid2 in their Inbox with thread_count == 2, and both appear on /d/{tid2}
        {
            let conn = state.db.lock().unwrap();
            let u1_inbox = db::list_recipient_inbox(&conn, 1, "IT_Systems").unwrap();
            let reply_row = u1_inbox.iter().find(|t| t.id == tid2).expect("reply in sender inbox");
            assert_eq!(reply_row.parent_transfer_id.as_deref(), Some(tid1.as_str()));
            assert_eq!(reply_row.thread_count, 2);

            let thread = db::list_thread_transfers(&conn, &tid1, 1, "IT_Systems", false).unwrap();
            assert_eq!(thread.len(), 2);
            assert_eq!(thread[0].id, tid1);
            assert_eq!(thread[1].id, tid2);
        }

        // 4. Audit log search, pagination & CSV export
        let audit_page_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/audit?q=192.168.1.20&per_page=25&page=1")
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(audit_page_resp.status(), StatusCode::OK);
        let audit_html = String::from_utf8(
            axum::body::to_bytes(audit_page_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(audit_html.contains("draft_v2.txt"));
        assert!(!audit_html.contains("draft_v1.txt"));

        let csv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/audit/export?action=UPLOAD")
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        assert!(csv_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/csv"));
        let csv_text = String::from_utf8(
            axum::body::to_bytes(csv_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(csv_text.contains("draft_v1.txt"));
        assert!(csv_text.contains("draft_v2.txt"));

        // 5. Soft-delete tid1 and purge blobs older than 0 days -> disk blob removed, audit chain intact
        {
            let conn = state.db.lock().unwrap();
            assert!(db::soft_delete_transfer(&conn, &tid1, 1, "192.168.1.10").unwrap());
            let before = db::get_storage_breakdown(&conn, &temp_dir).unwrap();
            assert_eq!(before.deleted_count, 1);
            assert_eq!(before.disk_file_count, 2);
        }

        let purge_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/stats/purge-blobs")
                    .header("X-User-Id", admin_id.to_string())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("older_than_days=0"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(purge_resp.status(), StatusCode::SEE_OTHER);
        assert!(purge_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=blobs_purged:1:"));

        {
            let conn = state.db.lock().unwrap();
            let after = db::get_storage_breakdown(&conn, &temp_dir).unwrap();
            assert_eq!(after.purged_count, 1);
            assert_eq!(after.disk_file_count, 1);
            assert!(db::verify_audit_chain(&conn).unwrap().is_ok());
        }

        // 6. Bulk disable users 2 and 3 (and attempt to include admin_id -> self skipped)
        let bulk_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/bulk")
                    .header("X-User-Id", admin_id.to_string())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(format!("action=disable&user_ids=2,3,{}", admin_id)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bulk_resp.status(), StatusCode::SEE_OTHER);
        assert!(bulk_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=bulk_disabled:2"));

        {
            let conn = state.db.lock().unwrap();
            assert!(!db::get_user_by_id(&conn, 2).unwrap().unwrap().is_active);
            assert!(!db::get_user_by_id(&conn, 3).unwrap().unwrap().is_active);
            assert!(db::get_user_by_id(&conn, admin_id).unwrap().unwrap().is_active);
        }

        let _ = fs::remove_dir_all(temp_dir);
    }

    #[tokio::test]
    async fn test_delete_user_dept_password_backup_zip_versions_checkout_trash_and_search() {
        let (app, state, temp_dir) = setup_test_app_with_state();

        let (admin_id, dept_user_id) = {
            let conn = state.db.lock().unwrap();
            let h = crypto::hash_pin("AdminPass1").unwrap();
            let a = db::create_user(&conn, "superadmin", "Super Admin", "IT_Systems", "admin", None, &h).unwrap();
            let u = db::create_user(&conn, "temp_member", "Temp Member", "TempDept", "user", None, &h).unwrap();
            (a, u)
        };

        // 1. Self-service change password for user 2
        let pw_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/account/password")
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("current_password=pass123&new_password=NewPass456&confirm_password=NewPass456"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pw_resp.status(), StatusCode::SEE_OTHER);
        assert!(pw_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("ok=pw_changed"));

        // 2. Delete Department (TempDept) & its users
        let del_dept_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/departments/delete")
                    .header("X-User-Id", admin_id.to_string())
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("department=TempDept&mode=delete_all"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_dept_resp.status(), StatusCode::SEE_OTHER);
        assert!(del_dept_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("ok=dept_deleted:1:0"));
        {
            let conn = state.db.lock().unwrap();
            assert!(!db::list_users(&conn).unwrap().iter().any(|u| u.id == dept_user_id));
            assert!(!db::list_departments(&conn).unwrap().iter().any(|d| d == "TempDept"));
        }

        // 3. Delete User (user 3) + protect self-delete
        let self_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/users/{}/delete", admin_id))
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(self_del.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("err=self_delete"));

        let del_u3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/3/delete")
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(del_u3.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("ok=user_deleted"));

        // 4. Safe DB Backup
        let bkp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/stats/backup-db")
                    .header("X-User-Id", admin_id.to_string())
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bkp_resp.status(), StatusCode::OK);
        let bkp_bytes = axum::body::to_bytes(bkp_resp.into_body(), usize::MAX).await.unwrap();
        assert!(bkp_bytes.starts_with(b"SQLite format 3\0"));

        // 5. Shared Drive: create with quota, folder upload, ZIP download, checkout lock, version rollback, move, trash & restore
        let create_drv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/drives")
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("name=SMB+Replacement&departments=Logistics&department_role=editor&quota_mb=50"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let drive_id = create_drv
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .trim_start_matches("/drives/")
            .split('?')
            .next()
            .unwrap()
            .to_string();

        // Upload nested folder file "Projects/Q4/plan.txt" (v1)
        let boundary = "EXPLORERBOUND";
        let up_v1 = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"folder_id\"\r\n\r\n\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"Projects/Q4/plan.txt\"\r\nContent-Type: text/plain\r\n\r\nPlan V1\r\n--{b}--\r\n",
            b = boundary
        );
        let up_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/upload", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(up_v1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_resp.status(), StatusCode::SEE_OTHER);

        // Upload v2 of same nested file
        let up_v2 = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"folder_id\"\r\n\r\n\r\n\
             --{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"Projects/Q4/plan.txt\"\r\nContent-Type: text/plain\r\n\r\nPlan V2\r\n--{b}--\r\n",
            b = boundary
        );
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/upload", drive_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", format!("multipart/form-data; boundary={}", boundary))
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from(up_v2))
                    .unwrap(),
            )
            .await
            .unwrap();

        // Download entire drive as ZIP -> starts with PK\x03\x04 and contains Projects/Q4/plan.txt
        let zip_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/drives/{}/zip", drive_id))
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(zip_resp.status(), StatusCode::OK);
        let zip_bytes = axum::body::to_bytes(zip_resp.into_body(), usize::MAX).await.unwrap();
        assert!(zip_bytes.starts_with(b"PK\x03\x04"));
        assert!(zip_bytes.windows(b"Projects/Q4/plan.txt".len()).any(|w| w == b"Projects/Q4/plan.txt"));

        // Global search finds "plan.txt"
        let search_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/search?q=plan")
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_resp.status(), StatusCode::OK);
        let search_html = String::from_utf8(
            axum::body::to_bytes(search_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(search_html.contains("plan.txt"));

        // Checkout, Rollback to v1, Move to root, Delete -> Restore from Recycle Bin
        let file_id: String = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
                "SELECT id FROM drive_files WHERE drive_id = ?1 AND name = 'plan.txt'",
                rusqlite::params![drive_id],
                |r| r.get(0),
            )
            .unwrap()
        };

        // Rollback to v1
        let rb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/versions/1/rollback", drive_id, file_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(rb_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("ok=version_restored"));

        // Checkout by user 1 -> user 2 cannot check out
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/checkout", drive_id, file_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("return_to="))
                    .unwrap(),
            )
            .await
            .unwrap();
        let co2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/checkout", drive_id, file_id))
                    .header("X-User-Id", "2")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("return_to="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(co2.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("err=file_checked_out"));

        // Move to root, delete, then restore from Recycle Bin
        let mv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/move", drive_id, file_id))
                    .header("X-User-Id", "1")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::from("dest_folder_id=&return_to="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(mv_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("ok=file_moved"));

        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/delete", drive_id, file_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let restore_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/drives/{}/files/{}/restore", drive_id, file_id))
                    .header("X-User-Id", "1")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(restore_resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().contains("ok=trash_restored"));

        // 6. Unread count API returns valid JSON
        let unread_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/unread-count")
                    .header("X-User-Id", "2")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unread_resp.status(), StatusCode::OK);

        let _ = fs::remove_dir_all(temp_dir);
    }
}
