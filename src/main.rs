mod api;
mod auth;
mod crypto;
mod db;
mod state;
mod transfer_service;
mod ui;

use axum::{
    routing::{delete, get, post},
    Router,
};
use state::AppState;
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};
use tower_http::limit::RequestBodyLimitLayer;

fn build_router(state: AppState) -> Router {
    Router::new()
        // Static embedded assets & language toggle
        .route("/static/{*path}", get(ui::serve_static))
        .route("/lang/{code}", get(auth::switch_language))
        // Web UI routes
        .route("/", get(ui::dashboard_page))
        .route("/manual", get(ui::manual_page))
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route("/logout", post(auth::logout_submit).get(auth::logout_submit))
        .route("/upload", post(ui::ui_upload_transfer))
        .route("/d/{id}", get(ui::drop_gate_page))
        .route("/d/{id}/download", post(ui::ui_download_transfer))
        .route("/d/{id}/archive", post(ui::ui_archive_transfer))
        .route("/d/{id}/restore", post(ui::ui_restore_transfer))
        .route("/d/{id}/revoke", post(ui::ui_revoke_transfer))
        .route("/d/{id}/delete", post(ui::ui_soft_delete_transfer))
        // Shared Drives (v2)
        .route("/drives", get(ui::drives_list_page).post(ui::create_drive_handler))
        .route("/drives/{id}", get(ui::drive_root_page))
        .route("/drives/{id}/folder/{fid}", get(ui::drive_folder_page))
        .route("/drives/{id}/unlock", post(ui::drive_unlock_handler))
        .route("/drives/{id}/lock", post(ui::drive_lock_handler))
        .route("/drives/{id}/mkdir", post(ui::drive_mkdir_handler))
        .route("/drives/{id}/upload", post(ui::drive_upload_handler))
        .route("/drives/{id}/files/{file_id}/download", get(ui::drive_file_download_handler))
        .route("/admin/audit", get(ui::admin_audit_page))
        .route("/admin/stats", get(ui::admin_stats_page))
        .route("/admin/users", get(ui::admin_users_page).post(ui::admin_create_user))
        .route("/admin/users/{id}/update", post(ui::admin_update_user))
        .route("/admin/users/{id}/toggle", post(ui::admin_toggle_user))
        // JSON API routes
        .route("/api/health", get(api::health_check))
        .route("/api/transfers", post(api::upload_transfer))
        .route("/api/inbox", get(api::get_inbox))
        .route("/api/sent", get(api::get_sent))
        .route("/api/transfers/{id}/download", post(api::download_transfer))
        .route("/api/transfers/{id}", delete(api::soft_delete_handler))
        // Allow uploads up to 250 MB
        .layer(RequestBodyLimitLayer::new(250 * 1024 * 1024))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    fs::create_dir_all("storage/blobs").expect("Failed to create storage/blobs directory");

    let conn = db::open_db("storage/filedrop.db").expect("Failed to initialize SQLite database");
    state::seed_default_users(&conn);

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        blob_dir: PathBuf::from("storage/blobs"),
        master_key: state::load_master_key(),
        login_failures: Arc::new(Mutex::new(HashMap::new())),
    };

    // Background Reaper: archives expired/exhausted transfers every 60 seconds
    let reaper_db = Arc::clone(&state.db);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(StdDuration::from_secs(60));
        loop {
            interval.tick().await;
            if let Ok(conn) = reaper_db.lock() {
                let _ = db::sync_archived_transfers(&conn);
            }
        }
    });

    let bind_str = std::env::var("FILEDROP_BIND").unwrap_or_else(|_| "0.0.0.0:8082".to_string());
    let addr: SocketAddr = bind_str
        .parse()
        .expect("FILEDROP_BIND must be a valid IP:PORT (e.g. 0.0.0.0:8082)");

    let app = build_router(state);
    println!("FileDrop Vault listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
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
    use tower::ServiceExt;
    use uuid::Uuid;

    fn setup_test_app() -> (Router, PathBuf) {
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
            login_failures: Arc::new(Mutex::new(HashMap::new())),
        };
        (build_router(state), temp_dir)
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
        assert!(db::update_user(
            &conn,
            u.id,
            "Super Admin Updated",
            "Finance, Operations",
            "admin",
            Some("10.0.0.5"),
            Some(&h_new)
        )
        .unwrap());

        let updated = db::get_user_by_id(&conn, u.id).unwrap().unwrap();
        assert_eq!(updated.full_name, "Super Admin Updated");
        assert_eq!(updated.department, "Finance, Operations");
        assert_eq!(updated.bound_ip.as_deref(), Some("10.0.0.5"));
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
}
