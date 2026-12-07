use super::*;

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
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={}", boundary),
        )
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::from(body_str))
        .unwrap();

    let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::CREATED);

    let bytes = axum::body::to_bytes(upload_resp.into_body(), usize::MAX)
        .await
        .unwrap();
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
    assert_eq!(
        app.clone().oneshot(forbidden_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let wrong_pin_req = Request::builder()
        .method("POST")
        .uri(format!("/api/transfers/{}/download", transfer_id))
        .header("X-User-Id", "2")
        .header("Content-Type", "application/json")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
        .body(Body::from(r#"{"pin":"0000"}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_pin_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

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
    let downloaded = axum::body::to_bytes(ok_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&downloaded[..], b"Top secret unit movement");

    let second_try = Request::builder()
        .method("POST")
        .uri(format!("/api/transfers/{}/download", transfer_id))
        .header("X-User-Id", "2")
        .header("Content-Type", "application/json")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5002))))
        .body(Body::from(r#"{"pin":"7788"}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(second_try).await.unwrap().status(),
        StatusCode::GONE
    );

    let sender_copy = Request::builder()
        .method("POST")
        .uri(format!("/api/transfers/{}/download", transfer_id))
        .header("X-User-Id", "1")
        .header("Content-Type", "application/json")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(sender_copy).await.unwrap().status(),
        StatusCode::OK
    );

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
    assert_eq!(
        app.clone().oneshot(audit_req).await.unwrap().status(),
        StatusCode::OK
    );

    let users_req = Request::builder()
        .method("GET")
        .uri("/admin/users")
        .header(header::COOKIE, &session_kv)
        .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5555))))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(users_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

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
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={}", boundary),
        )
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
        .body(Body::from(body_str))
        .unwrap();
    let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
    let created: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(upload_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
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
    assert_eq!(
        app.clone().oneshot(gate_req).await.unwrap().status(),
        StatusCode::OK
    );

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
        assert_eq!(
            app.clone().oneshot(dl_req).await.unwrap().status(),
            StatusCode::OK
        );
    }

    let _ = fs::remove_dir_all(temp_dir);
}


#[tokio::test]
async fn test_all_transfer_visibility_modes_and_isolation() {
    let (app, state, temp_dir) = setup_test_app_with_state();
    let h = crypto::hash_pin("pass123").unwrap();
    let (admin_id, u_ar1, u_ar2) = {
        let conn = state.db.lock().unwrap();
        let a = db::create_user(
            &conn,
            "sysadmin",
            "Sys Admin",
            "IT_Systems",
            "admin",
            None,
            &h,
        )
        .unwrap();
        let r1 =
            db::create_user(&conn, "shaker", "Shaker", "تخطيط، نظم", "user", None, &h).unwrap();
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(body_spec))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created_spec: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(body_dept))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_dept.status(), StatusCode::CREATED);
    let tid_dept = serde_json::from_slice::<serde_json::Value>(
        &axum::body::to_bytes(resp_dept.into_body(), usize::MAX)
            .await
            .unwrap(),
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(body_link))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_link.status(), StatusCode::CREATED);
    let tid_link = serde_json::from_slice::<serde_json::Value>(
        &axum::body::to_bytes(resp_link.into_body(), usize::MAX)
            .await
            .unwrap(),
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(body_str))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::CREATED);
    let tid = serde_json::from_slice::<serde_json::Value>(
        &axum::body::to_bytes(upload_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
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
