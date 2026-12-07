use super::*;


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
    let loc = create_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let drive_id = loc
        .trim_start_matches("/drives/")
        .split('?')
        .next()
        .unwrap()
        .to_string();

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
    assert!(
        denied_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("forbidden")
    );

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
    assert_eq!(
        app.clone().oneshot(mkdir_req).await.unwrap().status(),
        StatusCode::SEE_OTHER
    );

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
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={}", boundary),
        )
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
        axum::body::to_bytes(view_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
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
    db::create_user(
        &conn,
        "super",
        "Super Admin",
        "IT_Systems, Command",
        "admin",
        None,
        &h_admin,
    )
    .unwrap();
    let depts = db::list_departments(&conn).unwrap();
    assert!(depts.contains(&"IT_Systems".to_string()));
    assert!(depts.contains(&"Command".to_string()));
    assert!(db::transfers::department_matches(
        Some("Command"),
        "IT_Systems, Command"
    ));
    assert!(db::transfers::department_matches(
        Some("Logistics, Command"),
        "IT_Systems, Command"
    ));
    assert!(!db::transfers::department_matches(
        Some("Finance"),
        "IT_Systems, Command"
    ));

    // Verify update_user + password reset via DB
    let u = db::get_user_by_username(&conn, "super").unwrap().unwrap();
    let h_new = crypto::hash_pin("NewPass999").unwrap();
    assert!(
        db::update_user_with_mac(
            &conn,
            u.id,
            "Super Admin Updated",
            "Finance, Operations",
            "admin",
            Some("10.0.0.5"),
            Some("AA:BB:CC:DD:EE:FF"),
            Some(&h_new)
        )
        .unwrap()
    );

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
        .body(Body::from(
            "full_name=Hack&departments=IT_Systems&role=admin",
        ))
        .unwrap();
    assert_eq!(
        app.oneshot(forbidden_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let _ = fs::remove_dir_all(temp_dir);
}


#[tokio::test]
async fn test_bound_ip_and_shared_drive_lock_reset_and_preview_only() {
    let (app, state, temp_dir) = setup_test_app_with_state();
    let h_pw = crypto::hash_pin("ippass123").unwrap();
    {
        let conn = state.db.lock().unwrap();
        db::create_user(
            &conn,
            "bounduser",
            "Bound User",
            "IT_Systems",
            "user",
            Some("10.10.10.5"),
            &h_pw,
        )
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
    assert!(
        ro_dl
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("preview_only_drive")
    );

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
        assert!(
            db::get_drive_by_id(&conn, &drive_id)
                .unwrap()
                .unwrap()
                .is_locked
        );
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
    assert!(
        while_locked
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_locked")
    );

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
    assert!(
        non_mgr_reset
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("forbidden")
    );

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
    assert!(
        mgr_reset
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_unlocked")
    );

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
