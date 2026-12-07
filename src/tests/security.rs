use super::*;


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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(exe_mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exe_res.status(), StatusCode::CREATED);
    let exe_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(exe_res.into_body(), usize::MAX)
            .await
            .unwrap(),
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
            axum::body::to_bytes(dash.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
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
            axum::body::to_bytes(gate.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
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
                .body(Body::from(
                    "name=SecDrive&departments=Logistics&department_role=editor",
                ))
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(drv_exe_mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(drv_up.status(), StatusCode::SEE_OTHER);
    assert!(
        drv_up
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_uploaded_flagged")
    );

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
