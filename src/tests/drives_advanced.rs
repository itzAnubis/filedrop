use super::*;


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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
                .uri(format!(
                    "/drives/{}/files/{}/preview",
                    drive_id, open_file_id
                ))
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
                .uri(format!(
                    "/drives/{}/files/{}/preview",
                    drive_id, pin_file_id
                ))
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
    assert!(locked_preview_html.contains(&format!(
        "/drives/{}/folder/{}/unlock",
        drive_id, secret_fid
    )));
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
    assert!(
        wrong_fld_unlock
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("invalid_folder_pw")
    );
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
        ro_fld_unlock
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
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
                .uri(format!(
                    "/drives/{}/files/{}/preview",
                    drive_id, pin_file_id
                ))
                .header("X-User-Id", "2")
                .header(
                    header::COOKIE,
                    format!("filedrop_lang=en; {}", ro_fld_cookie),
                )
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
                .body(Body::from(format!(
                    "name=UpdatedDocs&return_to=/drives/{}",
                    drive_id
                )))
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
                .uri(format!(
                    "/drives/{}/files/{}/delete",
                    drive_id, open_file_id
                ))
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
        assert!(
            db::get_drive_file_for_download(&conn, &drive_id, &open_file_id)
                .unwrap()
                .is_none()
        );
        assert!(
            db::get_drive_file_for_download(&conn, &drive_id, &pin_file_id)
                .unwrap()
                .is_none()
        );
        assert!(
            db::get_subfolder_by_id(&conn, &drive_id, &secret_fid)
                .unwrap()
                .is_none()
        );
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
    assert!(
        del_drv
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_deleted")
    );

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
    assert!(
        after_del_get
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("drive_not_found")
    );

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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_res.status(), StatusCode::CREATED);
    let up_body = axum::body::to_bytes(up_res.into_body(), usize::MAX)
        .await
        .unwrap();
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([1, 55, 2, 33], 5000))))
                .body(Body::from(mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_res.status(), StatusCode::CREATED);
    let up_bytes = axum::body::to_bytes(up_res.into_body(), usize::MAX)
        .await
        .unwrap();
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
