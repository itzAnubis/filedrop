use super::*;


#[tokio::test]
async fn test_multi_file_upload_and_programs_library_rbac() {
    let (app, state, temp_dir) = setup_test_app_with_state();

    // Create an admin user
    let h_pw = crypto::hash_pin("AdminPass1").unwrap();
    let admin_id = {
        let conn = state.db.lock().unwrap();
        db::create_user(
            &conn,
            "superadmin",
            "Super Admin",
            "IT_Systems",
            "admin",
            None,
            &h_pw,
        )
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
    assert_eq!(up_res.status(), StatusCode::SEE_OTHER);
    assert!(
        up_res
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("uploaded_multi:2:0")
    );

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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
        axum::body::to_bytes(user_page.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::from(prog_mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_up.status(), StatusCode::SEE_OTHER);
    assert!(
        admin_up
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("program_uploaded")
    );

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
    let dl_bytes = axum::body::to_bytes(user_dl.into_body(), usize::MAX)
        .await
        .unwrap();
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
        assert!(
            db::list_programs_filtered(&conn, None, None, "name_asc")
                .unwrap()
                .is_empty()
        );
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
        (
            "Excel 2021",
            "excel.exe",
            b"MZexcel_longer_payload".as_slice(),
        ),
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
                    .header(
                        "Content-Type",
                        format!("multipart/form-data; boundary={}", boundary),
                    )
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
        let by_name_desc = db::list_programs_filtered(
            &conn,
            Some(&folder_id),
            Some("CustomOfficeCat"),
            "name_desc",
        )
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
        assert!(
            db::list_program_subfolders(&conn, None, "name_asc")
                .unwrap()
                .is_empty()
        );
        assert!(
            db::list_programs_filtered(&conn, Some(&folder_id), None, "name_asc")
                .unwrap()
                .is_empty()
        );

        let logs = db::list_audit_logs(&conn, 50).unwrap();
        assert!(
            logs.iter()
                .any(|l| l.transfer_id == "PROGRAMS_PAGE" && l.action == "VIEW")
        );
        assert!(
            logs.iter()
                .any(|l| l.transfer_id.starts_with("PROG:") && l.action == "UPLOAD")
        );
        assert!(
            logs.iter()
                .any(|l| l.transfer_id.starts_with("PROG:") && l.action == "DOWNLOAD_OK")
        );
        assert!(
            logs.iter()
                .any(|l| l.transfer_id.starts_with("PROG_FOLDER:") && l.action == "SOFT_DELETED")
        );
        assert!(db::verify_audit_chain(&conn).unwrap().is_ok());
    }

    let _ = fs::remove_dir_all(temp_dir);
}
