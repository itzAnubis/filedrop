use super::*;


#[tokio::test]
async fn test_delete_user_dept_password_backup_zip_versions_checkout_trash_and_search() {
    let (app, state, temp_dir) = setup_test_app_with_state();

    let (admin_id, dept_user_id) = {
        let conn = state.db.lock().unwrap();
        let h = crypto::hash_pin("AdminPass1").unwrap();
        let a = db::create_user(
            &conn,
            "superadmin",
            "Super Admin",
            "IT_Systems",
            "admin",
            None,
            &h,
        )
        .unwrap();
        let u = db::create_user(
            &conn,
            "temp_member",
            "Temp Member",
            "TempDept",
            "user",
            None,
            &h,
        )
        .unwrap();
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
                .body(Body::from(
                    "current_password=pass123&new_password=NewPass456&confirm_password=NewPass456",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pw_resp.status(), StatusCode::SEE_OTHER);
    assert!(
        pw_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=pw_changed")
    );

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
    assert!(
        del_dept_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=dept_deleted:1:0")
    );
    {
        let conn = state.db.lock().unwrap();
        assert!(
            !db::list_users(&conn)
                .unwrap()
                .iter()
                .any(|u| u.id == dept_user_id)
        );
        assert!(
            !db::list_departments(&conn)
                .unwrap()
                .iter()
                .any(|d| d == "TempDept")
        );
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
    assert!(
        self_del
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("err=self_delete")
    );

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
    assert!(
        del_u3
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=user_deleted")
    );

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
    let bkp_bytes = axum::body::to_bytes(bkp_resp.into_body(), usize::MAX)
        .await
        .unwrap();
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
                .body(Body::from(
                    "name=SMB+Replacement&departments=Logistics&department_role=editor&quota_mb=50",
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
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
    let zip_bytes = axum::body::to_bytes(zip_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    assert!(
        zip_bytes
            .windows(b"Projects/Q4/plan.txt".len())
            .any(|w| w == b"Projects/Q4/plan.txt")
    );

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
        axum::body::to_bytes(search_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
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
                .uri(format!(
                    "/drives/{}/files/{}/versions/1/rollback",
                    drive_id, file_id
                ))
                .header("X-User-Id", "1")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        rb_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=version_restored")
    );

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
    assert!(
        co2.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("err=file_checked_out")
    );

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
    assert!(
        mv_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=file_moved")
    );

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
    assert!(
        restore_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=trash_restored")
    );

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
