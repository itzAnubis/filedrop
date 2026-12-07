use super::*;


#[tokio::test]
async fn test_audit_search_csv_storage_purge_bulk_users_and_reply_threads() {
    let (app, state, temp_dir) = setup_test_app_with_state();

    // Create an admin user (id=4)
    let admin_id = {
        let conn = state.db.lock().unwrap();
        let h = crypto::hash_pin("AdminPass1").unwrap();
        db::create_user(
            &conn,
            "rootadmin",
            "Root Admin",
            "IT_Systems",
            "admin",
            None,
            &h,
        )
        .unwrap()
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 10], 5000))))
                .body(Body::from(body_initial))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::CREATED);
    let tid1 = serde_json::from_slice::<serde_json::Value>(
        &axum::body::to_bytes(up_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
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
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 30], 5000))))
                .body(Body::from(body_reply.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_reply.status(), StatusCode::SEE_OTHER);
    assert!(
        unauth_reply
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("reply_forbidden")
    );

    // 3. Recipient (id=2) replies with draft_v2.txt -> redirected to new drop in same thread
    let ok_reply = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/d/{}/reply", tid1))
                .header("X-User-Id", "2")
                .header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .extension(ConnectInfo(SocketAddr::from(([192, 168, 1, 20], 5000))))
                .body(Body::from(body_reply))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_reply.status(), StatusCode::SEE_OTHER);
    let loc = ok_reply
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.contains("ok=reply_sent:"));
    let tid2 = loc
        .trim_start_matches("/d/")
        .split('?')
        .next()
        .unwrap()
        .to_string();
    assert_ne!(tid1, tid2);

    // User 1 should now see tid2 in their Inbox with thread_count == 2, and both appear on /d/{tid2}
    {
        let conn = state.db.lock().unwrap();
        let u1_inbox = db::list_recipient_inbox(&conn, 1, "IT_Systems").unwrap();
        let reply_row = u1_inbox
            .iter()
            .find(|t| t.id == tid2)
            .expect("reply in sender inbox");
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
        axum::body::to_bytes(audit_page_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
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
    assert!(
        csv_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/csv")
    );
    let csv_text = String::from_utf8(
        axum::body::to_bytes(csv_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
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
    assert!(
        purge_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=blobs_purged:1:")
    );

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
                .body(Body::from(format!(
                    "action=disable&user_ids=2,3,{}",
                    admin_id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bulk_resp.status(), StatusCode::SEE_OTHER);
    assert!(
        bulk_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("ok=bulk_disabled:2")
    );

    {
        let conn = state.db.lock().unwrap();
        assert!(!db::get_user_by_id(&conn, 2).unwrap().unwrap().is_active);
        assert!(!db::get_user_by_id(&conn, 3).unwrap().unwrap().is_active);
        assert!(
            db::get_user_by_id(&conn, admin_id)
                .unwrap()
                .unwrap()
                .is_active
        );
    }

    let _ = fs::remove_dir_all(temp_dir);
}
