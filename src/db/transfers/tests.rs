    use super::*;
    use crate::db::{audit::verify_audit_chain, open_db, users::create_user};

    #[test]
    fn test_archive_on_expiry_hides_from_recipient_but_keeps_for_sender() {
        let conn = open_db(":memory:").unwrap();

        let sender_id = create_user(&conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", Some("1.55.2.10"), "hash1").unwrap();
        let recipient_id = create_user(&conn, "youssef", "Youssef Ahmed", "Logistics", "user", Some("1.55.2.20"), "hash2").unwrap();

        create_transfer(
            &conn,
            &NewTransfer {
                id: "drop_active",
                sender_id,
                sender_ip: "1.55.2.10",
                original_filename: "active_orders.pdf",
                mime_type: "application/pdf",
                file_size_bytes: 2048,
                stored_blob_name: "blob_active.enc",
                sha256_hash: "aaa111",
                nonce_hex: "nonce1",
                is_sanitized: true,
                is_quarantined: false,
                security_status: "CLEAN",
                security_flags: "",
                visibility_mode: "specific_users",
                target_department: None,
                pin_hash: Some("pin_hash_1"),
                max_downloads: Some(3),
                note: None,
                expires_at: "2099-01-01T00:00:00.000Z",
                recipient_user_ids: &[recipient_id],
                parent_transfer_id: None,
                thread_id: None,
            },
        ).unwrap();

        create_transfer(
            &conn,
            &NewTransfer {
                id: "drop_expired",
                sender_id,
                sender_ip: "1.55.2.10",
                original_filename: "old_roster.pdf",
                mime_type: "application/pdf",
                file_size_bytes: 4096,
                stored_blob_name: "blob_expired.enc",
                sha256_hash: "bbb222",
                nonce_hex: "nonce2",
                is_sanitized: false,
                is_quarantined: false,
                security_status: "CLEAN",
                security_flags: "",
                visibility_mode: "specific_users",
                target_department: None,
                pin_hash: None,
                max_downloads: None,
                note: None,
                expires_at: "2020-01-01T00:00:00.000Z",
                recipient_user_ids: &[recipient_id],
                parent_transfer_id: None,
                thread_id: None,
            },
        ).unwrap();

        let inbox = list_recipient_inbox(&conn, recipient_id, "Logistics").unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].id, "drop_active");

        let sent = list_sender_vault(&conn, sender_id).unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent.iter().find(|t| t.id == "drop_expired").unwrap().status, "ARCHIVED");
    }

    #[test]
    fn test_soft_delete_and_hard_delete_blocks() {
        let conn = open_db(":memory:").unwrap();
        let sender_id = create_user(&conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", None, "hash1").unwrap();

        create_transfer(
            &conn,
            &NewTransfer {
                id: "drop_soft",
                sender_id,
                sender_ip: "1.55.2.10",
                original_filename: "memo.pdf",
                mime_type: "application/pdf",
                file_size_bytes: 1024,
                stored_blob_name: "blob_soft.enc",
                sha256_hash: "ccc333",
                nonce_hex: "nonce3",
                is_sanitized: false,
                is_quarantined: false,
                security_status: "CLEAN",
                security_flags: "",
                visibility_mode: "department",
                target_department: Some("Logistics"),
                pin_hash: None,
                max_downloads: None,
                note: None,
                expires_at: "2099-01-01T00:00:00.000Z",
                recipient_user_ids: &[],
                parent_transfer_id: None,
                thread_id: None,
            },
        ).unwrap();

        assert!(conn.execute("DELETE FROM transfers WHERE id = 'drop_soft'", []).is_err());
        assert!(conn.execute("DELETE FROM users WHERE id = ?1", params![sender_id]).is_err());

        assert!(soft_delete_transfer(&conn, "drop_soft", sender_id, "1.55.2.10").unwrap());
        assert_eq!(list_sender_vault(&conn, sender_id).unwrap().len(), 0);

        let raw_count: i64 = conn.query_row("SELECT COUNT(*) FROM transfers WHERE id = 'drop_soft'", [], |r| r.get(0)).unwrap();
        assert_eq!(raw_count, 1);
        assert_eq!(verify_audit_chain(&conn).unwrap(), Ok(2));
    }
