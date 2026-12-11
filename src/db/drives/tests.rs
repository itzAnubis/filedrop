use super::*;
use crate::db::{create_user, get_user_by_username, open_db};

#[test]
fn test_drive_roles_subfolders_and_versioning() {
    let conn = open_db(":memory:").unwrap();
    create_user(
        &conn,
        "officer1",
        "Officer One",
        "IT_Systems",
        "officer",
        None,
        "h",
    )
    .unwrap();
    create_user(
        &conn,
        "log1",
        "Logistics User",
        "Logistics",
        "user",
        None,
        "h",
    )
    .unwrap();
    create_user(&conn, "fin1", "Finance User", "Finance", "user", None, "h").unwrap();

    let officer = get_user_by_username(&conn, "officer1").unwrap().unwrap();
    let log_user = get_user_by_username(&conn, "log1").unwrap().unwrap();
    let fin_user = get_user_by_username(&conn, "fin1").unwrap().unwrap();

    create_shared_drive(
        &conn,
        "drv1001",
        "Joint Ops",
        "Shared workspace",
        officer.id,
        None,
        false,
        &[
            ("IT_Systems".to_string(), DriveRole::Editor),
            ("Logistics".to_string(), DriveRole::ReadOnly),
        ],
    )
    .unwrap();

    assert_eq!(
        resolve_user_drive_role(&conn, "drv1001", &officer).unwrap(),
        Some(DriveRole::Manager)
    );
    assert_eq!(
        resolve_user_drive_role(&conn, "drv1001", &log_user).unwrap(),
        Some(DriveRole::ReadOnly)
    );
    assert_eq!(
        resolve_user_drive_role(&conn, "drv1001", &fin_user).unwrap(),
        None
    );

    create_subfolder(&conn, "drv1001", "fld1", None, "2026", None, officer.id).unwrap();
    create_subfolder(
        &conn,
        "drv1001",
        "fld2",
        Some("fld1"),
        "Manifests",
        None,
        officer.id,
    )
    .unwrap();

    let (f_id1, v1) = upload_drive_file(
        &conn,
        "drv1001",
        Some("fld2"),
        "fil1",
        "ver1",
        "report.pdf",
        "application/pdf",
        1024,
        "blob_1",
        "sha1",
        "nonce1",
        officer.id,
    )
    .unwrap();
    assert_eq!(v1, 1);

    // Uploading same filename in same folder auto-creates v2
    let (f_id2, v2) = upload_drive_file(
        &conn,
        "drv1001",
        Some("fld2"),
        "fil2",
        "ver2",
        "report.pdf",
        "application/pdf",
        2048,
        "blob_2",
        "sha2",
        "nonce2",
        officer.id,
    )
    .unwrap();
    assert_eq!(f_id1, f_id2);
    assert_eq!(v2, 2);

    let (breadcrumbs, folders, files) =
        list_folder_contents(&conn, "drv1001", Some("fld2")).unwrap();
    assert_eq!(breadcrumbs.len(), 2);
    assert_eq!(breadcrumbs[0].name, "2026");
    assert_eq!(breadcrumbs[1].name, "Manifests");
    assert!(folders.is_empty());
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].current_version, 2);
    assert_eq!(files[0].file_size_bytes, 2048);

    let events = list_drive_events(&conn, "drv1001", 10).unwrap();
    assert_eq!(events[0].action, "NEW_VERSION");
}

#[test]
fn test_drive_unlock_lockout() {
    let conn = open_db(":memory:").unwrap();
    create_user(&conn, "admin1", "Admin", "IT", "admin", None, "h").unwrap();
    let admin = get_user_by_username(&conn, "admin1").unwrap().unwrap();

    create_shared_drive(
        &conn,
        "drvlock",
        "Locked Drive",
        "",
        admin.id,
        Some("hash"),
        false,
        &[],
    )
    .unwrap();
    for _ in 0..4 {
        record_drive_unlock_attempt(&conn, "drvlock", admin.id, false).unwrap();
    }
    assert!(
        !get_drive_by_id(&conn, "drvlock")
            .unwrap()
            .unwrap()
            .is_locked
    );

    record_drive_unlock_attempt(&conn, "drvlock", admin.id, false).unwrap();
    assert!(
        get_drive_by_id(&conn, "drvlock")
            .unwrap()
            .unwrap()
            .is_locked
    );
}
