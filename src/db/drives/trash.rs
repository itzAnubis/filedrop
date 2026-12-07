use super::*;


/// Lists soft-deleted folders and files in a drive (Recycle Bin).
pub fn list_drive_trash(
    conn: &Connection,
    drive_id: &str,
) -> Result<(Vec<DriveTrashFolder>, Vec<DriveTrashFile>)> {
    let mut fstmt = conn.prepare(
        "SELECT f.id, f.name, f.deleted_at, COALESCE(u.full_name, 'Admin')
         FROM drive_folders f
         LEFT JOIN users u ON u.id = f.deleted_by
         WHERE f.drive_id = ?1 AND f.deleted_at IS NOT NULL
         ORDER BY f.deleted_at DESC",
    )?;
    let folders: Vec<DriveTrashFolder> = fstmt
        .query_map(params![drive_id], |r| {
            Ok(DriveTrashFolder {
                id: r.get(0)?,
                name: r.get(1)?,
                deleted_at: r.get(2)?,
                deleted_by_name: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;

    let mut stmt = conn.prepare(
        "SELECT f.id, f.name, v.file_size_bytes, f.deleted_at, COALESCE(u.full_name, 'Admin')
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         LEFT JOIN users u ON u.id = f.deleted_by
         WHERE f.drive_id = ?1 AND f.deleted_at IS NOT NULL
         ORDER BY f.deleted_at DESC",
    )?;
    let files: Vec<DriveTrashFile> = stmt
        .query_map(params![drive_id], |r| {
            Ok(DriveTrashFile {
                id: r.get(0)?,
                name: r.get(1)?,
                file_size_bytes: r.get(2)?,
                deleted_at: r.get(3)?,
                deleted_by_name: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;

    Ok((folders, files))
}


pub fn restore_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
) -> Result<bool> {
    // If the parent folder is still deleted, restore the file to drive root so it's immediately visible
    let parent_deleted: bool = conn
        .query_row(
            "SELECT CASE WHEN f.folder_id IS NOT NULL AND EXISTS(
                SELECT 1 FROM drive_folders d WHERE d.id = f.folder_id AND d.deleted_at IS NOT NULL
            ) THEN 1 ELSE 0 END
             FROM drive_files f WHERE f.id = ?1 AND f.drive_id = ?2",
            params![file_id, drive_id],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .unwrap_or(false);

    let changed = if parent_deleted {
        conn.execute(
            "UPDATE drive_files SET deleted_at = NULL, deleted_by = NULL, folder_id = NULL
             WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
            params![file_id, drive_id],
        )?
    } else {
        conn.execute(
            "UPDATE drive_files SET deleted_at = NULL, deleted_by = NULL
             WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
            params![file_id, drive_id],
        )?
    };
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            None,
            None,
            actor_user_id,
            "RESTORE",
            "Restored file from Recycle Bin",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}


pub fn restore_drive_folder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE drive_folders SET deleted_at = NULL, deleted_by = NULL
         WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
        params![folder_id, drive_id],
    )?;
    if changed > 0 {
        let _ = conn.execute(
            "UPDATE drive_files SET deleted_at = NULL, deleted_by = NULL
             WHERE folder_id = ?1 AND drive_id = ?2 AND deleted_at IS NOT NULL",
            params![folder_id, drive_id],
        );
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            None,
            Some(folder_id),
            None,
            actor_user_id,
            "RESTORE",
            "Restored folder from Recycle Bin",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}


/// Returns total active bytes stored in a shared drive (for quota enforcement & progress bar).
pub fn get_drive_used_bytes(conn: &Connection, drive_id: &str) -> Result<i64> {
    conn.query_row(
        "SELECT COALESCE(SUM(v.file_size_bytes), 0)
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id
         WHERE f.drive_id = ?1 AND f.deleted_at IS NULL",
        params![drive_id],
        |r| r.get(0),
    )
}
