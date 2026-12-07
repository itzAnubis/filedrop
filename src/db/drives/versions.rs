use super::*;


pub fn list_drive_events(
    conn: &Connection,
    drive_id: &str,
    limit: i64,
) -> Result<Vec<DriveEventRecord>> {
    let mut stmt = conn.prepare(
        "SELECT e.id, e.revision_num, e.action, u.full_name, e.details, e.created_at
         FROM drive_events e
         JOIN users u ON u.id = e.actor_user_id
         WHERE e.drive_id = ?1
         ORDER BY e.id DESC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![drive_id, limit], |row| {
        Ok(DriveEventRecord {
            id: row.get(0)?,
            revision_num: row.get(1)?,
            action: row.get(2)?,
            actor_name: row.get(3)?,
            details: row.get(4)?,
            created_at: row.get(5)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}


/// Lists all versions of a file in a shared drive (newest first).
#[allow(clippy::type_complexity)]
pub fn list_drive_file_versions(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
) -> Result<Option<(String, Option<String>, Vec<DriveFileVersionRecord>)>> {
    let meta: Option<(String, Option<String>, i64)> = conn
        .query_row(
            "SELECT name, folder_id, current_version FROM drive_files WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![file_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((file_name, folder_id, current_ver)) = meta else {
        return Ok(None);
    };

    let mut stmt = conn.prepare(
        "SELECT v.version_num, v.mime_type, v.file_size_bytes, v.sha256_hash,
                u.full_name, v.download_count, v.created_at
         FROM drive_file_versions v
         JOIN users u ON u.id = v.uploaded_by
         WHERE v.file_id = ?1
         ORDER BY v.version_num DESC",
    )?;
    let rows = stmt.query_map(params![file_id], |r| {
        let ver: i64 = r.get(0)?;
        Ok(DriveFileVersionRecord {
            version_num: ver,
            mime_type: r.get(1)?,
            file_size_bytes: r.get(2)?,
            sha256_hash: r.get(3)?,
            uploaded_by_name: r.get(4)?,
            download_count: r.get(5)?,
            created_at: r.get(6)?,
            is_current: ver == current_ver,
        })
    })?;
    let versions: Vec<DriveFileVersionRecord> = rows.collect::<Result<Vec<_>>>()?;
    Ok(Some((file_name, folder_id, versions)))
}


/// Loads blob info for a specific historical version of a drive file.
pub fn get_drive_file_version_for_download(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    version_num: i64,
) -> Result<Option<DriveFileBlobInfo>> {
    conn.query_row(
        "SELECT f.id, f.drive_id, f.folder_id, f.name, v.version_num, v.mime_type,
                v.file_size_bytes, v.stored_blob_name, v.sha256_hash, v.nonce_hex,
                v.is_quarantined, v.security_status, v.security_flags,
                u.full_name, v.created_at
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = ?3
         JOIN users u ON u.id = v.uploaded_by
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
        params![file_id, drive_id, version_num],
        |row| {
            Ok(DriveFileBlobInfo {
                file_id: row.get(0)?,
                drive_id: row.get(1)?,
                folder_id: row.get(2)?,
                name: row.get(3)?,
                version_num: row.get(4)?,
                mime_type: row.get(5)?,
                file_size_bytes: row.get(6)?,
                stored_blob_name: row.get(7)?,
                sha256_hash: row.get(8)?,
                nonce_hex: row.get(9)?,
                is_quarantined: row.get::<_, i64>(10)? != 0,
                security_status: row.get(11)?,
                security_flags: row.get(12)?,
                uploaded_by_name: row.get(13)?,
                created_at: row.get(14)?,
            })
        },
    )
    .optional()
}


/// Rolls back `drive_files.current_version` to an existing version number and logs a ROLLBACK event.
pub fn rollback_drive_file_version(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    target_version: i64,
    actor_user_id: i64,
) -> Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM drive_file_versions v
         JOIN drive_files f ON f.id = v.file_id
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL AND v.version_num = ?3",
        params![file_id, drive_id, target_version],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(false);
    }

    let changed = conn.execute(
        "UPDATE drive_files
         SET current_version = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![target_version, file_id, drive_id],
    )?;
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            None,
            Some(target_version),
            actor_user_id,
            "ROLLBACK",
            &format!("Rolled back file to v{}", target_version),
        );
        Ok(true)
    } else {
        Ok(false)
    }
}
