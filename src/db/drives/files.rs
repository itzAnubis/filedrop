use super::*;

#[allow(clippy::too_many_arguments)]
pub fn upload_drive_file(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    new_file_id: &str,
    new_version_id: &str,
    filename: &str,
    mime_type: &str,
    file_size_bytes: i64,
    stored_blob_name: &str,
    sha256_hash: &str,
    nonce_hex: &str,
    actor_user_id: i64,
) -> Result<(String, i64)> {
    upload_drive_file_with_security(
        conn,
        drive_id,
        folder_id,
        new_file_id,
        new_version_id,
        filename,
        mime_type,
        file_size_bytes,
        stored_blob_name,
        sha256_hash,
        nonce_hex,
        false,
        "CLEAN",
        "",
        actor_user_id,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn upload_drive_file_with_security(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    new_file_id: &str,
    new_version_id: &str,
    filename: &str,
    mime_type: &str,
    file_size_bytes: i64,
    stored_blob_name: &str,
    sha256_hash: &str,
    nonce_hex: &str,
    is_quarantined: bool,
    security_status: &str,
    security_flags: &str,
    actor_user_id: i64,
) -> Result<(String, i64)> {
    // Check if an active file with the same name already exists in this folder
    let existing: Option<(String, i64)> = conn
        .query_row(
            "SELECT id, current_version FROM drive_files
             WHERE drive_id = ?1
               AND deleted_at IS NULL
               AND ((?2 IS NULL AND folder_id IS NULL) OR folder_id = ?2)
               AND LOWER(name) = LOWER(?3)",
            params![drive_id, folder_id, filename],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let (file_id, version_num, action) = if let Some((eid, cur_ver)) = existing {
        let next_ver = cur_ver + 1;
        conn.execute(
            "UPDATE drive_files
             SET current_version = ?1, updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             WHERE id = ?2",
            params![next_ver, eid],
        )?;
        (eid, next_ver, "NEW_VERSION")
    } else {
        conn.execute(
            "INSERT INTO drive_files (id, drive_id, folder_id, name, current_version, created_by)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![new_file_id, drive_id, folder_id, filename, actor_user_id],
        )?;
        (new_file_id.to_string(), 1, "UPLOAD")
    };

    conn.execute(
        "INSERT INTO drive_file_versions (
            id, file_id, version_num, uploaded_by, mime_type, file_size_bytes,
            stored_blob_name, sha256_hash, nonce_hex,
            is_quarantined, security_status, security_flags
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            new_version_id,
            file_id,
            version_num,
            actor_user_id,
            mime_type,
            file_size_bytes,
            stored_blob_name,
            sha256_hash,
            nonce_hex,
            if is_quarantined { 1 } else { 0 },
            security_status,
            security_flags,
        ],
    )?;

    let rev = next_drive_revision(conn, drive_id)?;
    let sec_note = if security_flags.is_empty() {
        String::new()
    } else {
        format!(" [{} : {}]", security_status, security_flags)
    };
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(&file_id),
        folder_id,
        Some(version_num),
        actor_user_id,
        action,
        &format!("{} (v{}){}", filename, version_num, sec_note),
    )?;

    Ok((file_id, version_num))
}

pub fn get_drive_file_for_download(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
) -> Result<Option<DriveFileBlobInfo>> {
    conn.query_row(
        "SELECT f.id, f.drive_id, f.folder_id, f.name, f.current_version, v.mime_type,
                v.file_size_bytes, v.stored_blob_name, v.nonce_hex, v.sha256_hash,
                v.is_quarantined, v.security_status, v.security_flags,
                u.full_name, v.created_at
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         JOIN users u ON u.id = v.uploaded_by
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
        params![file_id, drive_id],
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
                nonce_hex: row.get(8)?,
                sha256_hash: row.get(9)?,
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

pub fn record_drive_file_download(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    version_num: i64,
    filename: &str,
    actor_user_id: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE drive_file_versions SET download_count = download_count + 1
         WHERE file_id = ?1 AND version_num = ?2",
        params![file_id, version_num],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        None,
        Some(version_num),
        actor_user_id,
        "DOWNLOAD",
        &format!("Downloaded {} (v{})", filename, version_num),
    )?;
    Ok(())
}

pub fn record_drive_file_preview(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    version_num: i64,
    filename: &str,
    actor_user_id: i64,
) -> Result<()> {
    conn.execute(
        "UPDATE drive_file_versions SET preview_count = preview_count + 1
         WHERE file_id = ?1 AND version_num = ?2",
        params![file_id, version_num],
    )?;
    let rev: i64 = conn.query_row(
        "SELECT current_revision FROM shared_drives WHERE id = ?1",
        params![drive_id],
        |row| row.get(0),
    )?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        None,
        Some(version_num),
        actor_user_id,
        "PREVIEW",
        &format!("Previewed {} (v{})", filename, version_num),
    )?;
    Ok(())
}

pub fn delete_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
) -> Result<Option<Option<String>>> {
    let info: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT name, folder_id FROM drive_files WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![file_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((file_name, folder_id)) = info else {
        return Ok(None);
    };

    let rows = conn.execute(
        "UPDATE drive_files
         SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), deleted_by = ?1
         WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![actor_user_id, file_id, drive_id],
    )?;
    if rows == 0 {
        return Ok(None);
    }

    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        folder_id.as_deref(),
        None,
        actor_user_id,
        "DELETE",
        &format!("Deleted file '{}'", file_name),
    )?;
    Ok(Some(folder_id))
}

/// Checks out (locks) a drive file for editing by `actor_user_id`.
/// Returns `Ok(Ok(()))` if checked out, or `Ok(Err(holder_name))` if locked by another user.
pub fn checkout_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
) -> Result<std::result::Result<(), String>> {
    let existing: Option<(Option<i64>, Option<String>)> = conn
        .query_row(
            "SELECT f.checked_out_by, u.full_name
             FROM drive_files f
             LEFT JOIN users u ON u.id = f.checked_out_by
             WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
            params![file_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((holder_id, holder_name)) = existing else {
        return Ok(Err("File not found".to_string()));
    };
    if let Some(hid) = holder_id
        && hid != actor_user_id
    {
        return Ok(Err(
            holder_name.unwrap_or_else(|| "another user".to_string())
        ));
    }

    conn.execute(
        "UPDATE drive_files
         SET checked_out_by = ?1, checked_out_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?2 AND drive_id = ?3",
        params![actor_user_id, file_id, drive_id],
    )?;
    let rev = next_drive_revision(conn, drive_id)?;
    let _ = log_drive_event(
        conn,
        drive_id,
        rev,
        Some(file_id),
        None,
        None,
        actor_user_id,
        "RENAME",
        "Checked out file for editing",
    );
    Ok(Ok(()))
}

/// Releases a file checkout lock (allowed for the lock holder or a drive manager/admin).
pub fn checkin_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    actor_user_id: i64,
    is_manager: bool,
) -> Result<bool> {
    let changed = if is_manager {
        conn.execute(
            "UPDATE drive_files SET checked_out_by = NULL, checked_out_at = NULL
             WHERE id = ?1 AND drive_id = ?2 AND checked_out_by IS NOT NULL",
            params![file_id, drive_id],
        )?
    } else {
        conn.execute(
            "UPDATE drive_files SET checked_out_by = NULL, checked_out_at = NULL
             WHERE id = ?1 AND drive_id = ?2 AND checked_out_by = ?3",
            params![file_id, drive_id, actor_user_id],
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
            "Checked in (unlocked) file",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Moves a drive file to another folder (`dest_folder_id = None` moves to drive root).
pub fn move_drive_file(
    conn: &Connection,
    drive_id: &str,
    file_id: &str,
    dest_folder_id: Option<&str>,
    actor_user_id: i64,
) -> Result<bool> {
    if let Some(dfid) = dest_folder_id {
        let exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![dfid, drive_id],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Ok(false);
        }
    }

    let changed = conn.execute(
        "UPDATE drive_files
         SET folder_id = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![dest_folder_id, file_id, drive_id],
    )?;
    if changed > 0 {
        let rev = next_drive_revision(conn, drive_id)?;
        let _ = log_drive_event(
            conn,
            drive_id,
            rev,
            Some(file_id),
            dest_folder_id,
            None,
            actor_user_id,
            "MOVE",
            "Moved file to another folder",
        );
        Ok(true)
    } else {
        Ok(false)
    }
}
