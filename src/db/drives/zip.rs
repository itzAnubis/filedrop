use super::*;

/// Recursively collects all non-deleted files in a folder (or entire drive if `folder_id` is None)
/// for ZIP download, skipping password-locked subfolders.
pub fn collect_folder_zip_entries(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
    prefix: &str,
) -> Result<Vec<DriveZipEntry>> {
    let mut out = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT f.name, v.stored_blob_name, v.nonce_hex
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         WHERE f.drive_id = ?1 AND f.deleted_at IS NULL
           AND ((?2 IS NULL AND f.folder_id IS NULL) OR f.folder_id = ?2)
         ORDER BY f.name COLLATE NOCASE ASC",
    )?;
    let frows = stmt.query_map(params![drive_id, folder_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in frows {
        let (name, blob, nonce) = row?;
        let rel_path = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        out.push(DriveZipEntry {
            rel_path,
            stored_blob_name: blob,
            nonce_hex: nonce,
        });
    }

    let mut dstmt = conn.prepare(
        "SELECT id, name FROM drive_folders
         WHERE drive_id = ?1 AND deleted_at IS NULL AND password_hash IS NULL
           AND ((?2 IS NULL AND parent_id IS NULL) OR parent_id = ?2)
         ORDER BY name COLLATE NOCASE ASC",
    )?;
    let subdirs: Vec<(String, String)> = dstmt
        .query_map(params![drive_id, folder_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>>>()?;

    for (sub_id, sub_name) in subdirs {
        let next_prefix = if prefix.is_empty() {
            sub_name
        } else {
            format!("{}/{}", prefix, sub_name)
        };
        let mut child_entries =
            collect_folder_zip_entries(conn, drive_id, Some(&sub_id), &next_prefix)?;
        out.append(&mut child_entries);
    }

    Ok(out)
}

/// Collects blob info for a list of explicitly selected file IDs in a drive (for multi-select ZIP download).
pub fn collect_selected_zip_entries(
    conn: &Connection,
    drive_id: &str,
    file_ids: &[String],
) -> Result<Vec<DriveZipEntry>> {
    let mut out = Vec::new();
    for fid in file_ids {
        if let Some(info) = get_drive_file_for_download(conn, drive_id, fid)? {
            out.push(DriveZipEntry {
                rel_path: info.name,
                stored_blob_name: info.stored_blob_name,
                nonce_hex: info.nonce_hex,
            });
        }
    }
    Ok(out)
}
