use super::*;

pub fn create_subfolder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    parent_id: Option<&str>,
    name: &str,
    password_hash: Option<&str>,
    actor_user_id: i64,
) -> Result<()> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(rusqlite::Error::InvalidParameterName(
            "empty folder name".into(),
        ));
    }

    if let Some(pid) = parent_id {
        let valid_parent: Option<String> = conn
            .query_row(
                "SELECT id FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
                params![pid, drive_id],
                |row| row.get(0),
            )
            .optional()?;
        if valid_parent.is_none() {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
    }

    conn.execute(
        "INSERT INTO drive_folders (id, drive_id, parent_id, name, created_by, password_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            folder_id,
            drive_id,
            parent_id,
            clean_name,
            actor_user_id,
            password_hash
        ],
    )?;

    let rev = next_drive_revision(conn, drive_id)?;
    let detail = if password_hash.is_some() {
        format!("Created PIN-protected folder '{}'", clean_name)
    } else {
        format!("Created folder '{}'", clean_name)
    };
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        actor_user_id,
        "MKDIR",
        &detail,
    )?;
    Ok(())
}

pub fn get_subfolder_by_id(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
) -> Result<Option<DriveFolderRecord>> {
    conn.query_row(
        "SELECT f.id, f.drive_id, f.parent_id, f.name, f.previous_name,
                f.password_hash IS NOT NULL, f.password_hash, u.full_name, f.created_at
         FROM drive_folders f
         JOIN users u ON u.id = f.created_by
         WHERE f.id = ?1 AND f.drive_id = ?2 AND f.deleted_at IS NULL",
        params![folder_id, drive_id],
        |row| {
            Ok(DriveFolderRecord {
                id: row.get(0)?,
                drive_id: row.get(1)?,
                parent_id: row.get(2)?,
                name: row.get(3)?,
                previous_name: row.get(4)?,
                has_password: row.get::<_, i64>(5)? != 0,
                password_hash: row.get(6)?,
                created_by_name: row.get(7)?,
                created_at: row.get(8)?,
            })
        },
    )
    .optional()
}

pub fn get_folder_ancestors(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
) -> Result<Vec<DriveFolderRecord>> {
    let mut chain = Vec::new();
    let mut cursor = Some(folder_id.to_string());
    let mut guard = 0usize;
    while let Some(fid) = cursor {
        if guard > 32 {
            break;
        }
        guard += 1;
        if let Some(fld) = get_subfolder_by_id(conn, drive_id, &fid)? {
            cursor = fld.parent_id.clone();
            chain.push(fld);
        } else {
            break;
        }
    }
    chain.reverse();
    Ok(chain)
}

pub fn list_folder_contents(
    conn: &Connection,
    drive_id: &str,
    folder_id: Option<&str>,
) -> Result<(
    Vec<DriveBreadcrumb>,
    Vec<DriveFolderRecord>,
    Vec<DriveFileRecord>,
)> {
    // 1. Build breadcrumbs from folder_id up to root
    let mut breadcrumbs = Vec::new();
    if let Some(fid) = folder_id {
        for anc in get_folder_ancestors(conn, drive_id, fid)? {
            breadcrumbs.push(DriveBreadcrumb {
                id: anc.id,
                name: anc.name,
                previous_name: anc.previous_name,
                has_password: anc.has_password,
            });
        }
    }

    // 2. List active subfolders in current folder
    let mut folders = Vec::new();
    let mut fstmt = conn.prepare(
        "SELECT f.id, f.drive_id, f.parent_id, f.name, f.previous_name,
                f.password_hash IS NOT NULL, f.password_hash, u.full_name, f.created_at
         FROM drive_folders f
         JOIN users u ON u.id = f.created_by
         WHERE f.drive_id = ?1
           AND f.deleted_at IS NULL
           AND ((?2 IS NULL AND f.parent_id IS NULL) OR f.parent_id = ?2)
         ORDER BY f.name COLLATE NOCASE ASC",
    )?;
    let frows = fstmt.query_map(params![drive_id, folder_id], |row| {
        Ok(DriveFolderRecord {
            id: row.get(0)?,
            drive_id: row.get(1)?,
            parent_id: row.get(2)?,
            name: row.get(3)?,
            previous_name: row.get(4)?,
            has_password: row.get::<_, i64>(5)? != 0,
            password_hash: row.get(6)?,
            created_by_name: row.get(7)?,
            created_at: row.get(8)?,
        })
    })?;
    for f in frows {
        folders.push(f?);
    }

    // 3. List active files in current folder
    let mut files = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT f.id, f.drive_id, f.folder_id, f.name, f.current_version,
                v.mime_type, v.file_size_bytes, v.download_count, v.preview_count,
                v.is_quarantined, v.security_status, v.security_flags,
                u.full_name, f.updated_at,
                f.checked_out_by, cu.full_name, f.checked_out_at
         FROM drive_files f
         JOIN drive_file_versions v ON v.file_id = f.id AND v.version_num = f.current_version
         JOIN users u ON u.id = v.uploaded_by
         LEFT JOIN users cu ON cu.id = f.checked_out_by
         WHERE f.drive_id = ?1
           AND f.deleted_at IS NULL
           AND ((?2 IS NULL AND f.folder_id IS NULL) OR f.folder_id = ?2)
         ORDER BY f.name COLLATE NOCASE ASC",
    )?;
    let rows = stmt.query_map(params![drive_id, folder_id], |row| {
        Ok(DriveFileRecord {
            id: row.get(0)?,
            drive_id: row.get(1)?,
            folder_id: row.get(2)?,
            name: row.get(3)?,
            current_version: row.get(4)?,
            mime_type: row.get(5)?,
            file_size_bytes: row.get(6)?,
            download_count: row.get(7)?,
            preview_count: row.get(8)?,
            is_quarantined: row.get::<_, i64>(9)? != 0,
            security_status: row.get(10)?,
            security_flags: row.get(11)?,
            uploaded_by_name: row.get(12)?,
            updated_at: row.get(13)?,
            checked_out_by: row.get(14)?,
            checked_out_by_name: row.get(15)?,
            checked_out_at: row.get(16)?,
        })
    })?;
    for r in rows {
        files.push(r?);
    }

    Ok((breadcrumbs, folders, files))
}

pub fn rename_subfolder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    new_name: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let clean = new_name.trim();
    if clean.is_empty() || clean.chars().count() > 80 {
        return Ok(false);
    }
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT name, parent_id FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![folder_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((old_name, parent_id)) = row else {
        return Ok(false);
    };
    if old_name == clean {
        return Ok(true);
    }

    let dup_exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM drive_folders
         WHERE drive_id = ?1
           AND deleted_at IS NULL
           AND id != ?2
           AND ((?3 IS NULL AND parent_id IS NULL) OR parent_id = ?3)
           AND LOWER(name) = LOWER(?4)",
        params![drive_id, folder_id, parent_id, clean],
        |r| r.get(0),
    )?;
    if dup_exists > 0 {
        return Ok(false);
    }

    conn.execute(
        "UPDATE drive_folders SET previous_name = name, name = ?1 WHERE id = ?2 AND drive_id = ?3 AND deleted_at IS NULL",
        params![clean, folder_id, drive_id],
    )?;
    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        actor_user_id,
        "RENAME",
        &format!("Renamed folder '{}' -> '{}'", old_name, clean),
    )?;
    Ok(true)
}

pub fn delete_subfolder(
    conn: &Connection,
    drive_id: &str,
    folder_id: &str,
    actor_user_id: i64,
) -> Result<Option<Option<String>>> {
    let root_info: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT name, parent_id FROM drive_folders WHERE id = ?1 AND drive_id = ?2 AND deleted_at IS NULL",
            params![folder_id, drive_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((folder_name, parent_id)) = root_info else {
        return Ok(None);
    };

    let mut all_folder_ids = Vec::new();
    let mut queue = vec![folder_id.to_string()];
    while let Some(curr) = queue.pop() {
        let mut stmt = conn.prepare(
            "SELECT id FROM drive_folders WHERE drive_id = ?1 AND parent_id = ?2 AND deleted_at IS NULL",
        )?;
        let children: Vec<String> = stmt
            .query_map(params![drive_id, curr], |r| r.get(0))?
            .flatten()
            .collect();
        queue.extend(children);
        all_folder_ids.push(curr);
    }

    for fid in &all_folder_ids {
        conn.execute(
            "UPDATE drive_files
             SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), deleted_by = ?1
             WHERE drive_id = ?2 AND folder_id = ?3 AND deleted_at IS NULL",
            params![actor_user_id, drive_id, fid],
        )?;
        conn.execute(
            "UPDATE drive_folders
             SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), deleted_by = ?1
             WHERE drive_id = ?2 AND id = ?3 AND deleted_at IS NULL",
            params![actor_user_id, drive_id, fid],
        )?;
    }

    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        Some(folder_id),
        None,
        actor_user_id,
        "DELETE",
        &format!(
            "Deleted folder '{}' ({} subfolder(s))",
            folder_name,
            all_folder_ids.len()
        ),
    )?;
    Ok(Some(parent_id))
}

/// Lists all active folders in a drive with full path labels (for Move-to-Folder dropdown).
pub fn list_all_drive_folders(conn: &Connection, drive_id: &str) -> Result<Vec<DriveFolderOption>> {
    let mut stmt = conn.prepare(
        "SELECT id, parent_id, name FROM drive_folders
         WHERE drive_id = ?1 AND deleted_at IS NULL
         ORDER BY name COLLATE NOCASE ASC",
    )?;
    let rows: Vec<(String, Option<String>, String)> = stmt
        .query_map(params![drive_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>>>()?;

    let by_id: std::collections::HashMap<String, (Option<String>, String)> = rows
        .iter()
        .map(|(id, pid, name)| (id.clone(), (pid.clone(), name.clone())))
        .collect();

    let mut out = Vec::with_capacity(rows.len());
    for (id, _, _) in rows {
        let mut parts = Vec::new();
        let mut cur = Some(id.clone());
        let mut guard = 0;
        while let Some(cid) = cur {
            if guard > 32 {
                break;
            }
            guard += 1;
            if let Some((pid, name)) = by_id.get(&cid) {
                parts.push(name.clone());
                cur = pid.clone();
            } else {
                break;
            }
        }
        parts.reverse();
        out.push(DriveFolderOption {
            id,
            path_label: parts.join(" / "),
        });
    }
    out.sort_by_cached_key(|a| a.path_label.to_lowercase());
    Ok(out)
}

/// Ensures nested subfolders exist for a whole-folder upload (e.g. `["Project", "Docs"]`),
/// returning the leaf folder ID.
pub fn ensure_subfolder_path(
    conn: &Connection,
    drive_id: &str,
    base_folder_id: Option<&str>,
    rel_dirs: &[&str],
    actor_user_id: i64,
) -> Result<Option<String>> {
    let mut current: Option<String> = base_folder_id.map(String::from);
    for raw_dir in rel_dirs {
        let clean = raw_dir.trim();
        if clean.is_empty() || clean == "." || clean == ".." {
            continue;
        }
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM drive_folders
                 WHERE drive_id = ?1 AND deleted_at IS NULL
                   AND ((?2 IS NULL AND parent_id IS NULL) OR parent_id = ?2)
                   AND LOWER(name) = LOWER(?3)
                 LIMIT 1",
                params![drive_id, current.as_deref(), clean],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(fid) = existing {
            current = Some(fid);
        } else {
            let new_id = crate::crypto::generate_short_code(8);
            create_subfolder(
                conn,
                drive_id,
                &new_id,
                current.as_deref(),
                clean,
                None,
                actor_user_id,
            )?;
            current = Some(new_id);
        }
    }
    Ok(current)
}
