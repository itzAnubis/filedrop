use super::*;

pub fn get_command_stats(conn: &Connection) -> Result<CommandStats> {
    sync_archived_transfers(conn)?;
    let (total_transfers, active_transfers, archived_transfers, revoked_transfers, total_downloads, total_bytes) =
        conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND archived_at IS NULL AND deleted_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN archived_at IS NOT NULL AND revoked_at IS NULL AND deleted_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL AND deleted_at IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(download_count), 0),
                COALESCE(SUM(file_size_bytes), 0)
             FROM transfers",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;

    let blocked_malicious: i64 = conn.query_row(
        "SELECT COUNT(*) FROM transfer_audit_logs WHERE action = 'BLOCKED_MALICIOUS'",
        [],
        |r| r.get(0),
    )?;

    Ok(CommandStats {
        total_transfers,
        active_transfers,
        archived_transfers,
        revoked_transfers,
        total_downloads,
        blocked_malicious,
        total_bytes,
    })
}

pub fn list_top_senders(conn: &Connection, limit: i64) -> Result<Vec<TopSenderStat>> {
    let mut stmt = conn.prepare(
        "SELECT u.username, u.full_name, u.department,
                COUNT(t.id) AS files_sent,
                COALESCE(SUM(t.file_size_bytes), 0) AS total_bytes,
                COALESCE(SUM(t.download_count), 0) AS total_downloads
         FROM users u
         LEFT JOIN transfers t ON t.sender_id = u.id
         GROUP BY u.id
         HAVING files_sent > 0
         ORDER BY files_sent DESC, total_downloads DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |r| {
        Ok(TopSenderStat {
            username: r.get(0)?,
            full_name: r.get(1)?,
            department: r.get(2)?,
            files_sent: r.get(3)?,
            total_bytes: r.get(4)?,
            total_downloads: r.get(5)?,
        })
    })?;
    rows.collect()
}

pub fn list_department_stats(conn: &Connection) -> Result<Vec<DepartmentStat>> {
    let mut stmt = conn.prepare(
        "SELECT u.id, u.department,
                COUNT(t.id) AS files_sent,
                COALESCE(SUM(t.download_count), 0) AS total_downloads
         FROM users u
         LEFT JOIN transfers t ON t.sender_id = u.id
         GROUP BY u.id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;

    let mut agg: BTreeMap<String, (String, HashSet<i64>, i64, i64)> = BTreeMap::new();
    for item in rows {
        let (uid, raw_dept, files_sent, total_downloads) = item?;
        for dept in crate::db::parse_departments(&raw_dept) {
            let key = dept.to_lowercase();
            let entry = agg
                .entry(key)
                .or_insert_with(|| (dept, HashSet::new(), 0, 0));
            entry.1.insert(uid);
            entry.2 += files_sent;
            entry.3 += total_downloads;
        }
    }

    let mut out: Vec<DepartmentStat> = agg
        .into_values()
        .map(
            |(department, users, files_sent, total_downloads)| DepartmentStat {
                department,
                user_count: users.len() as i64,
                files_sent,
                total_downloads,
            },
        )
        .collect();
    out.sort_by(|a, b| {
        b.files_sent
            .cmp(&a.files_sent)
            .then_with(|| b.user_count.cmp(&a.user_count))
            .then_with(|| a.department.cmp(&b.department))
    });
    Ok(out)
}

/// Computes disk usage & breakdown across active, archived, and soft-deleted/revoked transfers.
pub fn get_storage_breakdown(conn: &Connection, blob_dir: &Path) -> Result<StorageBreakdown> {
    sync_archived_transfers(conn)?;

    let (
        active_count,
        active_bytes,
        archived_count,
        archived_bytes,
        deleted_count,
        deleted_bytes,
        purged_count,
        purgeable_count,
        purgeable_bytes,
    ) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NULL AND blob_purged_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NULL AND blob_purged_at IS NULL THEN file_size_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NOT NULL AND blob_purged_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN deleted_at IS NULL AND revoked_at IS NULL AND archived_at IS NOT NULL AND blob_purged_at IS NULL THEN file_size_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (deleted_at IS NOT NULL OR revoked_at IS NOT NULL) AND blob_purged_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN (deleted_at IS NOT NULL OR revoked_at IS NOT NULL) AND blob_purged_at IS NULL THEN file_size_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN blob_purged_at IS NOT NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN blob_purged_at IS NULL AND (deleted_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN blob_purged_at IS NULL AND (deleted_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) THEN file_size_bytes ELSE 0 END), 0)
         FROM transfers",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        },
    )?;

    let drive_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(v.file_size_bytes), 0)
             FROM drive_file_versions v
             JOIN drive_files f ON f.id = v.file_id
             WHERE f.deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let program_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(file_size_bytes), 0) FROM programs WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut disk_total_bytes: i64 = 0;
    let mut disk_file_count: usize = 0;
    if let Ok(entries) = fs::read_dir(blob_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
            {
                disk_file_count += 1;
                disk_total_bytes += meta.len() as i64;
            }
        }
    }

    Ok(StorageBreakdown {
        disk_total_bytes,
        disk_file_count,
        active_count,
        active_bytes,
        archived_count,
        archived_bytes,
        deleted_count,
        deleted_bytes,
        purged_count,
        drive_bytes,
        program_bytes,
        purgeable_count,
        purgeable_bytes,
    })
}

/// Removes encrypted blob files from disk for soft-deleted/revoked (and optionally expired) transfers
/// older than `older_than_days`, while preserving all DB records and audit logs.
/// Returns `(purged_files_count, freed_bytes)`.
pub fn purge_old_blobs(
    conn: &Connection,
    blob_dir: &Path,
    older_than_days: i64,
    include_expired: bool,
) -> Result<(usize, i64)> {
    sync_archived_transfers(conn)?;
    let days = older_than_days.clamp(0, 3650);
    let cutoff_modifier = format!("-{} days", days);

    let sql = if include_expired {
        "SELECT id, stored_blob_name, file_size_bytes
         FROM transfers
         WHERE blob_purged_at IS NULL
           AND (
               deleted_at IS NOT NULL
               OR revoked_at IS NOT NULL
               OR expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           )
           AND COALESCE(deleted_at, revoked_at, expires_at) <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)"
    } else {
        "SELECT id, stored_blob_name, file_size_bytes
         FROM transfers
         WHERE blob_purged_at IS NULL
           AND (deleted_at IS NOT NULL OR revoked_at IS NOT NULL)
           AND COALESCE(deleted_at, revoked_at) <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)"
    };

    let mut stmt = conn.prepare(sql)?;
    let candidates: Vec<(String, String, i64)> = stmt
        .query_map(params![cutoff_modifier], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<Result<Vec<_>>>()?;

    let mut purged_count = 0usize;
    let mut freed_bytes = 0i64;

    for (tid, blob_name, recorded_size) in candidates {
        let path = blob_dir.join(&blob_name);
        let disk_size = fs::metadata(&path)
            .map(|m| m.len() as i64)
            .unwrap_or(recorded_size);
        let removed_ok = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if removed_ok {
            conn.execute(
                "UPDATE transfers SET blob_purged_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?1",
                params![tid],
            )?;
            purged_count += 1;
            freed_bytes += disk_size;
        }
    }

    Ok((purged_count, freed_bytes))
}
