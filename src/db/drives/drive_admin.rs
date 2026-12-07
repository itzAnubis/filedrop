use super::*;


pub fn rename_shared_drive(
    conn: &Connection,
    drive_id: &str,
    new_name: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let clean = new_name.trim();
    if clean.is_empty() || clean.chars().count() > 80 {
        return Ok(false);
    }
    let old_name: Option<String> = conn
        .query_row(
            "SELECT name FROM shared_drives WHERE id = ?1 AND is_archived = 0",
            params![drive_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(old_name) = old_name else {
        return Ok(false);
    };
    if old_name == clean {
        return Ok(true);
    }

    conn.execute(
        "UPDATE shared_drives SET previous_name = name, name = ?1 WHERE id = ?2 AND is_archived = 0",
        params![clean, drive_id],
    )?;
    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        None,
        None,
        actor_user_id,
        "RENAME",
        &format!("Renamed shared drive '{}' -> '{}'", old_name, clean),
    )?;
    Ok(true)
}


pub fn delete_shared_drive(
    conn: &Connection,
    drive_id: &str,
    actor_user_id: i64,
) -> Result<bool> {
    let old_name: Option<String> = conn
        .query_row(
            "SELECT name FROM shared_drives WHERE id = ?1 AND is_archived = 0",
            params![drive_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(old_name) = old_name else {
        return Ok(false);
    };

    let rows = conn.execute(
        "UPDATE shared_drives SET is_archived = 1 WHERE id = ?1 AND is_archived = 0",
        params![drive_id],
    )?;
    if rows == 0 {
        return Ok(false);
    }
    let rev = next_drive_revision(conn, drive_id)?;
    log_drive_event(
        conn,
        drive_id,
        rev,
        None,
        None,
        None,
        actor_user_id,
        "DELETE",
        &format!("Deleted shared drive '{}'", old_name),
    )?;
    Ok(true)
}
