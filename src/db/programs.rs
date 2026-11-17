use rusqlite::{params, Connection, OptionalExtension, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProgramFolderRecord {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub item_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramFolderOption {
    pub id: String,
    pub path_label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramBreadcrumb {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramRecord {
    pub id: String,
    pub folder_id: Option<String>,
    pub title: String,
    pub category: String,
    pub version: String,
    pub description: String,
    pub original_filename: String,
    pub mime_type: String,
    pub file_size_bytes: i64,
    pub stored_blob_name: String,
    pub sha256_hash: String,
    pub nonce_hex: String,
    pub download_count: i64,
    pub uploaded_by_name: String,
    pub created_at: String,
}

impl ProgramRecord {
    pub fn display_size(&self, is_rtl: &bool) -> String {
        crate::db::transfers::format_size(self.file_size_bytes, *is_rtl)
    }
}

pub struct NewProgram<'a> {
    pub id: &'a str,
    pub folder_id: Option<&'a str>,
    pub title: &'a str,
    pub category: &'a str,
    pub version: &'a str,
    pub description: &'a str,
    pub original_filename: &'a str,
    pub mime_type: &'a str,
    pub file_size_bytes: i64,
    pub stored_blob_name: &'a str,
    pub sha256_hash: &'a str,
    pub nonce_hex: &'a str,
    pub uploaded_by: i64,
}

pub fn init_programs_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS program_folders (
            id          TEXT PRIMARY KEY,
            parent_id   TEXT REFERENCES program_folders(id) ON DELETE RESTRICT,
            name        TEXT NOT NULL,
            created_by  INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            deleted_at  TEXT,
            created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS programs (
            id                TEXT PRIMARY KEY,
            folder_id         TEXT REFERENCES program_folders(id) ON DELETE RESTRICT,
            title             TEXT NOT NULL,
            category          TEXT NOT NULL DEFAULT 'أدوات عامة',
            version           TEXT NOT NULL DEFAULT '',
            description       TEXT NOT NULL DEFAULT '',
            original_filename TEXT NOT NULL,
            mime_type         TEXT NOT NULL,
            file_size_bytes   INTEGER NOT NULL CHECK (file_size_bytes > 0),
            stored_blob_name  TEXT NOT NULL UNIQUE,
            sha256_hash       TEXT NOT NULL,
            nonce_hex         TEXT NOT NULL,
            download_count    INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
            uploaded_by       INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            deleted_at        TEXT,
            created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ) STRICT;

        CREATE INDEX IF NOT EXISTS idx_programs_active ON programs(deleted_at, folder_id, category, title);
        CREATE INDEX IF NOT EXISTS idx_program_folders_parent ON program_folders(deleted_at, parent_id, name);
        ",
    )?;

    // Idempotent migration for existing databases created before `folder_id` existed
    let _ = conn.execute(
        "ALTER TABLE programs ADD COLUMN folder_id TEXT REFERENCES program_folders(id) ON DELETE RESTRICT",
        [],
    );

    Ok(())
}

pub fn create_program_folder(
    conn: &Connection,
    id: &str,
    parent_id: Option<&str>,
    name: &str,
    created_by: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO program_folders (id, parent_id, name, created_by)
         VALUES (?1, ?2, ?3, ?4)",
        params![id, parent_id, name, created_by],
    )?;
    Ok(())
}

pub fn get_program_folder_by_id(
    conn: &Connection,
    folder_id: &str,
) -> Result<Option<ProgramFolderRecord>> {
    conn.query_row(
        "SELECT id, parent_id, name, created_at FROM program_folders WHERE id = ?1 AND deleted_at IS NULL",
        params![folder_id],
        |r| {
            Ok(ProgramFolderRecord {
                id: r.get(0)?,
                parent_id: r.get(1)?,
                name: r.get(2)?,
                item_count: 0,
                created_at: r.get(3)?,
            })
        },
    )
    .optional()
}

pub fn get_program_folder_breadcrumbs(
    conn: &Connection,
    folder_id: &str,
) -> Result<Vec<ProgramBreadcrumb>> {
    let mut trail = Vec::new();
    let mut current = Some(folder_id.to_string());
    let mut guard = 0usize;
    while let Some(fid) = current {
        guard += 1;
        if guard > 32 {
            break;
        }
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT name, parent_id FROM program_folders WHERE id = ?1 AND deleted_at IS NULL",
                params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((name, parent_id)) = row else {
            break;
        };
        trail.push(ProgramBreadcrumb { id: fid, name });
        current = parent_id;
    }
    trail.reverse();
    Ok(trail)
}

pub fn list_program_subfolders(
    conn: &Connection,
    parent_id: Option<&str>,
    sort_by: &str,
) -> Result<Vec<ProgramFolderRecord>> {
    let order_clause = match sort_by {
        "name_desc" => "f.name COLLATE NOCASE DESC",
        "newest" => "f.created_at DESC",
        "oldest" => "f.created_at ASC",
        _ => "f.name COLLATE NOCASE ASC",
    };
    let sql = format!(
        "SELECT f.id, f.parent_id, f.name, f.created_at,
                (SELECT COUNT(*) FROM programs p WHERE p.folder_id = f.id AND p.deleted_at IS NULL)
              + (SELECT COUNT(*) FROM program_folders cf WHERE cf.parent_id = f.id AND cf.deleted_at IS NULL) AS item_count
         FROM program_folders f
         WHERE f.deleted_at IS NULL
           AND ((?1 IS NULL AND f.parent_id IS NULL) OR f.parent_id = ?1)
         ORDER BY {}",
        order_clause
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![parent_id], |r| {
        Ok(ProgramFolderRecord {
            id: r.get(0)?,
            parent_id: r.get(1)?,
            name: r.get(2)?,
            created_at: r.get(3)?,
            item_count: r.get(4)?,
        })
    })?;
    rows.collect()
}

pub fn list_all_program_folder_options(conn: &Connection) -> Result<Vec<ProgramFolderOption>> {
    let mut stmt = conn.prepare(
        "SELECT id, parent_id, name FROM program_folders WHERE deleted_at IS NULL ORDER BY name COLLATE NOCASE ASC",
    )?;
    let raw: Vec<(String, Option<String>, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(raw.len());
    for (id, _, _) in &raw {
        let mut parts = Vec::new();
        let mut cur = Some(id.clone());
        let mut guard = 0usize;
        while let Some(fid) = cur {
            guard += 1;
            if guard > 32 {
                break;
            }
            if let Some((_, pid, name)) = raw.iter().find(|(rid, _, _)| rid == &fid) {
                parts.push(name.clone());
                cur = pid.clone();
            } else {
                break;
            }
        }
        parts.reverse();
        out.push(ProgramFolderOption {
            id: id.clone(),
            path_label: parts.join(" / "),
        });
    }
    out.sort_by_key(|a| a.path_label.to_lowercase());
    Ok(out)
}

pub fn soft_delete_program_folder(conn: &Connection, folder_id: &str) -> Result<Option<Option<String>>> {
    let parent_id: Option<Option<String>> = conn
        .query_row(
            "SELECT parent_id FROM program_folders WHERE id = ?1 AND deleted_at IS NULL",
            params![folder_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(parent_id) = parent_id else {
        return Ok(None);
    };

    let mut queue = vec![folder_id.to_string()];
    let mut all_ids = Vec::new();
    while let Some(fid) = queue.pop() {
        all_ids.push(fid.clone());
        let mut stmt = conn.prepare(
            "SELECT id FROM program_folders WHERE parent_id = ?1 AND deleted_at IS NULL",
        )?;
        let children: Vec<String> = stmt
            .query_map(params![fid], |r| r.get(0))?
            .collect::<Result<Vec<_>>>()?;
        queue.extend(children);
    }

    for fid in &all_ids {
        conn.execute(
            "UPDATE programs SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE folder_id = ?1 AND deleted_at IS NULL",
            params![fid],
        )?;
        conn.execute(
            "UPDATE program_folders SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?1 AND deleted_at IS NULL",
            params![fid],
        )?;
    }

    Ok(Some(parent_id))
}

pub fn create_program(conn: &Connection, input: &NewProgram) -> Result<()> {
    conn.execute(
        "INSERT INTO programs (
            id, folder_id, title, category, version, description,
            original_filename, mime_type, file_size_bytes,
            stored_blob_name, sha256_hash, nonce_hex, uploaded_by
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            input.id,
            input.folder_id,
            input.title,
            input.category,
            input.version,
            input.description,
            input.original_filename,
            input.mime_type,
            input.file_size_bytes,
            input.stored_blob_name,
            input.sha256_hash,
            input.nonce_hex,
            input.uploaded_by,
        ],
    )?;
    Ok(())
}

pub fn list_program_categories(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT TRIM(category) FROM programs
         WHERE deleted_at IS NULL AND TRIM(category) != ''
         ORDER BY TRIM(category) COLLATE NOCASE ASC",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    rows.collect()
}

pub fn list_programs_filtered(
    conn: &Connection,
    folder_id: Option<&str>,
    category_filter: Option<&str>,
    sort_by: &str,
) -> Result<Vec<ProgramRecord>> {
    let order_clause = match sort_by {
        "name_desc" => "p.title COLLATE NOCASE DESC",
        "newest" => "p.created_at DESC",
        "oldest" => "p.created_at ASC",
        "downloads_desc" => "p.download_count DESC, p.title COLLATE NOCASE ASC",
        "size_desc" => "p.file_size_bytes DESC, p.title COLLATE NOCASE ASC",
        "size_asc" => "p.file_size_bytes ASC, p.title COLLATE NOCASE ASC",
        "category" => "p.category COLLATE NOCASE ASC, p.title COLLATE NOCASE ASC",
        _ => "p.title COLLATE NOCASE ASC",
    };

    let cat_clean = category_filter
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let sql = format!(
        "SELECT p.id, p.folder_id, p.title, p.category, p.version, p.description,
                p.original_filename, p.mime_type, p.file_size_bytes,
                p.stored_blob_name, p.sha256_hash, p.nonce_hex,
                p.download_count, u.full_name, p.created_at
         FROM programs p
         JOIN users u ON u.id = p.uploaded_by
         WHERE p.deleted_at IS NULL
           AND ((?1 IS NULL AND p.folder_id IS NULL) OR p.folder_id = ?1)
           AND (?2 IS NULL OR LOWER(TRIM(p.category)) = LOWER(?2))
         ORDER BY {}",
        order_clause
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![folder_id, cat_clean], |r| {
        Ok(ProgramRecord {
            id: r.get(0)?,
            folder_id: r.get(1)?,
            title: r.get(2)?,
            category: r.get(3)?,
            version: r.get(4)?,
            description: r.get(5)?,
            original_filename: r.get(6)?,
            mime_type: r.get(7)?,
            file_size_bytes: r.get(8)?,
            stored_blob_name: r.get(9)?,
            sha256_hash: r.get(10)?,
            nonce_hex: r.get(11)?,
            download_count: r.get(12)?,
            uploaded_by_name: r.get(13)?,
            created_at: r.get(14)?,
        })
    })?;
    rows.collect()
}

pub fn get_program_by_id(conn: &Connection, id: &str) -> Result<Option<ProgramRecord>> {
    conn.query_row(
        "SELECT p.id, p.folder_id, p.title, p.category, p.version, p.description,
                p.original_filename, p.mime_type, p.file_size_bytes,
                p.stored_blob_name, p.sha256_hash, p.nonce_hex,
                p.download_count, u.full_name, p.created_at
         FROM programs p
         JOIN users u ON u.id = p.uploaded_by
         WHERE p.id = ?1 AND p.deleted_at IS NULL",
        params![id],
        |r| {
            Ok(ProgramRecord {
                id: r.get(0)?,
                folder_id: r.get(1)?,
                title: r.get(2)?,
                category: r.get(3)?,
                version: r.get(4)?,
                description: r.get(5)?,
                original_filename: r.get(6)?,
                mime_type: r.get(7)?,
                file_size_bytes: r.get(8)?,
                stored_blob_name: r.get(9)?,
                sha256_hash: r.get(10)?,
                nonce_hex: r.get(11)?,
                download_count: r.get(12)?,
                uploaded_by_name: r.get(13)?,
                created_at: r.get(14)?,
            })
        },
    )
    .optional()
}

pub fn record_program_download(conn: &Connection, id: &str) -> Result<()> {
    conn.execute(
        "UPDATE programs SET download_count = download_count + 1 WHERE id = ?1 AND deleted_at IS NULL",
        params![id],
    )?;
    Ok(())
}

pub fn soft_delete_program(conn: &Connection, id: &str) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE programs SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?1 AND deleted_at IS NULL",
        params![id],
    )?;
    Ok(changed > 0)
}
