use rusqlite::{params, Connection, OptionalExtension, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProgramRecord {
    pub id: String,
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
        CREATE TABLE IF NOT EXISTS programs (
            id                TEXT PRIMARY KEY,
            title             TEXT NOT NULL,
            category          TEXT NOT NULL DEFAULT 'Utilities',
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

        CREATE INDEX IF NOT EXISTS idx_programs_active ON programs(deleted_at, category, title);
        ",
    )?;
    Ok(())
}

pub fn create_program(conn: &Connection, input: &NewProgram) -> Result<()> {
    conn.execute(
        "INSERT INTO programs (
            id, title, category, version, description,
            original_filename, mime_type, file_size_bytes,
            stored_blob_name, sha256_hash, nonce_hex, uploaded_by
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            input.id,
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

pub fn list_programs(conn: &Connection) -> Result<Vec<ProgramRecord>> {
    let mut stmt = conn.prepare(
        "SELECT p.id, p.title, p.category, p.version, p.description,
                p.original_filename, p.mime_type, p.file_size_bytes,
                p.stored_blob_name, p.sha256_hash, p.nonce_hex,
                p.download_count, u.full_name, p.created_at
         FROM programs p
         JOIN users u ON u.id = p.uploaded_by
         WHERE p.deleted_at IS NULL
         ORDER BY p.category ASC, p.title COLLATE NOCASE ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ProgramRecord {
            id: r.get(0)?,
            title: r.get(1)?,
            category: r.get(2)?,
            version: r.get(3)?,
            description: r.get(4)?,
            original_filename: r.get(5)?,
            mime_type: r.get(6)?,
            file_size_bytes: r.get(7)?,
            stored_blob_name: r.get(8)?,
            sha256_hash: r.get(9)?,
            nonce_hex: r.get(10)?,
            download_count: r.get(11)?,
            uploaded_by_name: r.get(12)?,
            created_at: r.get(13)?,
        })
    })?;
    rows.collect()
}

pub fn get_program_by_id(conn: &Connection, id: &str) -> Result<Option<ProgramRecord>> {
    conn.query_row(
        "SELECT p.id, p.title, p.category, p.version, p.description,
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
                title: r.get(1)?,
                category: r.get(2)?,
                version: r.get(3)?,
                description: r.get(4)?,
                original_filename: r.get(5)?,
                mime_type: r.get(6)?,
                file_size_bytes: r.get(7)?,
                stored_blob_name: r.get(8)?,
                sha256_hash: r.get(9)?,
                nonce_hex: r.get(10)?,
                download_count: r.get(11)?,
                uploaded_by_name: r.get(12)?,
                created_at: r.get(13)?,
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
