use rusqlite::{params, Connection, Result};

/// 1. Open SQLite and turn on basic safety settings
pub fn open_db(path: &str) -> Result<Connection>
{
    let conn = Connection::open(path)?;
    conn.execute_batch(

        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        ",
    )?;
    create_tables(&conn)?;
    Ok(conn)
}

/// 2. Create our first two tables: users & transfers
fn create_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT NOT NULL UNIQUE,
            department    TEXT NOT NULL,
            password_hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS transfers (
            id                TEXT PRIMARY KEY,
            sender_id         INTEGER NOT NULL REFERENCES users(id),
            original_filename TEXT NOT NULL,
            stored_blob_name  TEXT NOT NULL UNIQUE,
            visibility_mode   TEXT NOT NULL CHECK (visibility_mode IN ('specific_users', 'department', 'link_only')),
            pin_hash          TEXT,
            expires_at        TEXT NOT NULL
        );
        ",
    )?;
    Ok(())
}

pub fn create_user(conn: &Connection, username: &str, department: &str, password_hash: &str) -> Result<i64> {
    conn.execute(
        "INSERT INTO users (username, department, password_hash) VALUES (?1, ?2, ?3)",
        params![username, department, password_hash],
    )?;
    // Return the new user's auto-incremented ID
    Ok(conn.last_insert_rowid())
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn test_create_user_and_foreign_key(){
        let conn = open_db(":memory:").expect("Could not open test DB");

        let user_id = create_user(&conn, "ahmed", "IT_systems", "hash_password_123").expect("Faild to creat user");

        assert_eq! (user_id, 1);


        let bad_transfer = conn.execute(
            "
            INSERT INTO transfers (id, sender_id, original_filename, stored_blob_name, visibility_mode, expires_at)
            VALUES ('drop_1', 999, 'secret.pdf', 'uuid_1.bin', 'link_only', '2026-12-01')
            ",
            [],
        );
        assert!(bad_transfer.is_err(), "Database should reject fake sender_id!")
    }

}