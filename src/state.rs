use crate::{crypto, db};
use rusqlite::Connection;
use rust_embed::Embed;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Embed)]
#[folder = "static/"]
pub struct StaticAssets;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<Connection>>,
    pub blob_dir: PathBuf,
    pub master_key: [u8; 32],
    pub login_failures: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

pub fn load_master_key() -> [u8; 32] {
    if let Ok(hex_key) = std::env::var("FILEDROP_MASTER_KEY") {
        if let Ok(bytes) = hex::decode(hex_key.trim()) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return arr;
            }
        }
    }
    [0x5Au8; 32] // Default local dev key
}

pub fn seed_default_users(conn: &Connection) {
    if db::count_users(conn).unwrap_or(0) > 0 {
        return;
    }
    let admin_hash = crypto::hash_pin("Admin@1234").expect("hash admin");
    let user_hash = crypto::hash_pin("FileDrop@123").expect("hash user");

    let _ = db::create_user(conn, "admin", "System Admin", "IT_Systems", "admin", None, &admin_hash);
    let _ = db::create_user(conn, "ahmed", "Ahmed Sherif", "IT_Systems", "officer", None, &user_hash);
    let _ = db::create_user(conn, "youssef", "Youssef Ahmed", "Logistics", "user", None, &user_hash);
    println!("Seeded default accounts: admin / Admin@1234, ahmed / FileDrop@123, youssef / FileDrop@123");
}
