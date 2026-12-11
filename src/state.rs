use crate::{
    crypto,
    db::{self, DbPool},
};
use rusqlite::Connection;
use rust_embed::Embed;
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Embed)]
#[folder = "static/"]
pub struct StaticAssets;

#[derive(Clone)]
pub struct AppState {
    pub db: DbPool,
    pub blob_dir: PathBuf,
    pub master_key: [u8; 32],
    pub max_upload_mb: usize,
    pub login_failures: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: SocketAddr,
    pub db_path: String,
    pub blob_dir: PathBuf,
    pub master_key: [u8; 32],
    pub max_upload_mb: usize,
    pub reaper_interval_secs: u64,
}

pub fn parse_dotenv_str(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = v.trim();
        let unquoted = if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            &val[1..val.len() - 1]
        } else {
            val
        };
        map.insert(key.to_string(), unquoted.to_string());
    }
    map
}

fn load_dotenv_map() -> HashMap<String, String> {
    let cwd_env = Path::new(".env");
    if cwd_env.is_file()
        && let Ok(text) = fs::read_to_string(cwd_env)
    {
        return parse_dotenv_str(&text);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let exe_env = dir.join(".env");
        if exe_env.is_file()
            && let Ok(text) = fs::read_to_string(exe_env)
        {
            return parse_dotenv_str(&text);
        }
    }
    HashMap::new()
}

fn cfg_var(dotenv: &HashMap<String, String>, key: &str) -> Option<String> {
    if let Ok(val) = std::env::var(key)
        && !val.trim().is_empty()
    {
        return Some(val.trim().to_string());
    }
    dotenv
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_master_key_hex(raw: Option<&str>) -> Option<[u8; 32]> {
    let hex_key = raw?;
    let bytes = hex::decode(hex_key.trim()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

impl AppConfig {
    pub fn load() -> Self {
        let dotenv = load_dotenv_map();

        let bind_str = if let Some(bind) = cfg_var(&dotenv, "FILEDROP_BIND") {
            bind
        } else {
            let host = cfg_var(&dotenv, "FILEDROP_HOST").unwrap_or_else(|| "0.0.0.0".to_string());
            let port = cfg_var(&dotenv, "FILEDROP_PORT").unwrap_or_else(|| "8082".to_string());
            format!("{}:{}", host, port)
        };
        let bind_addr: SocketAddr = bind_str
            .parse()
            .expect("FILEDROP_BIND / FILEDROP_HOST:FILEDROP_PORT must be a valid IP:PORT (e.g. 0.0.0.0:8082)");

        let db_path = cfg_var(&dotenv, "FILEDROP_DB_PATH")
            .unwrap_or_else(|| "storage/filedrop.db".to_string());
        let blob_dir = PathBuf::from(
            cfg_var(&dotenv, "FILEDROP_BLOB_DIR").unwrap_or_else(|| "storage/blobs".to_string()),
        );
        let master_key = parse_master_key_hex(cfg_var(&dotenv, "FILEDROP_MASTER_KEY").as_deref())
            .unwrap_or_else(|| {
                if cfg!(debug_assertions) {
                    eprintln!(
                        "WARNING: FILEDROP_MASTER_KEY is missing or invalid; using the insecure development key."
                    );
                    [0x5Au8; 32]
                } else {
                    panic!(
                        "FILEDROP_MASTER_KEY is required in release builds (64 hex characters). Set it in the environment or .env before starting FileDrop."
                    );
                }
            });
        let max_upload_mb = cfg_var(&dotenv, "FILEDROP_MAX_UPLOAD_MB")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(250);
        let reaper_interval_secs = cfg_var(&dotenv, "FILEDROP_REAPER_INTERVAL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(60);

        Self {
            bind_addr,
            db_path,
            blob_dir,
            master_key,
            max_upload_mb,
            reaper_interval_secs,
        }
    }
}

pub fn seed_default_users(conn: &Connection) {
    if db::count_users(conn).unwrap_or(0) > 0 {
        return;
    }
    let admin_hash = crypto::hash_pin("Admin@1234").expect("hash admin");
    let user_hash = crypto::hash_pin("FileDrop@123").expect("hash user");

    let _ = db::create_user(
        conn,
        "admin",
        "System Admin",
        "IT_Systems",
        "admin",
        None,
        &admin_hash,
    );
    let _ = db::create_user(
        conn,
        "ahmed",
        "Ahmed Sherif",
        "IT_Systems",
        "officer",
        None,
        &user_hash,
    );
    let _ = db::create_user(
        conn,
        "youssef",
        "Youssef Ahmed",
        "Logistics",
        "user",
        None,
        &user_hash,
    );
    println!(
        "Seeded default accounts: admin / Admin@1234, ahmed / FileDrop@123, youssef / FileDrop@123"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dotenv_str() {
        let raw = "\n# comment\nFILEDROP_HOST=127.0.0.1\nFILEDROP_PORT=\"9090\"\nexport FILEDROP_MAX_UPLOAD_MB='500'\n";
        let map = parse_dotenv_str(raw);
        assert_eq!(
            map.get("FILEDROP_HOST").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(map.get("FILEDROP_PORT").map(String::as_str), Some("9090"));
        assert_eq!(
            map.get("FILEDROP_MAX_UPLOAD_MB").map(String::as_str),
            Some("500")
        );
    }
}
