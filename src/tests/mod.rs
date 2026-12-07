pub(crate) use super::*;
pub(crate) use axum::body::Body;
pub(crate) use axum::extract::ConnectInfo;
pub(crate) use axum::http::{Request, StatusCode, header};
pub(crate) use std::path::PathBuf;
pub(crate) use tower::ServiceExt;
pub(crate) use uuid::Uuid;

fn setup_test_app_with_state() -> (Router, AppState, PathBuf) {
    let temp_dir = std::env::temp_dir().join(format!("filedrop_test_{}", Uuid::new_v4()));
    fs::create_dir_all(&temp_dir).unwrap();

    let conn = db::open_db(":memory:").unwrap();
    let h1 = crypto::hash_pin("pass123").unwrap();
    db::create_user(&conn, "ahmed", "Ahmed", "IT_Systems", "officer", None, &h1).unwrap(); // id = 1
    db::create_user(&conn, "youssef", "Youssef", "Logistics", "user", None, &h1).unwrap(); // id = 2
    db::create_user(&conn, "intruder", "Other", "Finance", "user", None, &h1).unwrap(); // id = 3

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        blob_dir: temp_dir.clone(),
        master_key: [0x11u8; 32],
        max_upload_mb: 250,
        login_failures: Arc::new(Mutex::new(HashMap::new())),
    };
    let router = build_router(state.clone());
    (router, state, temp_dir)
}

fn setup_test_app() -> (Router, PathBuf) {
    let (router, _state, temp_dir) = setup_test_app_with_state();
    (router, temp_dir)
}


mod admin;
mod drives;
mod hardening;
mod drives_advanced;
mod programs;
mod security;
mod transfers;
mod users;
