mod api;
mod auth;
mod crypto;
mod db;
mod events;
mod http_stream;
mod key_protect;
mod security;
mod state;
mod stream_crypto;
mod transfer_service;
mod ui;
mod upload_stream;
mod util;
mod webdav;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{any, delete, get, post},
};
use state::AppState;
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

fn build_router_with_limit(state: AppState) -> Router {
    Router::new()
        // Static embedded assets & language toggle
        .route("/static/{*path}", get(ui::serve_static))
        .route("/lang/{code}", get(auth::switch_language))
        // Read-only WebDAV (map a shared drive in Windows Explorer)
        .route("/dav", any(webdav::handle_root))
        .route("/dav/", any(webdav::handle_root))
        .route("/dav/{*path}", any(webdav::handle_path))
        // Web UI routes
        .route("/", get(ui::dashboard_page))
        .route("/trash", get(ui::transfer_trash_page))
        .route("/search", get(ui::search_page))
        .route(
            "/account/password",
            get(ui::account_password_page).post(ui::account_password_submit),
        )
        .route("/manual", get(ui::manual_page))
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route(
            "/logout",
            post(auth::logout_submit).get(auth::logout_submit),
        )
        .route("/upload", post(ui::ui_upload_transfer))
        .route("/d/{id}", get(ui::drop_gate_page))
        .route("/d/{id}/download", post(ui::ui_download_transfer))
        .route("/d/{id}/reply", post(ui::ui_reply_transfer))
        .route("/d/{id}/archive", post(ui::ui_archive_transfer))
        .route("/d/{id}/restore", post(ui::ui_restore_transfer))
        .route("/d/{id}/revoke", post(ui::ui_revoke_transfer))
        .route("/d/{id}/delete", post(ui::ui_soft_delete_transfer))
        .route("/d/{id}/undelete", post(ui::ui_undelete_transfer))
        // Shared Drives (v2)
        .route(
            "/drives",
            get(ui::drives_list_page).post(ui::create_drive_handler),
        )
        .route("/drives/{id}", get(ui::drive_root_page))
        .route("/drives/{id}/zip", get(ui::drive_zip_root_handler))
        .route(
            "/drives/{id}/download-zip",
            post(ui::drive_zip_selected_handler),
        )
        .route("/drives/{id}/trash", get(ui::drive_trash_page))
        .route("/drives/{id}/rename", post(ui::drive_rename_handler))
        .route("/drives/{id}/delete", post(ui::drive_delete_handler))
        .route("/drives/{id}/folder/{fid}", get(ui::drive_folder_page))
        .route(
            "/drives/{id}/folder/{fid}/zip",
            get(ui::drive_zip_folder_handler),
        )
        .route(
            "/drives/{id}/folder/{fid}/restore",
            post(ui::drive_folder_restore_handler),
        )
        .route(
            "/drives/{id}/folder/{fid}/unlock",
            post(ui::folder_unlock_handler),
        )
        .route(
            "/drives/{id}/folder/{fid}/lock",
            post(ui::folder_lock_handler),
        )
        .route(
            "/drives/{id}/folder/{fid}/rename",
            post(ui::folder_rename_handler),
        )
        .route(
            "/drives/{id}/folder/{fid}/delete",
            post(ui::folder_delete_handler),
        )
        .route("/drives/{id}/unlock", post(ui::drive_unlock_handler))
        .route("/drives/{id}/lock", post(ui::drive_lock_handler))
        .route(
            "/drives/{id}/reset-lock",
            post(ui::drive_reset_lock_handler),
        )
        .route("/drives/{id}/mkdir", post(ui::drive_mkdir_handler))
        .route("/drives/{id}/upload", post(ui::drive_upload_handler))
        .route(
            "/drives/{id}/files/{file_id}/preview",
            get(ui::drive_file_preview_page),
        )
        .route(
            "/drives/{id}/files/{file_id}/inline",
            get(ui::drive_file_inline_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/download",
            get(ui::drive_file_download_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/delete",
            post(ui::drive_file_delete_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/restore",
            post(ui::drive_file_restore_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/move",
            post(ui::drive_file_move_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/checkout",
            post(ui::drive_file_checkout_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/checkin",
            post(ui::drive_file_checkin_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/versions",
            get(ui::drive_file_versions_page),
        )
        .route(
            "/drives/{id}/files/{file_id}/versions/{ver}/download",
            get(ui::drive_file_version_download_handler),
        )
        .route(
            "/drives/{id}/files/{file_id}/versions/{ver}/rollback",
            post(ui::drive_file_version_rollback_handler),
        )
        // Software / Programs Library (Admin upload/delete/folders, all users browse & download)
        .route("/programs", get(ui::programs_page))
        .route("/programs/mkdir", post(ui::programs_mkdir_handler))
        .route(
            "/programs/folder/{id}/delete",
            post(ui::programs_folder_delete_handler),
        )
        .route("/programs/upload", post(ui::programs_upload_handler))
        .route(
            "/programs/{id}/download",
            get(ui::programs_download_handler),
        )
        .route("/programs/{id}/delete", post(ui::programs_delete_handler))
        .route("/admin/audit", get(ui::admin_audit_page))
        .route("/admin/audit/export", get(ui::admin_audit_export_csv))
        .route("/admin/stats", get(ui::admin_stats_page))
        .route("/admin/stats/purge-blobs", post(ui::admin_purge_blobs))
        .route("/admin/stats/backup-db", get(ui::admin_backup_db))
        .route(
            "/admin/users",
            get(ui::admin_users_page).post(ui::admin_create_user),
        )
        .route("/admin/users/bulk", post(ui::admin_bulk_users))
        .route("/admin/users/{id}/update", post(ui::admin_update_user))
        .route("/admin/users/{id}/toggle", post(ui::admin_toggle_user))
        .route("/admin/users/{id}/delete", post(ui::admin_delete_user))
        .route(
            "/admin/departments/delete",
            post(ui::admin_delete_department),
        )
        // JSON API routes
        .route("/api/health", get(api::health_check))
        .route("/api/events", get(api::events_stream))
        .route("/api/unread-count", get(api::unread_inbox_count))
        .route("/api/transfers", post(api::upload_transfer))
        .route("/api/inbox", get(api::get_inbox))
        .route("/api/sent", get(api::get_sent))
        .route("/api/transfers/{id}/download", post(api::download_transfer))
        .route("/api/transfers/{id}", delete(api::soft_delete_handler))
        // Disable global body cap so video uploads have no size limit;
        // non-video files are capped at `state.max_upload_mb` inside the upload handlers.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn(security::same_origin))
        .layer(middleware::from_fn(security::security_headers))
        .with_state(state)
}

#[cfg(test)]
fn build_router(state: AppState) -> Router {
    build_router_with_limit(state)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("key") {
        if let Err(err) = key_protect::cli(&args[2..]) {
            eprintln!("filedrop key: {err}");
            std::process::exit(1);
        }
        return;
    }

    let cfg = state::AppConfig::load();
    crypto::set_audit_key(cfg.master_key);
    fs::create_dir_all(&cfg.blob_dir).expect("Failed to create blob storage directory");
    if let Some(parent) = std::path::Path::new(&cfg.db_path).parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).expect("Failed to create database directory");
    }

    let conn = db::open_db(&cfg.db_path).expect("Failed to initialize SQLite database");
    state::seed_default_users(&conn);

    let state = AppState {
        db: db::DbPool::new(&cfg.db_path, conn, 4),
        blob_dir: cfg.blob_dir.clone(),
        master_key: cfg.master_key,
        max_upload_mb: cfg.max_upload_mb,
        login_failures: Arc::new(Mutex::new(HashMap::new())),
    };

    // Background Reaper: archives expired/exhausted transfers periodically
    let reaper_db = state.db.clone();
    let reaper_secs = cfg.reaper_interval_secs;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(StdDuration::from_secs(reaper_secs));
        loop {
            interval.tick().await;
            if let Ok(conn) = reaper_db.lock() {
                let _ = db::sync_archived_transfers(&conn);
            }
        }
    });

    let app = build_router_with_limit(state);
    println!("FileDrop Vault listening on http://{}", cfg.bind_addr);

    let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

#[cfg(test)]
mod tests;
