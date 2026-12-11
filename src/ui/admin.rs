use super::{DashboardQuery, render_html, translate_flash};
use crate::{
    auth::{
        extract_auth_user, extract_client_ip, extract_client_mac, is_rtl_request,
        normalize_mac_address,
    },
    crypto, db,
    state::AppState,
};
use askama::Template;
use axum::{
    Form,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use std::net::SocketAddr;

#[derive(Deserialize, Default)]
pub struct AuditQuery {
    pub action: Option<String>,
    pub q: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub page: Option<usize>,
    pub per_page: Option<usize>,
}

#[derive(Deserialize)]
pub struct PurgeBlobsForm {
    #[serde(default)]
    pub older_than_days: i64,
    #[serde(default)]
    pub include_expired: Option<String>,
}

#[derive(Deserialize)]
pub struct BulkUsersForm {
    pub action: String,
    #[serde(default)]
    pub user_ids: String,
}

#[derive(Deserialize)]
pub struct DeleteDepartmentForm {
    pub department: String,
    #[serde(default)]
    pub mode: String, // "delete_all" | "remove_only"
}

#[derive(Deserialize)]
pub struct ChangePasswordForm {
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
}

#[derive(Template)]
#[template(path = "change_password.html")]
struct ChangePasswordTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateUserForm {
    pub username: String,
    pub full_name: String,
    #[serde(default)]
    pub department: String,
    #[serde(default)]
    pub departments: String,
    #[serde(default)]
    pub new_department: String,
    pub role: String,
    #[serde(default)]
    pub bound_ip: String,
    #[serde(default)]
    pub mac_address: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct UpdateUserForm {
    pub full_name: String,
    #[serde(default)]
    pub departments: String,
    #[serde(default)]
    pub new_department: String,
    pub role: String,
    #[serde(default)]
    pub bound_ip: String,
    #[serde(default)]
    pub mac_address: String,
    #[serde(default)]
    pub new_password: String,
}

#[derive(Template)]
#[template(path = "admin_audit.html")]
struct AdminAuditTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    chain_ok: bool,
    verified_count: usize,
    corrupt_id: i64,
    selected_action: String,
    search_q: String,
    from_date: String,
    to_date: String,
    page: usize,
    per_page: usize,
    total_count: usize,
    total_pages: usize,
    logs: Vec<db::AuditLogEntry>,
}

#[derive(Template)]
#[template(path = "admin_users.html")]
struct AdminUsersTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    users: Vec<db::UserRecord>,
    departments: Vec<String>,
    dept_infos: Vec<db::DepartmentInfo>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "admin_stats.html")]
struct AdminStatsTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    is_admin: bool,
    stats: db::CommandStats,
    storage: db::StorageBreakdown,
    top_senders: Vec<db::TopSenderStat>,
    dept_stats: Vec<db::DepartmentStat>,
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

pub async fn admin_stats_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/stats").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Officer or Admin role required",
        )
            .into_response();
    }

    let is_rtl = is_rtl_request(&headers);
    let is_admin = user.role == "admin";
    let conn = state.db.lock().unwrap();
    let stats = db::get_command_stats(&conn).unwrap_or(db::CommandStats {
        total_transfers: 0,
        active_transfers: 0,
        archived_transfers: 0,
        revoked_transfers: 0,
        total_downloads: 0,
        blocked_malicious: 0,
        total_bytes: 0,
    });
    let storage = db::get_storage_breakdown(&conn, &state.blob_dir).unwrap_or_default();
    let top_senders = db::list_top_senders(&conn, 15).unwrap_or_default();
    let dept_stats = db::list_department_stats(&conn).unwrap_or_default();

    render_html(AdminStatsTemplate {
        is_rtl,
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        is_admin,
        stats,
        storage,
        top_senders,
        dept_stats,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn admin_purge_blobs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PurgeBlobsForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/stats").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden: Admin role required").into_response();
    }

    let include_expired = form.include_expired.as_deref() == Some("1")
        || form.include_expired.as_deref() == Some("on")
        || form.include_expired.as_deref() == Some("true");
    let conn = state.db.lock().unwrap();
    match db::purge_old_blobs(
        &conn,
        &state.blob_dir,
        form.older_than_days,
        include_expired,
    ) {
        Ok((count, freed_bytes)) => Redirect::to(&format!(
            "/admin/stats?ok=blobs_purged:{}:{}",
            count, freed_bytes
        ))
        .into_response(),
        Err(_) => Redirect::to("/admin/stats?err=disk_error").into_response(),
    }
}

pub async fn admin_backup_db(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/stats").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden: Admin role required").into_response();
    }

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let tmp_path = std::env::temp_dir().join(format!(
        "filedrop_backup_{}_{}.db",
        ts,
        uuid::Uuid::new_v4()
    ));
    let escaped = tmp_path.to_string_lossy().replace('\'', "''");

    let vacuum_res = {
        let conn = state.db.lock().unwrap();
        conn.execute(&format!("VACUUM INTO '{}'", escaped), [])
    };

    if vacuum_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Redirect::to("/admin/stats?err=disk_error").into_response();
    }

    let bytes = match std::fs::read(&tmp_path) {
        Ok(b) => b,
        Err(_) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Redirect::to("/admin/stats?err=disk_error").into_response();
        }
    };
    let _ = std::fs::remove_file(&tmp_path);

    let filename = format!("filedrop_backup_{}.db", ts);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::content_disposition(&filename),
        )
        .body(axum::body::Body::from(bytes))
        .unwrap()
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub async fn admin_audit_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/audit").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Officer or Admin role required",
        )
            .into_response();
    }

    let selected_action = q.action.clone().unwrap_or_default();
    let search_q = q.q.clone().unwrap_or_default();
    let from_date = q.from.clone().unwrap_or_default();
    let to_date = q.to.clone().unwrap_or_default();
    let per_page = match q.per_page.unwrap_or(50) {
        25 | 50 | 100 | 250 => q.per_page.unwrap_or(50),
        other => other.clamp(10, 250),
    };
    let requested_page = q.page.unwrap_or(1).max(1);

    let filter = db::AuditFilter {
        action: q.action,
        q: q.q,
        from: q.from,
        to: q.to,
    };

    let conn = state.db.lock().unwrap();
    let (chain_ok, verified_count, corrupt_id) = match db::verify_audit_chain(&conn) {
        Ok(Ok(count)) => (true, count, 0),
        Ok(Err(id)) => (false, 0, id),
        Err(_) => (false, 0, -1),
    };

    let offset = ((requested_page - 1) * per_page) as i64;
    let (logs, total_count) = db::query_audit_logs(&conn, &filter, per_page as i64, offset)
        .unwrap_or_else(|_| (Vec::new(), 0));
    let total_pages = total_count.div_ceil(per_page).max(1);
    let page = requested_page.min(total_pages);

    render_html(AdminAuditTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        chain_ok,
        verified_count,
        corrupt_id,
        selected_action,
        search_q,
        from_date,
        to_date,
        page,
        per_page,
        total_count,
        total_pages,
        logs,
    })
}

pub async fn admin_audit_export_csv(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/audit").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Officer or Admin role required",
        )
            .into_response();
    }

    let filter = db::AuditFilter {
        action: q.action,
        q: q.q,
        from: q.from,
        to: q.to,
    };

    let conn = state.db.lock().unwrap();
    let (logs, _) =
        db::query_audit_logs(&conn, &filter, 50_000, 0).unwrap_or_else(|_| (Vec::new(), 0));

    // UTF-8 BOM so Excel opens Arabic characters cleanly
    let mut csv = String::from(
        "\u{FEFF}id,created_at,action,actor_username,actor_ip,actor_mac,transfer_id,details,row_hash\r\n",
    );
    for log in logs {
        let actor = log.actor_username.as_deref().unwrap_or("SYSTEM");
        let mac = log.actor_mac.as_deref().unwrap_or("");
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\r\n",
            log.id,
            csv_escape(&log.created_at),
            csv_escape(&log.action),
            csv_escape(actor),
            csv_escape(&log.actor_ip),
            csv_escape(mac),
            csv_escape(&log.transfer_id),
            csv_escape(&log.details),
            csv_escape(&log.row_hash),
        ));
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            crate::util::content_disposition("filedrop_audit_logs.csv"),
        )
        .body(axum::body::Body::from(csv))
        .unwrap()
}

pub async fn admin_users_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/users").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden: Admin role required").into_response();
    }

    let is_rtl = is_rtl_request(&headers);
    let client_ip = extract_client_ip(&headers, addr);
    let client_mac = extract_client_mac(&headers, &client_ip);
    let conn = state.db.lock().unwrap();
    let _ = db::record_user_network_info(&conn, user.id, &client_ip, client_mac.as_deref());
    let users = db::list_users(&conn).unwrap_or_default();
    let dept_infos = db::list_departments_with_counts(&conn).unwrap_or_default();
    let departments: Vec<String> = dept_infos.iter().map(|d| d.name.clone()).collect();

    render_html(AdminUsersTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        users,
        departments,
        dept_infos,
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn admin_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateUserForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let role = match form.role.as_str() {
        "admin" | "officer" | "user" => form.role.as_str(),
        _ => "user",
    };

    let Ok(pw_hash) = crypto::hash_pin(&form.password) else {
        return Redirect::to("/admin/users?err=pw_hash_failed").into_response();
    };

    let bound_ip = if form.bound_ip.trim().is_empty() {
        None
    } else {
        Some(form.bound_ip.trim())
    };

    let mac_address = normalize_mac_address(&form.mac_address);

    let combined_depts = format!(
        "{},{},{}",
        form.departments, form.department, form.new_department
    );
    let resolved_dept = db::normalize_departments(&combined_depts);

    if resolved_dept.is_empty() {
        return Redirect::to("/admin/users?err=user_create_failed").into_response();
    }

    let conn = state.db.lock().unwrap();
    match db::create_user_with_mac(
        &conn,
        form.username.trim(),
        form.full_name.trim(),
        &resolved_dept,
        role,
        bound_ip,
        mac_address.as_deref(),
        &pw_hash,
    ) {
        Ok(_) => Redirect::to("/admin/users?ok=user_created").into_response(),
        Err(_) => Redirect::to("/admin/users?err=user_create_failed").into_response(),
    }
}

pub async fn admin_update_user(
    State(state): State<AppState>,
    Path(target_id): Path<i64>,
    headers: HeaderMap,
    Form(form): Form<UpdateUserForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let full_name = form.full_name.trim();
    if full_name.is_empty() {
        return Redirect::to("/admin/users?err=user_update_failed").into_response();
    }

    let combined_depts = format!("{},{}", form.departments, form.new_department);
    let resolved_dept = db::normalize_departments(&combined_depts);
    if resolved_dept.is_empty() {
        return Redirect::to("/admin/users?err=user_update_failed").into_response();
    }

    let role = match form.role.as_str() {
        "admin" | "officer" | "user" => form.role.as_str(),
        _ => "user",
    };

    let bound_ip = if form.bound_ip.trim().is_empty() {
        None
    } else {
        Some(form.bound_ip.trim())
    };

    let new_pw_hash = if !form.new_password.trim().is_empty() {
        match crypto::hash_pin(form.new_password.trim()) {
            Ok(h) => Some(h),
            Err(_) => return Redirect::to("/admin/users?err=pw_hash_failed").into_response(),
        }
    } else {
        None
    };

    let conn = state.db.lock().unwrap();
    let mac_address = normalize_mac_address(&form.mac_address).or_else(|| {
        db::get_user_by_id(&conn, target_id)
            .ok()
            .flatten()
            .and_then(|u| u.mac_address)
    });

    match db::update_user_with_mac(
        &conn,
        target_id,
        full_name,
        &resolved_dept,
        role,
        bound_ip,
        mac_address.as_deref(),
        new_pw_hash.as_deref(),
    ) {
        Ok(true) => Redirect::to("/admin/users?ok=user_updated").into_response(),
        _ => Redirect::to("/admin/users?err=user_update_failed").into_response(),
    }
}

pub async fn admin_toggle_user(
    State(state): State<AppState>,
    Path(target_id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    if user.id == target_id {
        return Redirect::to("/admin/users?err=self_disable").into_response();
    }

    let conn = state.db.lock().unwrap();
    if let Ok(Some(target)) = db::get_user_by_id(&conn, target_id) {
        let _ = db::set_user_active(&conn, target_id, !target.is_active);
    }
    Redirect::to("/admin/users").into_response()
}

pub async fn admin_bulk_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<BulkUsersForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let enable = match form.action.as_str() {
        "enable" => true,
        "disable" => false,
        _ => return Redirect::to("/admin/users?err=bulk_none").into_response(),
    };

    let ids: Vec<i64> = form
        .user_ids
        .split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .filter(|&id| id != user.id)
        .collect();

    if ids.is_empty() {
        return Redirect::to("/admin/users?err=bulk_none").into_response();
    }

    let conn = state.db.lock().unwrap();
    let mut changed = 0usize;
    for target_id in ids {
        if let Ok(Some(target)) = db::get_user_by_id(&conn, target_id)
            && target.is_active != enable
            && db::set_user_active(&conn, target_id, enable).unwrap_or(false)
        {
            changed += 1;
        }
    }

    let code = if enable {
        format!("bulk_enabled:{}", changed)
    } else {
        format!("bulk_disabled:{}", changed)
    };
    Redirect::to(&format!("/admin/users?ok={}", code)).into_response()
}

pub async fn admin_delete_user(
    State(state): State<AppState>,
    Path(target_id): Path<i64>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    if user.id == target_id {
        return Redirect::to("/admin/users?err=self_delete").into_response();
    }

    let actor_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();
    if let Ok(Some(target)) = db::get_user_by_id(&conn, target_id)
        && target.role == "admin"
        && target.is_active
        && db::count_active_admins(&conn).unwrap_or(0) <= 1
    {
        return Redirect::to("/admin/users?err=last_admin").into_response();
    }

    match db::soft_delete_user(&conn, target_id, user.id, &actor_ip) {
        Ok(true) => Redirect::to("/admin/users?ok=user_deleted").into_response(),
        _ => Redirect::to("/admin/users?err=user_delete_failed").into_response(),
    }
}

pub async fn admin_delete_department(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<DeleteDepartmentForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role != "admin" {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let dept = form.department.trim();
    if dept.is_empty() {
        return Redirect::to("/admin/users?err=dept_delete_failed").into_response();
    }

    let delete_all = form.mode != "remove_only";
    let actor_ip = extract_client_ip(&headers, addr);
    let conn = state.db.lock().unwrap();
    match db::delete_department_and_users(&conn, dept, delete_all, user.id, &actor_ip) {
        Ok((del_u, upd_u)) => {
            Redirect::to(&format!("/admin/users?ok=dept_deleted:{}:{}", del_u, upd_u))
                .into_response()
        }
        Err(_) => Redirect::to("/admin/users?err=dept_delete_failed").into_response(),
    }
}

pub async fn account_password_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<DashboardQuery>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/account/password").into_response();
    };
    let is_rtl = is_rtl_request(&headers);
    render_html(ChangePasswordTemplate {
        is_rtl,
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        flash_ok: translate_flash(q.ok, is_rtl),
        flash_err: translate_flash(q.err, is_rtl),
    })
}

pub async fn account_password_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/account/password").into_response();
    };

    if !crypto::verify_pin(&form.current_password, &user.password_hash) {
        return Redirect::to("/account/password?err=wrong_current_pw").into_response();
    }
    let new_pw = form.new_password.trim();
    if new_pw.len() < 6 {
        return Redirect::to("/account/password?err=weak_pw").into_response();
    }
    if new_pw != form.confirm_password.trim() {
        return Redirect::to("/account/password?err=pw_mismatch").into_response();
    }

    let Ok(new_hash) = crypto::hash_pin(new_pw) else {
        return Redirect::to("/account/password?err=pw_hash_failed").into_response();
    };

    let conn = state.db.lock().unwrap();
    match db::update_user_password(&conn, user.id, &new_hash) {
        Ok(true) => Redirect::to("/account/password?ok=pw_changed").into_response(),
        _ => Redirect::to("/account/password?err=pw_hash_failed").into_response(),
    }
}
