use super::{render_html, translate_flash, DashboardQuery};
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
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use serde::Deserialize;
use std::net::SocketAddr;

#[derive(Deserialize, Default)]
pub struct AuditQuery {
    pub action: Option<String>,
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
    flash_ok: Option<String>,
    flash_err: Option<String>,
}

#[derive(Template)]
#[template(path = "admin_stats.html")]
struct AdminStatsTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    stats: db::CommandStats,
    top_senders: Vec<db::TopSenderStat>,
    dept_stats: Vec<db::DepartmentStat>,
}

pub async fn admin_stats_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(user) = extract_auth_user(&state, &headers) else {
        return Redirect::to("/login?next=/admin/stats").into_response();
    };
    if user.role != "admin" && user.role != "officer" {
        return (StatusCode::FORBIDDEN, "Forbidden: Officer or Admin role required").into_response();
    }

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
    let top_senders = db::list_top_senders(&conn, 15).unwrap_or_default();
    let dept_stats = db::list_department_stats(&conn).unwrap_or_default();

    render_html(AdminStatsTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        stats,
        top_senders,
        dept_stats,
    })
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
        return (StatusCode::FORBIDDEN, "Forbidden: Officer or Admin role required").into_response();
    }

    let selected_action = q.action.unwrap_or_default();
    let conn = state.db.lock().unwrap();
    let (chain_ok, verified_count, corrupt_id) = match db::verify_audit_chain(&conn) {
        Ok(Ok(count)) => (true, count, 0),
        Ok(Err(id)) => (false, 0, id),
        Err(_) => (false, 0, -1),
    };
    let mut logs = db::list_audit_logs(&conn, 250).unwrap_or_default();
    if !selected_action.is_empty() {
        logs.retain(|l| l.action == selected_action);
    }

    render_html(AdminAuditTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: Some(user),
        chain_ok,
        verified_count,
        corrupt_id,
        selected_action,
        logs,
    })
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
    let departments = db::list_departments(&conn).unwrap_or_default();

    render_html(AdminUsersTemplate {
        is_rtl,
        client_ip,
        current_user: Some(user),
        users,
        departments,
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

    let combined_depts = format!("{},{},{}", form.departments, form.department, form.new_department);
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
