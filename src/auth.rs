use crate::{api::json_error, crypto, db, state::AppState, ui::render_html};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use std::{net::SocketAddr, time::{Duration as StdDuration, Instant}};

#[derive(Deserialize, Default)]
pub struct LoginQuery {
    pub next: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub next: String,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    is_rtl: bool,
    client_ip: String,
    current_user: Option<db::UserRecord>,
    error: Option<String>,
    next_url: String,
}

pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let k = kv.next()?.trim();
        let v = kv.next()?.trim();
        if k == name {
            return Some(v.to_string());
        }
    }
    None
}

pub fn is_rtl_request(headers: &HeaderMap) -> bool {
    get_cookie(headers, "filedrop_lang").as_deref() != Some("en")
}

pub fn extract_client_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
            return first.to_string();
        }
    }
    addr.ip().to_string()
}

pub fn extract_auth_user(state: &AppState, headers: &HeaderMap) -> Option<db::UserRecord> {
    let conn = state.db.lock().unwrap();

    if let Some(token) = get_cookie(headers, "filedrop_session") {
        let now = Utc::now().timestamp();
        if let Some(uid) = crypto::verify_session_token(&token, now, &state.master_key) {
            if let Ok(Some(user)) = db::get_user_by_id(&conn, uid) {
                if user.is_active {
                    return Some(user);
                }
            }
        }
    }

    #[cfg(test)]
    if let Some(uid) = headers
        .get("X-User-Id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
    {
        if let Ok(Some(user)) = db::get_user_by_id(&conn, uid) {
            if user.is_active {
                return Some(user);
            }
        }
    }

    None
}

pub fn extract_api_user_id(state: &AppState, headers: &HeaderMap) -> Result<i64, Response> {
    extract_auth_user(state, headers)
        .map(|u| u.id)
        .ok_or_else(|| json_error(StatusCode::UNAUTHORIZED, "Authentication required"))
}

pub async fn switch_language(Path(code): Path<String>, headers: HeaderMap) -> Response {
    let lang = if code == "en" { "en" } else { "ar" };
    let redirect_to = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.starts_with('/'))
        .unwrap_or("/");

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, redirect_to)
        .header(
            header::SET_COOKIE,
            format!("filedrop_lang={}; Path=/; Max-Age=31536000; SameSite=Lax", lang),
        )
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(q): Query<LoginQuery>,
) -> Response {
    if extract_auth_user(&state, &headers).is_some() {
        return Redirect::to("/").into_response();
    }
    render_html(LoginTemplate {
        is_rtl: is_rtl_request(&headers),
        client_ip: extract_client_ip(&headers, addr),
        current_user: None,
        error: None,
        next_url: q.next.unwrap_or_else(|| "/".to_string()),
    })
}

pub async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<LoginForm>,
) -> Response {
    let client_ip = extract_client_ip(&headers, addr);
    let is_rtl = is_rtl_request(&headers);
    let next_url = if form.next.starts_with('/') && !form.next.starts_with("//") {
        form.next.clone()
    } else {
        "/".to_string()
    };

    {
        let mut map = state.login_failures.lock().unwrap();
        if let Some((count, first_at)) = map.get(&client_ip) {
            if first_at.elapsed() < StdDuration::from_secs(300) && *count >= 10 {
                return render_html(LoginTemplate {
                    is_rtl,
                    client_ip,
                    current_user: None,
                    error: Some(if is_rtl {
                        "تم حظر محاولات الدخول مؤقتاً لكثرة المحاولات الخاطئة.".to_string()
                    } else {
                        "Too many failed login attempts. Try again in 5 minutes.".to_string()
                    }),
                    next_url,
                });
            }
            if first_at.elapsed() >= StdDuration::from_secs(300) {
                map.remove(&client_ip);
            }
        }
    }

    let user_opt = {
        let conn = state.db.lock().unwrap();
        db::get_user_by_username(&conn, form.username.trim()).unwrap_or(None)
    };

    let valid = match user_opt {
        Some(ref u) if u.is_active => {
            let ip_ok = match u.bound_ip {
                Some(ref expected_ip) if !expected_ip.is_empty() => expected_ip == &client_ip,
                _ => true,
            };
            ip_ok && crypto::verify_pin(&form.password, &u.password_hash)
        }
        _ => false,
    };

    if !valid {
        let mut map = state.login_failures.lock().unwrap();
        let entry = map.entry(client_ip.clone()).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= StdDuration::from_secs(300) {
            *entry = (1, Instant::now());
        } else {
            entry.0 += 1;
        }
        return render_html(LoginTemplate {
            is_rtl,
            client_ip,
            current_user: None,
            error: Some(if is_rtl {
                "اسم المستخدم أو كلمة المرور غير صحيحة (أو الجهاز غير مصرح له).".to_string()
            } else {
                "Invalid username, password, or unauthorized workstation IP.".to_string()
            }),
            next_url,
        });
    }

    let user = user_opt.unwrap();
    state.login_failures.lock().unwrap().remove(&client_ip);

    let exp = (Utc::now() + Duration::hours(12)).timestamp();
    let token = crypto::sign_session_token(user.id, exp, &state.master_key);

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, next_url)
        .header(
            header::SET_COOKIE,
            format!(
                "filedrop_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200",
                token
            ),
        )
        .body(axum::body::Body::empty())
        .unwrap()
}

pub async fn logout_submit() -> Response {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, "/login")
        .header(
            header::SET_COOKIE,
            "filedrop_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )
        .body(axum::body::Body::empty())
        .unwrap()
}
