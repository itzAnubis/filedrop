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
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration as StdDuration, Instant},
};

static ARP_MAC_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn mac_cache() -> &'static Mutex<HashMap<String, String>> {
    ARP_MAC_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns true if the IP belongs to one of the preferred unit LAN subnets (`1.55.2.*` or `192.168.1.*`).
pub fn is_preferred_lan_ip(ip: &str) -> bool {
    let trimmed = ip.trim();
    trimmed.starts_with("1.55.2.") || trimmed.starts_with("192.168.1.")
}

/// Normalizes a raw MAC address string (e.g. `aa-bb-cc-dd-ee-ff` or `aa:bb:cc:dd:ee:ff`)
/// into canonical uppercase `AA:BB:CC:DD:EE:FF`. Rejects broadcast/zero MACs.
pub fn normalize_mac_address(raw: &str) -> Option<String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    let parts: Vec<&str> = clean.split([':', '-']).collect();
    let formatted = if parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        parts
            .iter()
            .map(|p| p.to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":")
    } else if clean.len() == 12 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        let up = clean.to_ascii_uppercase();
        format!(
            "{}:{}:{}:{}:{}:{}",
            &up[0..2],
            &up[2..4],
            &up[4..6],
            &up[6..8],
            &up[8..10],
            &up[10..12]
        )
    } else {
        return None;
    };

    if formatted == "00:00:00:00:00:00" || formatted == "FF:FF:FF:FF:FF:FF" {
        return None;
    }
    Some(formatted)
}

/// Checks whether `client_ip` matches `bound_ip_pattern`.
/// Supports exact IP (`1.55.2.10`), wildcard prefix (`1.55.2.*`, `192.168.1.*`),
/// or comma-separated patterns (`1.55.2.*, 192.168.1.*`).
pub fn matches_bound_ip(bound_ip_pattern: &str, client_ip: &str) -> bool {
    let actual = client_ip.trim();
    for raw_pat in bound_ip_pattern.split([',', '\u{060C}']) {
        let pat = raw_pat.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(prefix) = pat.strip_suffix('*') {
            if actual.starts_with(prefix) {
                return true;
            }
        } else if pat == actual {
            return true;
        }
    }
    false
}

fn clean_ip_str(raw: &str) -> String {
    let s = raw.trim();
    if let Some(v4) = s.strip_prefix("::ffff:").or_else(|| s.strip_prefix("::FFFF:")) {
        return v4.to_string();
    }
    if let Ok(IpAddr::V6(v6)) = s.parse::<IpAddr>()
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return v4.to_string();
    }
    s.to_string()
}

/// Selects a preferred `1.55.2.*` (first choice) or `192.168.1.*` (second choice) IP
/// from a list of candidate IPs, falling back to the first non-empty IP.
pub fn select_preferred_ip<I, S>(candidates: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let cleaned: Vec<String> = candidates
        .into_iter()
        .map(|s| clean_ip_str(s.as_ref()))
        .filter(|s| !s.is_empty())
        .collect();

    if let Some(ip) = cleaned.iter().find(|ip| ip.starts_with("1.55.2.")) {
        return Some(ip.clone());
    }
    if let Some(ip) = cleaned.iter().find(|ip| ip.starts_with("192.168.1.")) {
        return Some(ip.clone());
    }
    cleaned.into_iter().next()
}

#[cfg(not(test))]
fn detect_local_host_lan_ip_and_mac() -> (Option<String>, Option<String>) {
    static LOCAL_NET: OnceLock<(Option<String>, Option<String>)> = OnceLock::new();
    LOCAL_NET
        .get_or_init(|| {
            let mut candidates_ip = Vec::new();
            let mut first_mac = None;

            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                if let Ok(out) = std::process::Command::new("ipconfig")
                    .arg("/all")
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let mut current_mac: Option<String> = None;
                    for line in text.lines() {
                        for token in line.split_whitespace() {
                            let trimmed =
                                token.trim_matches(|c: char| c == '(' || c == ')' || c == ',');
                            if trimmed.len() == 17
                                && trimmed.chars().filter(|&c| c == '-').count() == 5
                                && let Some(m) = normalize_mac_address(trimmed)
                            {
                                current_mac = Some(m.clone());
                                if first_mac.is_none() {
                                    first_mac = Some(m);
                                }
                            }
                            if is_preferred_lan_ip(trimmed)
                                && trimmed.parse::<std::net::Ipv4Addr>().is_ok()
                            {
                                candidates_ip.push(trimmed.to_string());
                                if let Some(ref m) = current_mac
                                    && let Ok(mut cache) = mac_cache().lock()
                                {
                                    cache.insert(trimmed.to_string(), m.clone());
                                }
                            }
                        }
                    }
                }
            }

            #[cfg(not(target_os = "windows"))]
            {
                if let Ok(out) = std::process::Command::new("ip").arg("addr").output() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let mut current_mac: Option<String> = None;
                    for line in text.lines() {
                        let tokens: Vec<&str> = line.split_whitespace().collect();
                        for w in tokens.windows(2) {
                            if w[0].starts_with("link/ether")
                                && let Some(m) = normalize_mac_address(w[1])
                            {
                                current_mac = Some(m.clone());
                                if first_mac.is_none() {
                                    first_mac = Some(m);
                                }
                            }
                            if w[0] == "inet" {
                                let ip_only = w[1].split('/').next().unwrap_or("");
                                if ip_only.starts_with("1.55.2.")
                                    || ip_only.starts_with("192.168.1.")
                                {
                                    candidates_ip.push(ip_only.to_string());
                                    if let Some(ref m) = current_mac
                                        && let Ok(mut cache) = mac_cache().lock()
                                    {
                                        cache.insert(ip_only.to_string(), m.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let chosen_ip = select_preferred_ip(candidates_ip);
            let chosen_mac = chosen_ip
                .as_ref()
                .and_then(|ip| {
                    mac_cache()
                        .lock()
                        .ok()
                        .and_then(|c| c.get(ip).cloned())
                })
                .or(first_mac);
            (chosen_ip, chosen_mac)
        })
        .clone()
}

/// Resolves the MAC address for a given IP using the in-memory ARP cache, `/proc/net/arp`, or `arp -a`.
pub fn resolve_mac_for_ip(client_ip: &str) -> Option<String> {
    let ip = client_ip.trim();
    if ip.is_empty() || ip == "SYSTEM" {
        return None;
    }

    if let Ok(cache) = mac_cache().lock()
        && let Some(mac) = cache.get(ip)
    {
        return Some(mac.clone());
    }

    #[cfg(not(test))]
    {
        if ip == "127.0.0.1" || ip == "::1" {
            let (_, local_mac) = detect_local_host_lan_ip_and_mac();
            if let Some(ref m) = local_mac
                && let Ok(mut cache) = mac_cache().lock()
            {
                cache.insert(ip.to_string(), m.clone());
            }
            return local_mac;
        }

        // Try Linux /proc/net/arp first (fast in-memory file)
        if let Ok(arp_table) = std::fs::read_to_string("/proc/net/arp") {
            for line in arp_table.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4
                    && cols[0] == ip
                    && let Some(mac) = normalize_mac_address(cols[3])
                {
                    if let Ok(mut cache) = mac_cache().lock() {
                        cache.insert(ip.to_string(), mac.clone());
                    }
                    return Some(mac);
                }
            }
        }

        // Query OS ARP table (`arp -a <ip>`)
        let mut cmd = std::process::Command::new("arp");
        cmd.arg("-a").arg(ip);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Ok(out) = cmd.output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.contains(ip) {
                    for token in line.split_whitespace() {
                        let cleaned =
                            token.trim_matches(|c: char| c == '(' || c == ')' || c == '[' || c == ']');
                        if let Some(mac) = normalize_mac_address(cleaned) {
                            if let Ok(mut cache) = mac_cache().lock() {
                                cache.insert(ip.to_string(), mac.clone());
                            }
                            return Some(mac);
                        }
                    }
                }
            }
        }
    }

    None
}

/// Extracts the client's MAC address from `X-Client-Mac` / `X-Device-Mac` headers or the OS ARP table.
pub fn extract_client_mac(headers: &HeaderMap, client_ip: &str) -> Option<String> {
    for hdr in ["X-Client-Mac", "X-Device-Mac"] {
        if let Some(raw) = headers.get(hdr).and_then(|v| v.to_str().ok())
            && let Some(mac) = normalize_mac_address(raw)
        {
            if !client_ip.trim().is_empty()
                && let Ok(mut cache) = mac_cache().lock()
            {
                cache.insert(client_ip.trim().to_string(), mac.clone());
            }
            return Some(mac);
        }
    }
    resolve_mac_for_ip(client_ip)
}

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
    #[allow(dead_code)]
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
    let mut candidates: Vec<String> = Vec::new();

    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        for part in xff.split(',') {
            let trimmed = clean_ip_str(part);
            if !trimmed.is_empty() {
                candidates.push(trimmed);
            }
        }
    }
    if let Some(xri) = headers.get("X-Real-IP").and_then(|v| v.to_str().ok()) {
        let trimmed = clean_ip_str(xri);
        if !trimmed.is_empty() {
            candidates.push(trimmed);
        }
    }

    let peer_ip = clean_ip_str(&addr.ip().to_string());
    candidates.push(peer_ip.clone());

    let chosen = select_preferred_ip(&candidates).unwrap_or(peer_ip);

    #[cfg(not(test))]
    if chosen == "127.0.0.1" || chosen == "::1" {
        let (local_lan_ip, _) = detect_local_host_lan_ip_and_mac();
        if let Some(lan_ip) = local_lan_ip {
            return lan_ip;
        }
    }

    // Opportunistically warm MAC cache if X-Client-Mac header was supplied
    let _ = extract_client_mac(headers, &chosen);

    chosen
}

pub fn extract_auth_user(state: &AppState, headers: &HeaderMap) -> Option<db::UserRecord> {
    let conn = state.db.lock().unwrap();

    if let Some(token) = get_cookie(headers, "filedrop_session") {
        let now = Utc::now().timestamp();
        if let Some((uid, session_epoch)) = crypto::verify_session_token(&token, now, &state.master_key)
            && let Ok(Some(user)) = db::get_user_by_id(&conn, uid)
            && user.is_active
            && user.session_epoch == session_epoch
        {
            return Some(user);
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

#[allow(clippy::result_large_err)]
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
                Some(ref expected_ip) if !expected_ip.trim().is_empty() => {
                    matches_bound_ip(expected_ip, &client_ip)
                }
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

    // Save the user's detected 1.55.2.* / 192.168.1.* IP and MAC address on login
    let client_mac = extract_client_mac(&headers, &client_ip);
    {
        let conn = state.db.lock().unwrap();
        let _ = db::record_user_network_info(&conn, user.id, &client_ip, client_mac.as_deref());
    }

    let exp = (Utc::now() + Duration::hours(12)).timestamp();
    let token = crypto::sign_session_token(user.id, exp, user.session_epoch, &state.master_key);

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
