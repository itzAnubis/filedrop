use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

static AUDIT_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// Installs the key used to authenticate new audit-log rows.
pub fn set_audit_key(key: [u8; 32]) {
    let _ = AUDIT_KEY.set(key);
}

pub(crate) fn audit_key() -> [u8; 32] {
    AUDIT_KEY.get().copied().unwrap_or([0x5Au8; 32])
}

/// Executable & high-risk extensions that are placed into encrypted quarantine (never executed on host)
const QUARANTINED_EXTENSIONS: &[&str] = &[
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "scr", "msi", "com", "lnk",
    "hta", "pif",
];

const QUARANTINED_MIMES: &[&str] = &[
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-dosexec",
    "application/x-msi",
    "application/x-elf",
];

const VIDEO_EXTENSIONS: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "webm", "wmv", "flv", "m4v", "mpeg", "mpg", "3gp", "ts", "mts",
    "m2ts", "ogv",
];

#[derive(Debug, Clone)]
pub struct FileSecurityReport {
    pub mime_type: String,
    pub is_video: bool,
    pub is_quarantined: bool,
    pub security_status: String,
    pub security_flags: Vec<String>,
}

impl FileSecurityReport {
    pub fn summary(&self) -> String {
        self.security_flags.join(" | ")
    }
}

/// Translates stored security flag strings into Arabic when `is_rtl` is true,
/// so both new and existing database records render in the user's chosen language.
pub fn localize_security_flags(raw: &str, is_rtl: bool) -> String {
    if !is_rtl || raw.trim().is_empty() {
        return raw.to_string();
    }
    raw.split(" | ")
        .map(|part| {
            let p = part.trim();
            if let Some(rest) = p.strip_prefix("Quarantined executable/script (")
                && let Some((ext_part, _)) = rest.split_once(")")
            {
                return format!(
                    "ملف تنفيذي/نصي في الحجر الأمني ({}) — مخزّن ومشفّر ولا يتم تشغيله على الخادم",
                    ext_part
                );
            }
            if let Some(rest) = p.strip_prefix("Suspicious executable indicator(s): ") {
                return format!("مؤشرات تنفيذية مشبوهة: {}", rest);
            }
            if let Some(rest) = p.strip_prefix("Double extension spoofing detected (")
                && let Some(inner) = rest.strip_suffix(')')
            {
                return format!("تم رصد خداع امتداد مزدوج ({})", inner);
            }
            if let Some(rest) = p.strip_prefix("Extension mismatch: file '")
                && let Some((ext_part, after)) = rest.split_once("' contains executable signature (")
                && let Some((mime_part, _)) = after.split_once(')')
            {
                return format!(
                    "عدم تطابق الامتداد: الملف '{}' يحتوي على توقيع تنفيذي ({}) — تم وضعه في الحجر الأمني",
                    ext_part, mime_part
                );
            }
            if p == "Windows PE (MZ) executable header detected" {
                return "تم رصد ترويسة ملف تنفيذي لنظام ويندوز (MZ)".to_string();
            }
            if p == "Embedded Windows PE executable payload detected inside non-executable file" {
                return "تم رصد حمولة تنفيذية مدمجة داخل ملف غير تنفيذي".to_string();
            }
            if let Some(rest) = p.strip_prefix("Suspicious script/markup pattern(s): ") {
                return format!("أنماط برمجية/نصية مشبوهة: {}", rest);
            }
            if let Some(rest) = p.strip_prefix("PDF contains active/embedded action(s): ") {
                return format!("ملف PDF يحتوي على إجراءات نشطة/مدمجة: {}", rest);
            }
            if p == "Office VBA macro payload (vbaProject.bin) detected" {
                return "تم رصد وحدات ماكرو أوفيس (vbaProject.bin)".to_string();
            }
            if let Some(rest) = p.strip_prefix("Archive/document references executable entry (")
                && let Some(inner) = rest.strip_suffix(')')
            {
                return format!("الأرشيف/المستند يشير إلى ملف تنفيذي ({})", inner);
            }
            p.to_string()
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

pub fn is_video_file(filename: &str, mime_type: &str) -> bool {
    if mime_type.starts_with("video/") {
        return true;
    }
    if let Some(ext) = filename.rsplit('.').next()
        && filename.contains('.')
    {
        return VIDEO_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str());
    }
    false
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first_lower = needle[0].to_ascii_lowercase();
    let first_upper = needle[0].to_ascii_uppercase();
    haystack
        .windows(needle.len())
        .any(|w| (w[0] == first_lower || w[0] == first_upper) && w.eq_ignore_ascii_case(needle))
}

/// Inspects file magic bytes, extensions, and suspicious indicators.
/// - `.exe` and other executables are **quarantined** (stored encrypted, never executed on host)
///   and flagged for both sender and receiver.
/// - Videos (`video/*` or video extensions) are flagged with `is_video = true` so they bypass size limits.
/// - Suspicious patterns (extension spoofing, double extensions, scripts, PDF actions, Office macros,
///   suspicious PE APIs) are flagged in `security_flags`.
pub fn inspect_file_security(filename: &str, data: &[u8]) -> Result<FileSecurityReport, String> {
    if data.is_empty() {
        return Err("Empty files are not allowed".to_string());
    }

    let ext_lower = if filename.contains('.') {
        filename
            .rsplit('.')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    } else {
        String::new()
    };

    // Detect MIME via magic bytes (`infer`)
    let detected_mime = match infer::get(data) {
        Some(kind) => kind.mime_type().to_string(),
        None => {
            let sample_len = data.len().min(64 * 1024);
            if std::str::from_utf8(&data[..sample_len]).is_ok() {
                "text/plain".to_string()
            } else {
                "application/octet-stream".to_string()
            }
        }
    };

    let mut flags: Vec<String> = Vec::new();
    let mut is_quarantined = false;

    let has_pe_magic = data.starts_with(b"MZ");
    let has_elf_magic = data.starts_with(b"\x7fELF");
    let has_lnk_magic = data.starts_with(b"\x4c\x00\x00\x00\x01\x14\x02\x00");
    let has_exec_magic = has_pe_magic
        || has_elf_magic
        || has_lnk_magic
        || QUARANTINED_MIMES.contains(&detected_mime.as_str());
    let has_exec_ext =
        !ext_lower.is_empty() && QUARANTINED_EXTENSIONS.contains(&ext_lower.as_str());

    // 1. Double-extension check (e.g. invoice.pdf.exe or photo.jpg.bat)
    let name_parts: Vec<&str> = filename.split('.').collect();
    if name_parts.len() >= 3 {
        let prev_ext = name_parts[name_parts.len() - 2].trim().to_ascii_lowercase();
        let benign_decoys = [
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "mp4",
            "zip",
        ];
        if benign_decoys.contains(&prev_ext.as_str()) && has_exec_ext {
            flags.push(format!(
                "Double extension spoofing detected (.{}.{})",
                prev_ext, ext_lower
            ));
        }
    }

    // 2. Quarantine executables (.exe, PE/ELF/LNK, scripts) — never executed on host PC
    if has_exec_ext || has_exec_magic {
        is_quarantined = true;
        if has_exec_ext {
            flags.push(format!(
                "Quarantined executable/script (.{}) — stored encrypted, never executed on host",
                ext_lower
            ));
        }
        if has_exec_magic && !has_exec_ext {
            flags.push(format!(
                "Extension mismatch: file '.{}' contains executable signature ({}) — quarantined",
                if ext_lower.is_empty() {
                    "none"
                } else {
                    &ext_lower
                },
                detected_mime
            ));
        } else if has_pe_magic && ext_lower != "exe" && ext_lower != "dll" {
            flags.push("Windows PE (MZ) executable header detected".to_string());
        }

        // Scan PE/executable for suspicious APIs or shell strings (cap scan at 4 MB for speed)
        let scan_slice = &data[..data.len().min(4 * 1024 * 1024)];
        let pe_indicators: &[&[u8]] = &[
            b"CreateRemoteThread",
            b"WriteProcessMemory",
            b"VirtualAllocEx",
            b"URLDownloadToFile",
            b"IsDebuggerPresent",
            b"ShellExecute",
            b"WinExec",
            b"WScript.Shell",
            b"powershell",
            b"cmd.exe",
            b"RegSetValue",
        ];
        let mut hit_names = Vec::new();
        for ind in pe_indicators {
            if contains_ascii_ci(scan_slice, ind) {
                hit_names.push(String::from_utf8_lossy(ind).into_owned());
            }
        }
        if !hit_names.is_empty() {
            flags.push(format!(
                "Suspicious executable indicator(s): {}",
                hit_names.join(", ")
            ));
        }
    }

    // 3. Scan non-executable files for suspicious content (cap scan at 2 MB)
    let scan_slice = &data[..data.len().min(2 * 1024 * 1024)];

    if !has_exec_magic
        && !has_exec_ext
        && contains_ascii_ci(scan_slice, b"This program cannot be run in DOS mode")
    {
        is_quarantined = true;
        flags.push(
            "Embedded Windows PE executable payload detected inside non-executable file"
                .to_string(),
        );
    }

    // Script / HTML / SVG suspicious patterns
    let is_text_or_markup = detected_mime.starts_with("text/")
        || matches!(
            ext_lower.as_str(),
            "svg"
                | "html"
                | "htm"
                | "xml"
                | "ps1"
                | "bat"
                | "cmd"
                | "vbs"
                | "js"
                | "hta"
                | "py"
                | "sh"
        );
    if is_text_or_markup {
        let script_indicators: &[&[u8]] = &[
            b"Invoke-Expression",
            b"DownloadString",
            b"DownloadFile",
            b"WScript.Shell",
            b"ActiveXObject",
            b"FromCharCode",
            b"cmd.exe /c",
            b"powershell -enc",
            b"-EncodedCommand",
            b"<script",
            b"javascript:",
            b"onerror=",
            b"onload=",
        ];
        let mut script_hits = Vec::new();
        for ind in script_indicators {
            if contains_ascii_ci(scan_slice, ind) {
                script_hits.push(String::from_utf8_lossy(ind).into_owned());
            }
        }
        if !script_hits.is_empty() {
            flags.push(format!(
                "Suspicious script/markup pattern(s): {}",
                script_hits.join(", ")
            ));
        }
    }

    // PDF active content check
    if detected_mime == "application/pdf" || ext_lower == "pdf" {
        let pdf_indicators: &[&[u8]] =
            &[b"/JavaScript", b"/Launch", b"/OpenAction", b"/EmbeddedFile"];
        let mut pdf_hits = Vec::new();
        for ind in pdf_indicators {
            if contains_ascii_ci(scan_slice, ind) {
                pdf_hits.push(String::from_utf8_lossy(ind).into_owned());
            }
        }
        if !pdf_hits.is_empty() {
            flags.push(format!(
                "PDF contains active/embedded action(s): {}",
                pdf_hits.join(", ")
            ));
        }
    }

    // ZIP / Office macro & nested executable check
    if detected_mime == "application/zip"
        || matches!(
            ext_lower.as_str(),
            "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm"
        )
    {
        if contains_ascii_ci(data, b"vbaProject.bin") {
            flags.push("Office VBA macro payload (vbaProject.bin) detected".to_string());
        }
        for nested in [&b".exe"[..], b".bat", b".ps1", b".vbs", b".scr"] {
            if contains_ascii_ci(data, nested) {
                flags.push(format!(
                    "Archive/document references executable entry ({})",
                    String::from_utf8_lossy(nested)
                ));
                break;
            }
        }
    }

    let is_video = is_video_file(filename, &detected_mime);
    let security_status = if is_quarantined {
        "QUARANTINED".to_string()
    } else if !flags.is_empty() {
        "SUSPICIOUS".to_string()
    } else {
        "CLEAN".to_string()
    };

    Ok(FileSecurityReport {
        mime_type: detected_mime,
        is_video,
        is_quarantined,
        security_status,
        security_flags: flags,
    })
}
/// Computes lowercase SHA-256 hex digest of raw bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Encrypts plaintext bytes using AES-256-GCM and a fresh 96-bit random nonce.
/// Returns (ciphertext, nonce_hex).
pub fn encrypt_bytes(plaintext: &[u8], master_key: &[u8; 32]) -> Result<(Vec<u8>, String), String> {
    let cipher = Aes256Gcm::new(master_key.into());

    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    Ok((ciphertext, hex::encode(nonce_bytes)))
}

/// Decrypts either a chunked (new) or legacy whole-file AES-GCM blob.
pub fn decrypt_bytes(
    ciphertext: &[u8],
    nonce_hex: &str,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    crate::stream_crypto::decrypt_any_to_vec(ciphertext, nonce_hex, master_key)
}

/// Decrypts a legacy whole-file AES-256-GCM blob.
pub(crate) fn decrypt_legacy_bytes(
    ciphertext: &[u8],
    nonce_hex: &str,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let nonce_vec = hex::decode(nonce_hex).map_err(|_| "Invalid nonce hex".to_string())?;
    let nonce_bytes: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "Invalid nonce length (expected 12 bytes)".to_string())?;

    let cipher = Aes256Gcm::new(master_key.into());
    let nonce = Nonce::from(nonce_bytes);

    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| "Decryption failed: corrupted blob or wrong key".to_string())
}

/// Hashes a per-transfer PIN/password with Argon2id (auto-generates random salt).
pub fn hash_pin(pin: &str) -> Result<String, String> {
    let hash = Argon2::default()
        .hash_password(pin.as_bytes())
        .map_err(|_| "Failed to hash PIN".to_string())?;

    Ok(hash.to_string())
}

/// Verifies a candidate PIN against an Argon2id PHC hash string.
pub fn verify_pin(pin: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(pin.as_bytes(), &parsed)
        .is_ok()
}

/// Signs a session token (`<user_id>.<exp_unix>.<session_epoch>.<sig_hex>`) using keyed SHA-256.
pub fn sign_session_token(
    user_id: i64,
    exp_unix: i64,
    session_epoch: i64,
    key: &[u8; 32],
) -> String {
    let payload = format!("{}.{}.{}", user_id, exp_unix, session_epoch);
    let sig = keyed_sha256(key, payload.as_bytes());
    format!("{}.{}", payload, sig)
}

/// Signs a per-drive unlock token (`<drive_id>.<user_id>.<exp_unix>.<sig_hex>`).
pub fn sign_drive_unlock_token(
    drive_id: &str,
    user_id: i64,
    exp_unix: i64,
    key: &[u8; 32],
) -> String {
    let payload = format!("{}.{}.{}", drive_id, user_id, exp_unix);
    let sig = keyed_sha256(key, payload.as_bytes());
    format!("{}.{}", payload, sig)
}

/// Verifies a signed per-drive unlock token for a specific `(drive_id, user_id)`.
pub fn verify_drive_unlock_token(
    token: &str,
    expected_drive_id: &str,
    expected_user_id: i64,
    now_unix: i64,
    key: &[u8; 32],
) -> bool {
    let mut parts = token.split('.');
    let Some(drive_id) = parts.next() else {
        return false;
    };
    let Some(uid_str) = parts.next() else {
        return false;
    };
    let Some(exp_str) = parts.next() else {
        return false;
    };
    let Some(sig_hex) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }

    if drive_id != expected_drive_id {
        return false;
    }
    let Ok(user_id) = uid_str.parse::<i64>() else {
        return false;
    };
    let Ok(exp_unix) = exp_str.parse::<i64>() else {
        return false;
    };
    if user_id != expected_user_id || exp_unix < now_unix {
        return false;
    }

    let payload = format!("{}.{}.{}", drive_id, user_id, exp_unix);
    let expected_sig = keyed_sha256(key, payload.as_bytes());
    constant_time_eq(sig_hex.as_bytes(), expected_sig.as_bytes())
}

/// Verifies a signed session token and returns `(user_id, session_epoch)` if valid and unexpired.
pub fn verify_session_token(token: &str, exp_now_unix: i64, key: &[u8; 32]) -> Option<(i64, i64)> {
    let mut parts = token.split('.');
    let uid_str = parts.next()?;
    let exp_str = parts.next()?;
    let epoch_str = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let user_id: i64 = uid_str.parse().ok()?;
    let exp_unix: i64 = exp_str.parse().ok()?;
    let session_epoch: i64 = epoch_str.parse().ok()?;
    if exp_unix < exp_now_unix {
        return None;
    }

    let payload = format!("{}.{}.{}", user_id, exp_unix, session_epoch);
    let expected_sig = keyed_sha256(key, payload.as_bytes());
    if constant_time_eq(sig_hex.as_bytes(), expected_sig.as_bytes()) {
        Some((user_id, session_epoch))
    } else {
        None
    }
}

/// Generates a short, lowercase, paper-friendly transfer ID (avoids 0/o/1/l/i).
pub fn generate_short_code(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut bytes = vec![0u8; len];
    rand::rng().fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

pub(crate) fn keyed_sha256(key: &[u8; 32], msg: &[u8]) -> String {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let secret = b"Confidential military unit readiness report";

        let (encrypted, nonce_hex) = encrypt_bytes(secret, &key).unwrap();
        assert_ne!(encrypted, secret);

        let decrypted = decrypt_bytes(&encrypted, &nonce_hex, &key).unwrap();
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn test_magic_byte_quarantines_exe_and_flags_suspicious() {
        let fake_pdf = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xffCreateRemoteThread";
        let report = inspect_file_security("report.pdf", fake_pdf).unwrap();
        assert!(report.is_quarantined);
        assert_eq!(report.security_status, "QUARANTINED");
        let summary = report.summary();
        assert!(summary.contains("Extension mismatch"));
        assert!(summary.contains("CreateRemoteThread"));

        let exe_report =
            inspect_file_security("installer.exe", b"MZ\x90\x00\x03\x00powershell").unwrap();
        assert!(exe_report.is_quarantined);
        assert_eq!(exe_report.security_status, "QUARANTINED");
        assert!(exe_report.summary().contains("powershell"));

        let sus_txt = inspect_file_security("notes.txt", b"hello\npowershell -enc AAAA").unwrap();
        assert!(!sus_txt.is_quarantined);
        assert_eq!(sus_txt.security_status, "SUSPICIOUS");

        let vid = inspect_file_security("briefing.mp4", b"\x00\x00\x00\x18ftypmp42").unwrap();
        assert!(vid.is_video);
        assert_eq!(vid.security_status, "CLEAN");
    }

    #[test]
    fn test_pin_hash_and_verify() {
        let hashed = hash_pin("4920").unwrap();
        assert!(verify_pin("4920", &hashed));
        assert!(!verify_pin("0000", &hashed));
    }
}
