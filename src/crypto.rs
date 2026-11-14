use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};
use rand::Rng;
use sha2::{Digest, Sha256};

/// Blocked file extensions & dangerous magic-byte MIME types
const BLOCKED_EXTENSIONS: &[&str] = &[
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "scr", "msi", "com", "lnk",
];

const BLOCKED_MIMES: &[&str] = &[
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-dosexec",
    "application/x-msi",
    "application/x-elf",
];
/// Verifies file extension + magic bytes and returns the detected MIME type.
pub fn inspect_file(filename: &str, data: &[u8]) -> Result<String, String> {
    if data.is_empty() {
        return Err("Empty files are not allowed".to_string());
    }

    // 1. Check file extension blacklist
    if let Some(ext) = filename.rsplit('.').next() {
        let ext_lower = ext.to_lowercase();
        if filename.contains('.') && BLOCKED_EXTENSIONS.contains(&ext_lower.as_str()) {
            return Err(format!("Blocked dangerous file extension: .{}", ext_lower));
        }
    }

    // 2. Explicit raw magic-byte checks for truncated/crafted Windows executables & .lnk shortcuts
    if data.starts_with(b"MZ")
        || data.starts_with(b"\x7fELF")
        || data.starts_with(b"\x4c\x00\x00\x00\x01\x14\x02\x00")
    {
        return Err("Blocked executable or shortcut signature detected".to_string());
    }

    // 3. Inspect full magic bytes via `infer`
    let detected_mime = match infer::get(data) {
        Some(kind) => kind.mime_type().to_string(),
        None => {
            if std::str::from_utf8(data).is_ok() {
                "text/plain".to_string()
            } else {
                "application/octet-stream".to_string()
            }
        }
    };

    if BLOCKED_MIMES.contains(&detected_mime.as_str()) {
        return Err(format!("Blocked executable signature detected ({})", detected_mime));
    }

    Ok(detected_mime)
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

/// Decrypts ciphertext bytes using AES-256-GCM and verifies the authentication tag.
pub fn decrypt_bytes(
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

/// Signs a session token (`<user_id>.<exp_unix>.<sig_hex>`) using keyed SHA-256.
pub fn sign_session_token(user_id: i64, exp_unix: i64, key: &[u8; 32]) -> String {
    let payload = format!("{}.{}", user_id, exp_unix);
    let sig = keyed_sha256(key, payload.as_bytes());
    format!("{}.{}", payload, sig)
}

/// Signs a per-drive unlock token (`<drive_id>.<user_id>.<exp_unix>.<sig_hex>`).
pub fn sign_drive_unlock_token(drive_id: &str, user_id: i64, exp_unix: i64, key: &[u8; 32]) -> String {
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
    let Some(drive_id) = parts.next() else { return false };
    let Some(uid_str) = parts.next() else { return false };
    let Some(exp_str) = parts.next() else { return false };
    let Some(sig_hex) = parts.next() else { return false };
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

/// Verifies a signed session token and returns `user_id` if valid and unexpired.
pub fn verify_session_token(token: &str, exp_now_unix: i64, key: &[u8; 32]) -> Option<i64> {
    let mut parts = token.split('.');
    let uid_str = parts.next()?;
    let exp_str = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let user_id: i64 = uid_str.parse().ok()?;
    let exp_unix: i64 = exp_str.parse().ok()?;
    if exp_unix < exp_now_unix {
        return None;
    }

    let payload = format!("{}.{}", user_id, exp_unix);
    let expected_sig = keyed_sha256(key, payload.as_bytes());
    if constant_time_eq(sig_hex.as_bytes(), expected_sig.as_bytes()) {
        Some(user_id)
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

fn keyed_sha256(key: &[u8; 32], msg: &[u8]) -> String {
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
    fn test_magic_byte_blocks_disguised_exe() {
        let fake_pdf = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff";
        let res = inspect_file("report.pdf", fake_pdf);
        assert!(res.is_err(), "Must block EXE magic bytes even if renamed to .pdf");
    }

    #[test]
    fn test_pin_hash_and_verify() {
        let hashed = hash_pin("4920").unwrap();
        assert!(verify_pin("4920", &hashed));
        assert!(!verify_pin("0000", &hashed));
    }
}