//! Master-key protection.
//!
//! The master key can be supplied by `FILEDROP_MASTER_KEY`, wrapped in a
//! `key.json` file using a TPM/CNG machine key or Windows DPAPI, or read from a
//! legacy plaintext `master.key`. A recovery secret is wrapped with Argon2id +
//! AES-256-GCM so the data can be recovered if the TPM or motherboard dies.
//!
//! This module is Windows-first. On non-Windows targets the TPM/DPAPI
//! providers return an error, but recovery (Argon2id + AES-GCM) still works.

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use argon2::Argon2;
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const KEY_FILE_NAME: &str = "key.json";
const LEGACY_KEY_NAME: &str = "master.key";
const KEY_VERSION: u32 = 1;
const TPM_KEY_NAME: &str = "FileDrop-KEK-v1";
const RECOVERY_KDF: &str = "argon2id";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub version: u32,
    /// `tpm` or `dpapi`.
    pub protection: String,
    /// Whether the TPM key is machine-scoped (the normal service case).
    pub machine: bool,
    pub tpm_key_name: Option<String>,
    /// Hex-encoded ciphertext of the 32-byte master key.
    pub wrapped_key: String,
    pub recovery: Option<RecoveryBlob>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryBlob {
    pub kdf: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Loads the master key using this precedence:
/// 1. explicit `FILEDROP_MASTER_KEY` (env or .env),
/// 2. protected `key.json`,
/// 3. legacy plaintext `master.key`,
/// 4. development key (debug builds only).
pub fn load_master_key(env_key: Option<&str>) -> Result<[u8; 32], String> {
    if let Some(raw) = env_key {
        return parse_hex_key(raw)
            .ok_or_else(|| "FILEDROP_MASTER_KEY must be exactly 64 hex characters".to_string());
    }

    if let Some(path) = find_file(KEY_FILE_NAME) {
        return unwrap_key_file(&path);
    }

    if let Some(path) = find_file(LEGACY_KEY_NAME) {
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        return parse_hex_key(text.trim())
            .ok_or_else(|| format!("{} must contain exactly 64 hex characters", path.display()));
    }

    if cfg!(debug_assertions) {
        eprintln!(
            "WARNING: no FILEDROP_MASTER_KEY, key.json, or master.key; using the insecure development key."
        );
        Ok([0x5Au8; 32])
    } else {
        Err(
            "No master key found. Set FILEDROP_MASTER_KEY, run `filedrop key protect`, or provide master.key."
                .to_string(),
        )
    }
}

pub fn unwrap_key_file(path: &Path) -> Result<[u8; 32], String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let kf: KeyFile =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    if kf.version != KEY_VERSION {
        return Err(format!(
            "{} uses key version {}, expected {}",
            path.display(),
            kf.version,
            KEY_VERSION
        ));
    }
    let wrapped = hex::decode(&kf.wrapped_key).map_err(|e| format!("wrapped_key hex: {e}"))?;
    match kf.protection.as_str() {
        "tpm" => {
            let name = kf
                .tpm_key_name
                .as_deref()
                .ok_or_else(|| "key.json is missing tpm_key_name".to_string())?;
            platform::tpm_unwrap(name, kf.machine, &wrapped)
        }
        "dpapi" => platform::dpapi_unprotect(&wrapped),
        other => Err(format!("unsupported key protection: {other}")),
    }
}

pub fn parse_hex_key(raw: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn find_file(name: &str) -> Option<PathBuf> {
    let cwd = Path::new(name);
    if cwd.is_file() {
        return Some(cwd.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let path = dir.join(name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn read_existing_master_key() -> Result<([u8; 32], Option<PathBuf>, bool), String> {
    if let Ok(raw) = std::env::var("FILEDROP_MASTER_KEY")
        && !raw.trim().is_empty()
    {
        let key = parse_hex_key(&raw)
            .ok_or_else(|| "FILEDROP_MASTER_KEY must be exactly 64 hex characters".to_string())?;
        return Ok((key, None, true));
    }
    if let Ok(text) = fs::read_to_string(".env") {
        let map = crate::state::parse_dotenv_str(&text);
        if let Some(raw) = map
            .get("FILEDROP_MASTER_KEY")
            .filter(|value| !value.trim().is_empty())
        {
            let key = parse_hex_key(raw).ok_or_else(|| {
                "FILEDROP_MASTER_KEY in .env must be exactly 64 hex characters".to_string()
            })?;
            return Ok((key, None, true));
        }
    }
    if let Some(path) = find_file(LEGACY_KEY_NAME) {
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let key = parse_hex_key(text.trim())
            .ok_or_else(|| format!("{} must contain exactly 64 hex characters", path.display()))?;
        return Ok((key, Some(path), false));
    }
    Err(format!(
        "No master key found. Set FILEDROP_MASTER_KEY, add it to .env, or place {} in the current directory.",
        LEGACY_KEY_NAME
    ))
}

fn create_recovery(master_key: &[u8; 32], secret: &[u8; 32]) -> Result<RecoveryBlob, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce);

    let mut derived = [0u8; 32];
    Argon2::default()
        .hash_password_into(secret, &salt, &mut derived)
        .map_err(|e| format!("argon2: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(&derived).map_err(|e| format!("aes key: {e}"))?;
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce), master_key.as_slice())
        .map_err(|e| format!("encrypt recovery blob: {e}"))?;

    Ok(RecoveryBlob {
        kdf: RECOVERY_KDF.to_string(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    })
}

fn recover_master_key(blob: &RecoveryBlob, secret: &[u8; 32]) -> Result<[u8; 32], String> {
    if blob.kdf != RECOVERY_KDF {
        return Err(format!("unsupported recovery KDF: {}", blob.kdf));
    }
    let salt = hex::decode(&blob.salt).map_err(|e| format!("recovery salt hex: {e}"))?;
    let nonce = hex::decode(&blob.nonce).map_err(|e| format!("recovery nonce hex: {e}"))?;
    let ciphertext =
        hex::decode(&blob.ciphertext).map_err(|e| format!("recovery ciphertext hex: {e}"))?;
    if nonce.len() != 12 {
        return Err("recovery nonce must be 12 bytes".to_string());
    }

    let mut derived = [0u8; 32];
    Argon2::default()
        .hash_password_into(secret, &salt, &mut derived)
        .map_err(|e| format!("argon2: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(&derived).map_err(|e| format!("aes key: {e}"))?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    let plaintext = cipher
        .decrypt(&Nonce::from(nonce_arr), ciphertext.as_ref())
        .map_err(|_| "recovery secret is wrong or the recovery blob is corrupted".to_string())?;
    if plaintext.len() != 32 {
        return Err("recovered master key is not 32 bytes".to_string());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&plaintext);
    Ok(out)
}

pub fn cli(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("status") => status(),
        Some("protect") => protect(&args[1..]),
        Some("recover") => recover(&args[1..]),
        Some("help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => Err(format!("unknown key command: {other}")),
    }
}

fn print_help() {
    println!(
        "FileDrop key management\n\
         \n\
         filedrop key status\n\
         filedrop key protect [--recovery-out <file>]\n\
         filedrop key recover [--out <file>]\n\
         \n\
         `protect` wraps master.key (or FILEDROP_MASTER_KEY) with a TPM/CNG machine key,\n\
         falling back to DPAPI. Run it as Administrator for the TPM machine key.\n\
         Store the printed recovery secret offline; it is not written to disk."
    );
}

fn status() -> Result<(), String> {
    let path = find_file(KEY_FILE_NAME).ok_or_else(|| {
        format!("{KEY_FILE_NAME} not found in the current directory or next to the exe")
    })?;
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let kf: KeyFile =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    println!("key file:     {}", path.display());
    println!("version:      {}", kf.version);
    println!("protection:   {}", kf.protection);
    println!("machine key:  {}", kf.machine);
    println!(
        "tpm key:      {}",
        kf.tpm_key_name.as_deref().unwrap_or("-")
    );
    println!("created:      {}", kf.created_at);
    println!(
        "recovery:     {}",
        if kf.recovery.is_some() {
            "present"
        } else {
            "missing"
        }
    );
    Ok(())
}

fn protect(args: &[String]) -> Result<(), String> {
    if let Some(existing) = find_file(KEY_FILE_NAME) {
        return Err(format!(
            "{} already exists; use `filedrop key status` or `filedrop key recover`",
            existing.display()
        ));
    }

    let recovery_out = parse_flag(args, "--recovery-out");
    let (master_key, mut master_path, env_source) = read_existing_master_key()?;

    // If the key came from env/.env, make sure a legacy master.key agrees with
    // it before we rename that file. If they differ, stop and let the operator
    // resolve the ambiguity.
    if master_path.is_none()
        && let Some(path) = find_file(LEGACY_KEY_NAME)
    {
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let file_key = parse_hex_key(text.trim())
            .ok_or_else(|| format!("{} must contain exactly 64 hex characters", path.display()))?;
        if file_key != master_key {
            return Err(format!(
                "FILEDROP_MASTER_KEY and {} contain different keys; resolve this before protecting",
                path.display()
            ));
        }
        master_path = Some(path);
    }

    let mut recovery_secret = [0u8; 32];
    rand::rng().fill_bytes(&mut recovery_secret);
    let recovery = create_recovery(&master_key, &recovery_secret)?;

    // Persist the recovery secret before creating key.json. If the operator
    // supplied an unwritable path, fail before the plaintext key is renamed.
    let secret_hex = hex::encode(recovery_secret);
    match &recovery_out {
        Some(path) => {
            let mut file = fs::File::create(path)
                .map_err(|e| format!("write recovery secret to {path}: {e}"))?;
            writeln!(file, "{secret_hex}")
                .map_err(|e| format!("write recovery secret to {path}: {e}"))?;
            println!("Recovery secret written to {path}");
            println!("Move that file to offline storage, then delete it from this machine.");
        }
        None => {
            println!();
            println!("RECOVERY SECRET (store offline; it is not written to disk):");
            println!("{secret_hex}");
            println!();
        }
    }

    let (protection, machine, tpm_name, wrapped) = match platform::tpm_create_and_wrap(
        TPM_KEY_NAME,
        true,
        &master_key,
    ) {
        Ok(wrapped) => (
            "tpm".to_string(),
            true,
            Some(TPM_KEY_NAME.to_string()),
            wrapped,
        ),
        Err(tpm_err) => match platform::dpapi_protect(&master_key) {
            Ok(wrapped) => {
                eprintln!(
                    "WARNING: TPM machine key unavailable ({tpm_err}); using the DPAPI fallback. Run as Administrator to use the TPM."
                );
                ("dpapi".to_string(), true, None, wrapped)
            }
            Err(dpapi_err) => {
                return Err(format!(
                    "TPM failed: {tpm_err}\nDPAPI failed: {dpapi_err}\nRun this command as Administrator for a TPM machine key."
                ));
            }
        },
    };

    let key_dir = master_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let key_path = key_dir.join(KEY_FILE_NAME);
    let key_file = KeyFile {
        version: KEY_VERSION,
        protection: protection.clone(),
        machine,
        tpm_key_name: tpm_name,
        wrapped_key: hex::encode(&wrapped),
        recovery: Some(recovery),
        created_at: Utc::now().to_rfc3339(),
    };
    let json =
        serde_json::to_string_pretty(&key_file).map_err(|e| format!("serialize key file: {e}"))?;
    fs::write(&key_path, json).map_err(|e| format!("write {}: {e}", key_path.display()))?;

    match unwrap_key_file(&key_path) {
        Ok(verified) if verified == master_key => {}
        Ok(_) => {
            let _ = fs::remove_file(&key_path);
            return Err(
                "key.json verification failed: unwrapped key does not match the master key"
                    .to_string(),
            );
        }
        Err(err) => {
            let _ = fs::remove_file(&key_path);
            return Err(format!("key.json verification failed: {err}"));
        }
    }

    if let Some(path) = &master_path {
        let migrated = PathBuf::from(format!("{}.migrated", path.display()));
        fs::rename(path, &migrated)
            .map_err(|e| format!("rename {} to {}: {e}", path.display(), migrated.display()))?;
        println!("Plaintext key moved to {}", migrated.display());
        println!(
            "Verify that FileDrop starts with key.json, then delete {}.",
            migrated.display()
        );
    }
    if env_source {
        println!(
            "Remove FILEDROP_MASTER_KEY from .env/environment after verifying, so key.json is used."
        );
    }
    println!("Protection: {protection}");
    println!("Key file:   {}", key_path.display());
    println!("Back up key.json and the recovery secret separately.");
    Ok(())
}

fn recover(args: &[String]) -> Result<(), String> {
    let out = parse_flag(args, "--out").unwrap_or_else(|| LEGACY_KEY_NAME.to_string());
    let path = find_file(KEY_FILE_NAME).ok_or_else(|| {
        format!("{KEY_FILE_NAME} not found in the current directory or next to the exe")
    })?;
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let kf: KeyFile =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let recovery = kf
        .recovery
        .as_ref()
        .ok_or_else(|| "key.json has no recovery blob".to_string())?;

    eprintln!("Recovery secret (64 hex characters):");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("read recovery secret: {e}"))?;
    let secret = parse_hex_key(line.trim())
        .ok_or_else(|| "recovery secret must be exactly 64 hex characters".to_string())?;
    let master = recover_master_key(recovery, &secret)?;
    fs::write(&out, format!("{}\n", hex::encode(master)))
        .map_err(|e| format!("write {out}: {e}"))?;
    println!("Recovered master key written to {out}");
    println!("Run `filedrop key protect` on this machine to protect it again, then delete {out}.");
    Ok(())
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

#[cfg(windows)]
mod platform {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_OAEP_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData, MS_PLATFORM_CRYPTO_PROVIDER,
        NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_MACHINE_KEY_FLAG,
        NCRYPT_PAD_OAEP_FLAG, NCryptCreatePersistedKey, NCryptDecrypt, NCryptEncrypt,
        NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
        NCryptSetProperty,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn check(hr: i32, what: &str) -> Result<(), String> {
        if hr < 0 {
            Err(format!("{what} failed: HRESULT 0x{:08X}", hr as u32))
        } else {
            Ok(())
        }
    }

    unsafe fn encrypt_with_key(key: usize, secret: &[u8; 32]) -> Result<Vec<u8>, String> {
        let padding = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            pbLabel: ptr::null_mut(),
            cbLabel: 0,
        };
        let mut out = vec![0u8; 512];
        let mut result = 0u32;
        let hr = unsafe {
            NCryptEncrypt(
                key,
                secret.as_ptr(),
                secret.len() as u32,
                &padding as *const _ as *const _,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut result,
                NCRYPT_PAD_OAEP_FLAG,
            )
        };
        if hr < 0 {
            return Err(format!("NCryptEncrypt failed: HRESULT 0x{:08X}", hr as u32));
        }
        out.truncate(result as usize);
        Ok(out)
    }

    pub fn tpm_create_and_wrap(
        name: &str,
        machine: bool,
        secret: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        unsafe {
            let mut provider = 0usize;
            check(
                NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0),
                "NCryptOpenStorageProvider",
            )?;
            let name_w = wide(name);
            let flags = if machine { NCRYPT_MACHINE_KEY_FLAG } else { 0 };
            let mut key = 0usize;

            let open_hr = NCryptOpenKey(provider, &mut key, name_w.as_ptr(), 0, flags);
            if open_hr < 0 {
                let create_hr = NCryptCreatePersistedKey(
                    provider,
                    &mut key,
                    BCRYPT_RSA_ALGORITHM,
                    name_w.as_ptr(),
                    0,
                    flags,
                );
                if create_hr < 0 {
                    NCryptFreeObject(provider);
                    return Err(format!(
                        "NCryptCreatePersistedKey failed: HRESULT 0x{:08X} (run as Administrator for a machine key)",
                        create_hr as u32
                    ));
                }
                let bits: u32 = 2048;
                check(
                    NCryptSetProperty(
                        key,
                        NCRYPT_LENGTH_PROPERTY,
                        &bits as *const u32 as *const u8,
                        4,
                        0,
                    ),
                    "set key length",
                )?;
                let export_policy: u32 = 0;
                check(
                    NCryptSetProperty(
                        key,
                        NCRYPT_EXPORT_POLICY_PROPERTY,
                        &export_policy as *const u32 as *const u8,
                        4,
                        0,
                    ),
                    "set export policy",
                )?;
                check(NCryptFinalizeKey(key, 0), "NCryptFinalizeKey")?;
            }

            let wrapped = encrypt_with_key(key, secret)?;
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
            Ok(wrapped)
        }
    }

    pub fn tpm_unwrap(name: &str, machine: bool, wrapped: &[u8]) -> Result<[u8; 32], String> {
        unsafe {
            let mut provider = 0usize;
            check(
                NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0),
                "NCryptOpenStorageProvider",
            )?;
            let name_w = wide(name);
            let flags = if machine { NCRYPT_MACHINE_KEY_FLAG } else { 0 };
            let mut key = 0usize;
            check(
                NCryptOpenKey(provider, &mut key, name_w.as_ptr(), 0, flags),
                "NCryptOpenKey",
            )?;

            let padding = BCRYPT_OAEP_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                pbLabel: ptr::null_mut(),
                cbLabel: 0,
            };
            let mut out = vec![0u8; 64];
            let mut result = 0u32;
            let hr = NCryptDecrypt(
                key,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                &padding as *const _ as *const _,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut result,
                NCRYPT_PAD_OAEP_FLAG,
            );
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
            if hr < 0 {
                return Err(format!("NCryptDecrypt failed: HRESULT 0x{:08X}", hr as u32));
            }
            if result as usize != 32 {
                return Err(format!("TPM unwrapped {} bytes, expected 32", result));
            }
            let mut key_out = [0u8; 32];
            key_out.copy_from_slice(&out[..32]);
            Ok(key_out)
        }
    }

    pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: data.len() as u32,
                pbData: data.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: ptr::null_mut(),
            };
            let ok = CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                return Err(format!(
                    "CryptProtectData failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(output.pbData as *mut core::ffi::c_void);
            Ok(bytes)
        }
    }

    pub fn dpapi_unprotect(data: &[u8]) -> Result<[u8; 32], String> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: data.len() as u32,
                pbData: data.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: ptr::null_mut(),
            };
            let ok = CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                return Err(format!(
                    "CryptUnprotectData failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(output.pbData as *mut core::ffi::c_void);
            if bytes.len() != 32 {
                return Err(format!(
                    "DPAPI unwrapped {} bytes, expected 32",
                    bytes.len()
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn tpm_create_and_wrap(
        _name: &str,
        _machine: bool,
        _secret: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        Err("TPM/CNG key protection is only supported on Windows".to_string())
    }

    pub fn tpm_unwrap(_name: &str, _machine: bool, _wrapped: &[u8]) -> Result<[u8; 32], String> {
        Err("TPM/CNG key protection is only supported on Windows".to_string())
    }

    pub fn dpapi_protect(_data: &[u8]) -> Result<Vec<u8>, String> {
        Err("DPAPI key protection is only supported on Windows".to_string())
    }

    pub fn dpapi_unprotect(_data: &[u8]) -> Result<[u8; 32], String> {
        Err("DPAPI key protection is only supported on Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_key_roundtrip() {
        let key = [7u8; 32];
        let encoded = hex::encode(key);
        assert_eq!(parse_hex_key(&encoded), Some(key));
        assert_eq!(parse_hex_key("not-hex"), None);
        assert_eq!(parse_hex_key("00"), None);
    }

    #[test]
    fn test_recovery_roundtrip() {
        let master = [9u8; 32];
        let secret = [3u8; 32];
        let blob = create_recovery(&master, &secret).unwrap();
        assert_eq!(recover_master_key(&blob, &secret).unwrap(), master);
        let wrong = [4u8; 32];
        assert!(recover_master_key(&blob, &wrong).is_err());
    }

    #[test]
    fn test_key_file_json_roundtrip() {
        let kf = KeyFile {
            version: KEY_VERSION,
            protection: "tpm".to_string(),
            machine: true,
            tpm_key_name: Some(TPM_KEY_NAME.to_string()),
            wrapped_key: "00".to_string(),
            recovery: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let json = serde_json::to_string(&kf).unwrap();
        let parsed: KeyFile = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.version, KEY_VERSION);
        assert_eq!(parsed.protection, "tpm");
    }
}
