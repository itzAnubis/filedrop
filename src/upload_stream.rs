use crate::{crypto, stream_crypto};
use axum::extract::multipart::Field;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    path::{Path, PathBuf},
};
use uuid::Uuid;

const INSPECTION_PREFIX_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub enum StreamUploadError {
    Empty,
    TooLarge,
    Read(String),
    Encrypt(String),
    Disk(String),
    Blocked(String),
}

pub struct PendingUpload {
    pub filename: String,
    pub blob_name: String,
    pub nonce_hex: String,
    pub size: i64,
    pub sha256: String,
    pub security: crypto::FileSecurityReport,
}

impl PendingUpload {
    pub fn cleanup(&self, blob_dir: &Path) {
        let _ = std::fs::remove_file(blob_dir.join(&self.blob_name));
    }
}

/// Streams one multipart file field into an encrypted blob on disk while
/// hashing it and retaining only a bounded prefix for security inspection.
pub async fn stream_field_to_blob(
    field: &mut Field<'_>,
    filename: &str,
    blob_dir: &Path,
    master_key: &[u8; 32],
    max_upload_mb: usize,
) -> Result<PendingUpload, StreamUploadError> {
    let content_type = field.content_type().unwrap_or("").to_string();
    let is_video = crypto::is_video_file(filename, &content_type);
    let max_bytes = max_upload_mb as i64 * 1024 * 1024;

    let temp_path: PathBuf = blob_dir.join(format!("upload_{}.tmp", Uuid::new_v4()));
    let mut file = File::create(&temp_path)
        .map_err(|err| StreamUploadError::Disk(err.to_string()))?;
    let mut encryptor = stream_crypto::StreamEncryptor::new(&mut file, master_key)
        .map_err(|err| StreamUploadError::Encrypt(err.to_string()))?;

    let mut hasher = Sha256::new();
    let mut preview: Vec<u8> = Vec::new();
    let mut size: i64 = 0;

    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                size += chunk.len() as i64;
                if !is_video && size > max_bytes {
                    drop(encryptor);
                    drop(file);
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(StreamUploadError::TooLarge);
                }

                hasher.update(&chunk);
                if preview.len() < INSPECTION_PREFIX_LIMIT {
                    let take = (INSPECTION_PREFIX_LIMIT - preview.len()).min(chunk.len());
                    preview.extend_from_slice(&chunk[..take]);
                }

                if let Err(err) = encryptor.write_chunk(&chunk) {
                    drop(encryptor);
                    drop(file);
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(StreamUploadError::Encrypt(err.to_string()));
                }
            }
            Ok(None) => break,
            Err(err) => {
                drop(encryptor);
                drop(file);
                let _ = std::fs::remove_file(&temp_path);
                return Err(StreamUploadError::Read(err.to_string()));
            }
        }
    }

    if size == 0 {
        drop(encryptor);
        drop(file);
        let _ = std::fs::remove_file(&temp_path);
        return Err(StreamUploadError::Empty);
    }

    let nonce_hex = encryptor.nonce_hex().to_string();
    if let Err(err) = encryptor.finish() {
        drop(file);
        let _ = std::fs::remove_file(&temp_path);
        return Err(StreamUploadError::Disk(err.to_string()));
    }
    drop(file);

    let security = match crypto::inspect_file_security(filename, &preview) {
        Ok(report) => report,
        Err(reason) => {
            let _ = std::fs::remove_file(&temp_path);
            return Err(StreamUploadError::Blocked(reason));
        }
    };

    let blob_name = if security.is_quarantined {
        format!("{}.qenc", Uuid::new_v4())
    } else {
        format!("{}.enc", Uuid::new_v4())
    };
    if let Err(err) = std::fs::rename(&temp_path, blob_dir.join(&blob_name)) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(StreamUploadError::Disk(err.to_string()));
    }

    Ok(PendingUpload {
        filename: filename.to_string(),
        blob_name,
        nonce_hex,
        size,
        sha256: hex::encode(hasher.finalize()),
        security,
    })
}
