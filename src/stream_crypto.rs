use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use rand::Rng;
use std::io::{self, Read, Write};

/// Marker written at the start of every chunked-encryption blob.
pub const MAGIC: &[u8; 8] = b"FDSTREAM";
/// Plaintext bytes per authenticated chunk.
pub const CHUNK_SIZE: usize = 1024 * 1024;
const TAG_SIZE: usize = 16;
const STREAM_NONCE_SIZE: usize = 8;
const LAST_CHUNK_FLAG: u32 = 0x8000_0000;

fn nonce_for(base: &[u8; STREAM_NONCE_SIZE], counter: u32, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..STREAM_NONCE_SIZE].copy_from_slice(base);
    let value = if last {
        counter | LAST_CHUNK_FLAG
    } else {
        counter
    };
    nonce[STREAM_NONCE_SIZE..].copy_from_slice(&value.to_be_bytes());
    nonce
}

fn encrypt_chunk(
    cipher: &Aes256Gcm,
    base: &[u8; STREAM_NONCE_SIZE],
    counter: u32,
    last: bool,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let nonce = Nonce::from(nonce_for(base, counter, last));
    cipher
        .encrypt(&nonce, data)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD encryption failed"))
}

fn decrypt_chunk(
    cipher: &Aes256Gcm,
    base: &[u8; STREAM_NONCE_SIZE],
    counter: u32,
    last: bool,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce = Nonce::from(nonce_for(base, counter, last));
    cipher
        .decrypt(&nonce, data)
        .map_err(|_| "Streaming decryption failed".to_string())
}

/// Incremental AES-256-GCM encryptor using a STREAM-style chunk counter.
pub struct StreamEncryptor<W: Write> {
    writer: W,
    cipher: Aes256Gcm,
    base_nonce: [u8; STREAM_NONCE_SIZE],
    counter: u32,
    buffer: Vec<u8>,
    nonce_hex: String,
}

impl<W: Write> StreamEncryptor<W> {
    pub fn new(mut writer: W, key: &[u8; 32]) -> io::Result<Self> {
        let mut base_nonce = [0u8; STREAM_NONCE_SIZE];
        rand::rng().fill_bytes(&mut base_nonce);
        writer.write_all(MAGIC)?;

        Ok(Self {
            writer,
            cipher: Aes256Gcm::new(key.into()),
            base_nonce,
            counter: 0,
            buffer: Vec::with_capacity(CHUNK_SIZE),
            nonce_hex: hex::encode(base_nonce),
        })
    }

    pub fn nonce_hex(&self) -> &str {
        &self.nonce_hex
    }

    pub fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            let take = (CHUNK_SIZE - self.buffer.len()).min(rest.len());
            self.buffer.extend_from_slice(&rest[..take]);
            rest = &rest[take..];

            if self.buffer.len() == CHUNK_SIZE {
                let ciphertext = encrypt_chunk(
                    &self.cipher,
                    &self.base_nonce,
                    self.counter,
                    false,
                    &self.buffer,
                )?;
                self.writer.write_all(&ciphertext)?;
                self.buffer.clear();
                self.counter = self
                    .counter
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("stream counter overflow"))?;
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<()> {
        let ciphertext = encrypt_chunk(
            &self.cipher,
            &self.base_nonce,
            self.counter,
            true,
            &self.buffer,
        )?;
        self.writer.write_all(&ciphertext)?;
        self.writer.flush()
    }
}

/// Decrypts a chunked blob. The reader must start at [`MAGIC`].
pub fn decrypt_reader<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &[u8; 32],
    nonce_hex: &str,
) -> Result<(), String> {
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|_| "Streaming blob is truncated".to_string())?;
    if &magic != MAGIC {
        return Err("Not a streaming blob".to_string());
    }

    let nonce = hex::decode(nonce_hex).map_err(|_| "Invalid stream nonce".to_string())?;
    let base_nonce: [u8; STREAM_NONCE_SIZE] = nonce
        .try_into()
        .map_err(|_| "Invalid stream nonce length".to_string())?;
    let cipher = Aes256Gcm::new(key.into());
    let mut counter = 0u32;

    let mut current = vec![0u8; CHUNK_SIZE + TAG_SIZE];
    let mut current_len = read_full(&mut reader, &mut current).map_err(|e| e.to_string())?;
    if current_len == 0 {
        return Err("Streaming blob is truncated".to_string());
    }

    loop {
        let mut next = vec![0u8; CHUNK_SIZE + TAG_SIZE];
        let next_len = read_full(&mut reader, &mut next).map_err(|e| e.to_string())?;
        let last = next_len == 0;

        let plaintext =
            decrypt_chunk(&cipher, &base_nonce, counter, last, &current[..current_len])?;
        writer.write_all(&plaintext).map_err(|e| e.to_string())?;

        if last {
            writer.flush().map_err(|e| e.to_string())?;
            return Ok(());
        }

        counter = counter
            .checked_add(1)
            .ok_or_else(|| "Stream counter overflow".to_string())?;
        current = next;
        current_len = next_len;
    }
}

/// Returns true when the blob uses the chunked format.
pub fn is_streaming_blob(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// Cheaply checks a blob file's magic prefix without reading the whole file.
pub fn is_streaming_file(path: &std::path::Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).is_ok() && &magic == MAGIC
}

/// Decrypts either a chunked blob or a legacy whole-file AES-GCM blob.
pub fn decrypt_any_to_vec(data: &[u8], nonce_hex: &str, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    if is_streaming_blob(data) {
        let mut output = Vec::new();
        decrypt_reader(data, &mut output, key, nonce_hex)?;
        Ok(output)
    } else {
        crate::crypto::decrypt_legacy_bytes(data, nonce_hex, key)
    }
}

fn read_full<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(size: usize) {
        let data: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        let key = [0x33u8; 32];
        let mut blob = Vec::new();

        let mut encryptor = StreamEncryptor::new(&mut blob, &key).unwrap();
        let nonce = encryptor.nonce_hex().to_string();
        for chunk in data.chunks(7777) {
            encryptor.write_chunk(chunk).unwrap();
        }
        encryptor.finish().unwrap();

        assert!(is_streaming_blob(&blob));
        let mut output = Vec::new();
        decrypt_reader(&blob[..], &mut output, &key, &nonce).unwrap();
        assert_eq!(output, data);
    }

    #[test]
    fn test_stream_roundtrip_sizes() {
        for size in [
            1,
            17,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            CHUNK_SIZE * 2 + 5,
        ] {
            roundtrip(size);
        }
    }

    #[test]
    fn test_legacy_blob_still_decrypts() {
        let key = [0x44u8; 32];
        let data = b"legacy payload";
        let (blob, nonce) = crate::crypto::encrypt_bytes(data, &key).unwrap();
        let output = decrypt_any_to_vec(&blob, &nonce, &key).unwrap();
        assert_eq!(output, data);
    }

    #[test]
    fn test_tampered_stream_rejected() {
        let key = [0x55u8; 32];
        let mut blob = Vec::new();
        let mut encryptor = StreamEncryptor::new(&mut blob, &key).unwrap();
        let nonce = encryptor.nonce_hex().to_string();
        encryptor.write_chunk(b"secret").unwrap();
        encryptor.finish().unwrap();

        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        let mut output = Vec::new();
        assert!(decrypt_reader(&blob[..], &mut output, &key, &nonce).is_err());
    }
}
