use crate::stream_crypto;
use axum::body::Bytes;
use futures_util::Stream;
use std::{
    io::{self, Write},
    path::PathBuf,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::mpsc;

/// A response-body stream fed by a blocking decryption task.
pub struct ChannelStream {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
}

impl Stream for ChannelStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct ChannelWriter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub enum BlobBody {
    Stream(ChannelStream),
    Bytes(Vec<u8>),
}

impl BlobBody {
    pub fn into_body(self) -> axum::body::Body {
        match self {
            BlobBody::Stream(stream) => axum::body::Body::from_stream(stream),
            BlobBody::Bytes(bytes) => axum::body::Body::from(bytes),
        }
    }
}

/// Opens a blob as either a streaming body (chunked format) or an in-memory
/// body (legacy whole-file format).
pub fn read_blob_body(
    path: PathBuf,
    nonce_hex: String,
    key: [u8; 32],
) -> Result<BlobBody, String> {
    if !path.is_file() {
        return Err("Encrypted blob missing".to_string());
    }
    if stream_crypto::is_streaming_file(&path) {
        Ok(BlobBody::Stream(decrypt_file_stream(path, nonce_hex, key)))
    } else {
        let ciphertext = std::fs::read(&path).map_err(|e| e.to_string())?;
        let plaintext = crate::crypto::decrypt_bytes(&ciphertext, &nonce_hex, &key)?;
        Ok(BlobBody::Bytes(plaintext))
    }
}

/// Decrypts a chunked blob file as it is consumed, with backpressure so only a
/// few plaintext chunks are buffered at a time.
pub fn decrypt_file_stream(path: PathBuf, nonce_hex: String, key: [u8; 32]) -> ChannelStream {
    let (tx, rx) = mpsc::channel(4);

    tokio::task::spawn_blocking(move || {
        let result = (|| -> Result<(), String> {
            let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
            let mut writer = ChannelWriter { tx: tx.clone() };
            stream_crypto::decrypt_reader(file, &mut writer, &key, &nonce_hex)
        })();

        if let Err(message) = result {
            let _ = tx.blocking_send(Err(io::Error::new(io::ErrorKind::InvalidData, message)));
        }
    });

    ChannelStream { rx }
}
