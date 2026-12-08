use std::sync::OnceLock;
use tokio::sync::broadcast;

fn sender() -> &'static broadcast::Sender<()> {
    static SENDER: OnceLock<broadcast::Sender<()>> = OnceLock::new();
    SENDER.get_or_init(|| broadcast::channel(128).0)
}

/// Notifies all connected SSE clients that server-side state changed.
pub fn notify() {
    let _ = sender().send(());
}

/// Subscribes to server-side state changes for the SSE endpoint.
pub fn subscribe() -> broadcast::Receiver<()> {
    sender().subscribe()
}
