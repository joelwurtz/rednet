//! Local control socket: one JSON request per line, one JSON reply per line.

use std::path::Path;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

use crate::daemon::{Daemon, Request};

/// Serves requests on a Unix socket until the process stops.
///
/// # Errors
///
/// Fails if the socket cannot be created.
pub async fn serve(daemon: Daemon, socket: &Path) -> anyhow::Result<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Only the owner may drive the daemon.
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    }
    loop {
        let (stream, _) = listener.accept().await?;
        let daemon = daemon.clone();
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply = match serde_json::from_str::<Request>(&line) {
                    Ok(request) => match daemon.request(request).await {
                        Ok(value) => json!({ "ok": value }),
                        Err(error) => json!({ "error": error }),
                    },
                    Err(error) => json!({ "error": format!("invalid request: {error}") }),
                };
                let mut bytes = reply.to_string().into_bytes();
                bytes.push(b'\n');
                if write.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
    }
}
