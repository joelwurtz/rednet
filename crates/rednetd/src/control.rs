//! Local control channel: one JSON request per line, one JSON reply per
//! line. A Unix socket (mode 0600) on Unix, a per-user named pipe on Windows.

use std::path::Path;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::daemon::{Daemon, Request};

/// Name of the control pipe on Windows.
#[must_use]
pub fn pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_owned());
    format!(r"\\.\pipe\rednetd-{user}")
}

async fn serve_connection(daemon: Daemon, stream: impl AsyncRead + AsyncWrite + Unpin) {
    let (read, mut write) = tokio::io::split(stream);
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
}

/// Serves requests until the process stops.
///
/// # Errors
///
/// Fails if the socket cannot be created.
#[cfg(unix)]
pub async fn serve(daemon: Daemon, socket: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let _ = std::fs::remove_file(socket);
    let listener = tokio::net::UnixListener::bind(socket)?;
    // Only the owner may drive the daemon.
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(serve_connection(daemon.clone(), stream));
    }
}

/// Serves requests until the process stops.
///
/// # Errors
///
/// Fails if the pipe cannot be created.
#[cfg(windows)]
pub async fn serve(daemon: Daemon, _socket: &Path) -> anyhow::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let name = pipe_name();
    // The default security descriptor of a named pipe grants access to its
    // creator (and administrators) only.
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)?;
    loop {
        server.connect().await?;
        let connected = server;
        server = ServerOptions::new().create(&name)?;
        tokio::spawn(serve_connection(daemon.clone(), connected));
    }
}

/// Serves requests on the service pipe, open to SYSTEM, administrators and
/// the service's owner only.
///
/// # Errors
///
/// Fails if the pipe cannot be created.
#[cfg(windows)]
pub async fn serve_service(daemon: Daemon, owner_sid: &str) -> anyhow::Result<()> {
    let security = rednet_winsvc::pipe_security(owner_sid)?;
    let mut server = rednet_winsvc::create_pipe(true, security)?;
    loop {
        server.connect().await?;
        let connected = server;
        server = rednet_winsvc::create_pipe(false, security)?;
        tokio::spawn(serve_connection(daemon.clone(), connected));
    }
}
