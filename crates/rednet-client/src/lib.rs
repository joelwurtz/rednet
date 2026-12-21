//! Client of the rednet daemon's local control channel: one JSON request
//! per line, one JSON reply per line, over a Unix socket (Unix) or a
//! per-user named pipe (Windows).
//!
//! Used by the desktop app, the command line and the virtual-disk agents,
//! which run in the user's session while the daemon may run as a service.
//! [`Client`] implements [`rednet_fs::Tree`] so that virtual disks work the
//! same on a local or a remote tree.

use std::path::{Path, PathBuf};

use base64::Engine;
use rednet_fs::{FsError, Kind, Stat, Tree};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Client failures.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The daemon is not reachable.
    #[error("cannot reach rednetd: {0}")]
    Unreachable(String),
    /// The daemon answered with an error.
    #[error("{0}")]
    Failed(String),
    /// The reply could not be understood.
    #[error("invalid reply from rednetd")]
    Invalid,
}

/// Where the daemon listens.
#[derive(Debug, Clone)]
pub struct Client {
    /// Unix socket of the daemon (Windows uses named pipes instead).
    #[cfg_attr(windows, allow(dead_code))]
    socket: PathBuf,
}

/// Control pipe of the rednet Windows service.
pub const SERVICE_PIPE: &str = r"\\.\pipe\rednetd";

/// Name of the daemon's control pipe on Windows (daemon run in a session).
#[must_use]
pub fn pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_owned());
    format!(r"\\.\pipe\rednetd-{user}")
}

impl Client {
    /// Client of the daemon whose data directory is `dir` (the socket path
    /// on Unix; ignored on Windows, which uses the per-user pipe).
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            socket: dir.join("rednetd.sock"),
        }
    }

    /// Sends one request; returns the reply's `ok` value.
    ///
    /// # Errors
    ///
    /// Fails if the daemon is unreachable or answers with an error.
    pub async fn request(&self, request: Value) -> Result<Value, ClientError> {
        let mut line = request.to_string().into_bytes();
        line.push(b'\n');
        let reply = self.exchange(&line).await?;
        let reply: Value = serde_json::from_str(&reply).map_err(|_| ClientError::Invalid)?;
        if let Some(error) = reply.get("error") {
            return Err(ClientError::Failed(
                error.as_str().unwrap_or("unknown error").to_owned(),
            ));
        }
        Ok(reply.get("ok").cloned().unwrap_or(Value::Null))
    }

    #[cfg(unix)]
    async fn exchange(&self, line: &[u8]) -> Result<String, ClientError> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|e| ClientError::Unreachable(format!("{}: {e}", self.socket.display())))?;
        roundtrip(stream, line).await
    }

    #[cfg(windows)]
    async fn exchange(&self, line: &[u8]) -> Result<String, ClientError> {
        // The service's pipe first, then a daemon run in this session.
        let mut last = String::new();
        for name in [SERVICE_PIPE.to_owned(), pipe_name()] {
            loop {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(&name) {
                    Ok(pipe) => return roundtrip(pipe, line).await,
                    // All instances busy: the daemon creates a new one right away.
                    Err(e) if e.raw_os_error() == Some(231) => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await
                    }
                    Err(e) => {
                        last = format!("{name}: {e}");
                        break;
                    }
                }
            }
        }
        Err(ClientError::Unreachable(last))
    }
}

async fn roundtrip(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    line: &[u8],
) -> Result<String, ClientError> {
    let (read, mut write) = tokio::io::split(stream);
    write
        .write_all(line)
        .await
        .map_err(|e| ClientError::Unreachable(e.to_string()))?;
    let mut reply = String::new();
    BufReader::new(read)
        .read_line(&mut reply)
        .await
        .map_err(|e| ClientError::Unreachable(e.to_string()))?;
    Ok(reply)
}

/// Maps a daemon error message back to the file system error it came from.
fn fs_error(error: ClientError) -> FsError {
    let message = match error {
        ClientError::Failed(message) => message,
        other => return FsError::Backend(other.to_string()),
    };
    let known = [
        FsError::NotFound,
        FsError::NotADirectory,
        FsError::IsADirectory,
        FsError::ReadOnly,
        FsError::Exists,
        FsError::NotEmpty,
        FsError::InvalidName,
        FsError::Denied,
        FsError::Full,
        FsError::Corrupted,
    ];
    known
        .into_iter()
        .find(|e| message.contains(&e.to_string()))
        .unwrap_or(FsError::Backend(message))
}

fn stat_of(value: &Value) -> Stat {
    Stat {
        name: value["name"].as_str().unwrap_or_default().to_owned(),
        kind: if value["kind"] == "dir" {
            Kind::Dir
        } else {
            Kind::File
        },
        size: value["size"].as_u64().unwrap_or(0),
        mtime: value["mtime"].as_u64().unwrap_or(0),
    }
}

impl Tree for Client {
    async fn offline_paths(&self) -> Result<Vec<String>, FsError> {
        let status = self
            .request(json!({ "cmd": "status" }))
            .await
            .map_err(fs_error)?;
        Ok(status["offline"]
            .as_array()
            .map(|paths| {
                paths
                    .iter()
                    .filter_map(|p| p.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn keep_offline(&self, path: &str, offline: bool) -> Result<(), FsError> {
        self.request(json!({ "cmd": "offline", "path": path, "enabled": offline }))
            .await
            .map(|_| ())
            .map_err(fs_error)
    }

    async fn stat(&self, path: &str) -> Result<Stat, FsError> {
        self.request(json!({ "cmd": "stat", "path": path }))
            .await
            .map(|v| stat_of(&v))
            .map_err(fs_error)
    }

    async fn read_dir(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        let entries = self
            .request(json!({ "cmd": "ls", "path": path }))
            .await
            .map_err(fs_error)?;
        Ok(entries
            .as_array()
            .map(|a| a.iter().map(stat_of).collect())
            .unwrap_or_default())
    }

    async fn read_at(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, FsError> {
        let reply = self
            .request(json!({ "cmd": "read_at", "path": path, "offset": offset, "len": len }))
            .await
            .map_err(fs_error)?;
        base64::engine::general_purpose::STANDARD
            .decode(reply["data"].as_str().unwrap_or_default())
            .map_err(|_| FsError::Corrupted)
    }

    async fn write(&self, path: &str, data: Vec<u8>) -> Result<(), FsError> {
        let data = base64::engine::general_purpose::STANDARD.encode(data);
        self.request(json!({ "cmd": "write_bytes", "path": path, "data": data }))
            .await
            .map(|_| ())
            .map_err(fs_error)
    }

    async fn mkdir(&self, path: &str) -> Result<(), FsError> {
        self.request(json!({ "cmd": "mkdir", "path": path }))
            .await
            .map(|_| ())
            .map_err(fs_error)
    }

    async fn remove(&self, path: &str) -> Result<(), FsError> {
        self.request(json!({ "cmd": "rm", "path": path }))
            .await
            .map(|_| ())
            .map_err(fs_error)
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        self.request(json!({ "cmd": "mv", "from": from, "to": to }))
            .await
            .map(|_| ())
            .map_err(fs_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_errors_map_back_to_file_system_errors() {
        assert_eq!(
            fs_error(ClientError::Failed("no such file or directory".into())),
            FsError::NotFound
        );
        assert_eq!(
            fs_error(ClientError::Failed("permission denied".into())),
            FsError::Denied
        );
        assert!(matches!(
            fs_error(ClientError::Failed("other".into())),
            FsError::Backend(_)
        ));
    }
}
