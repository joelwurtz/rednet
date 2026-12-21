//! File system requests of the local API.

use anyhow::{Context, anyhow};
use rednet_fs::dir::OpId;
use rednet_fs::{Fs, Kind};
use serde_json::{Value, json};

use crate::backend::DaemonBackend;
use crate::daemon::Request;

/// Runs a file system request.
///
/// # Errors
///
/// Returns the file system or I/O error.
pub async fn handle(fs: &Fs<DaemonBackend>, request: Request) -> anyhow::Result<Value> {
    match request {
        Request::Ls { path } => {
            let entries = fs.read_dir(&path).await?;
            Ok(Value::Array(
                entries
                    .into_iter()
                    .map(|e| {
                        json!({
                            "name": e.name,
                            "kind": if e.kind == Kind::Dir { "dir" } else { "file" },
                            "size": e.size,
                            "mtime": e.mtime,
                        })
                    })
                    .collect(),
            ))
        }
        Request::Stat { path } => {
            let e = fs.stat(&path).await?;
            Ok(json!({
                "name": e.name,
                "kind": if e.kind == Kind::Dir { "dir" } else { "file" },
                "size": e.size,
                "mtime": e.mtime,
            }))
        }
        Request::ReadAt { path, offset, len } => {
            use base64::Engine;
            let data = fs.read_at(&path, offset, len).await?;
            Ok(json!({ "data": base64::engine::general_purpose::STANDARD.encode(data) }))
        }
        Request::WriteBytes { path, data } => {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD.decode(data)?;
            fs.write(&path, &bytes).await?;
            Ok(json!({ "bytes": bytes.len() }))
        }
        Request::Mkdir { path } => {
            fs.mkdir(&path).await?;
            Ok(Value::Null)
        }
        Request::Write { path, source } => {
            let data = tokio::fs::read(&source)
                .await
                .with_context(|| format!("cannot read {source}"))?;
            fs.write(&path, &data).await?;
            Ok(json!({ "bytes": data.len() }))
        }
        Request::Read { path, dest } => {
            let data = fs.read(&path).await?;
            tokio::fs::write(&dest, &data)
                .await
                .with_context(|| format!("cannot write {dest}"))?;
            Ok(json!({ "bytes": data.len() }))
        }
        Request::Rm { path } => {
            fs.remove(&path).await?;
            Ok(Value::Null)
        }
        Request::Mv { from, to } => {
            fs.rename(&from, &to).await?;
            Ok(Value::Null)
        }
        Request::Versions { path } => {
            let versions = fs.versions(&path).await?;
            Ok(Value::Array(
                versions
                    .into_iter()
                    .map(|v| {
                        json!({
                            "version": hex::encode(v.op.0),
                            "time": v.time,
                            "size": v.file.size,
                            "device": hex::encode(&v.device[..4]),
                            "current": v.current,
                        })
                    })
                    .collect(),
            ))
        }
        Request::Restore { path, version } => {
            let bytes: [u8; 16] = hex::decode(version.trim())?
                .try_into()
                .map_err(|_| anyhow!("invalid version identifier"))?;
            fs.restore(&path, OpId(bytes)).await?;
            Ok(Value::Null)
        }
        Request::Offline { path, enabled } => {
            fs.set_offline(&path, enabled).await?;
            Ok(Value::Null)
        }
        Request::CacheSize { bytes } => {
            fs.set_cache_size(bytes);
            Ok(Value::Null)
        }
        other => Err(anyhow!("not a file system request: {other:?}")),
    }
}
