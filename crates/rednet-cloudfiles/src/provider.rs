//! Win32 Cloud Files layer (`docs/design.md` §7.4).
//!
//! The sync root is registered with on-demand ("progressive") hydration:
//! Explorer shows every file as a placeholder, and the content is fetched
//! from rednet when a program reads it. A background loop reconciles the
//! remote tree with the local folder every few seconds ([`crate::plan`]).

#![allow(unsafe_code)] // Cloud Files is a C API: every call is `unsafe`.

use std::ffi::c_void;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use rednet_fs::Tree;
use tokio::runtime::Handle;
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, NTSTATUS, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
};
use windows::Win32::Storage::CloudFilters::*;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FileAttributeTagInfo, GetFileInformationByHandleEx, OPEN_EXISTING,
};
use windows::core::{GUID, PCWSTR};

use crate::plan::{Action, Kind, Local, PinAction, Remote, pins, plan, remembered};

/// Identifies rednet as a sync provider.
const PROVIDER_ID: GUID = GUID::from_u128(0x6f7e_9c3a_1d24_4e8b_9b0e_5a1c_2d3e_4f50);
/// Largest transfer per `CfExecute` call (Windows requires 4 KiB alignment
/// except at end of file).
const TRANSFER_CHUNK: u64 = 1 << 20;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn unix_ms_to_filetime(ms: u64) -> i64 {
    // FILETIME counts 100 ns intervals since 1601-01-01.
    i64::try_from(ms)
        .unwrap_or(0)
        .saturating_mul(10_000)
        .saturating_add(116_444_736_000_000_000)
}

/// State shared with the Cloud Files callbacks.
struct Context<T: Tree + 'static> {
    fs: Arc<T>,
    runtime: Handle,
    root: PathBuf,
    /// rednet's offline paths at the previous pass (see [`pins`]).
    offline_before: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

/// Explorer's "Always keep on this device" and "Free up space".
const FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;
const FILE_ATTRIBUTE_UNPINNED: u32 = 0x0010_0000;

/// A connected sync root; disconnects when dropped.
pub struct CloudMount {
    connection: CF_CONNECTION_KEY,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for CloudMount {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // SAFETY: the key comes from a successful CfConnectSyncRoot and is
        // disconnected exactly once.
        let _ = unsafe { CfDisconnectSyncRoot(self.connection) };
    }
}

fn relative_path_of<T: Tree>(ctx: &Context<T>, info: &CF_CALLBACK_INFO) -> Option<String> {
    // The current path (the placeholder may have been renamed since it was
    // created, so its identity can be stale).
    if !info.NormalizedPath.is_null() {
        // SAFETY: Windows passes a NUL-terminated volume-relative path,
        // valid for the duration of the callback.
        let normalized = unsafe { info.NormalizedPath.to_string() }.ok()?;
        if let Some(path) = tree_path(&ctx.root, &normalized) {
            return Some(path);
        }
    }
    // Fallback: the identity we attached when creating the placeholder.
    if info.FileIdentity.is_null() || info.FileIdentityLength == 0 {
        return None;
    }
    // SAFETY: Windows hands back the identity blob we registered, valid for
    // the duration of the callback, of the given length.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            info.FileIdentity.cast::<u8>(),
            info.FileIdentityLength as usize,
        )
    };
    String::from_utf8(bytes.to_vec()).ok()
}

fn execute(info: &CF_CALLBACK_INFO, kind: CF_OPERATION_TYPE, mut params: CF_OPERATION_PARAMETERS) {
    let op = CF_OPERATION_INFO {
        StructSize: u32::try_from(size_of::<CF_OPERATION_INFO>()).unwrap_or(0),
        Type: kind,
        ConnectionKey: info.ConnectionKey,
        TransferKey: info.TransferKey,
        RequestKey: info.RequestKey,
        ..Default::default()
    };
    params.ParamSize = u32::try_from(size_of::<CF_OPERATION_PARAMETERS>()).unwrap_or(0);
    // SAFETY: both structures are fully initialised and live across the call.
    if let Err(e) = unsafe { CfExecute(&op, &mut params) } {
        tracing::warn!(error = %e, "CfExecute failed");
    }
}

fn transfer(info: &CF_CALLBACK_INFO, offset: i64, data: &[u8], status: NTSTATUS) {
    let mut params = CF_OPERATION_PARAMETERS::default();
    params.Anonymous.TransferData = CF_OPERATION_PARAMETERS_0_0 {
        Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
        CompletionStatus: status,
        Buffer: data.as_ptr().cast::<c_void>(),
        Offset: offset,
        Length: i64::try_from(data.len()).unwrap_or(0),
    };
    execute(info, CF_OPERATION_TYPE_TRANSFER_DATA, params);
}

/// Fails the rest of a fetch request (`offset..end`).
fn fail(info: &CF_CALLBACK_INFO, offset: u64, end: u64) {
    let mut params = CF_OPERATION_PARAMETERS::default();
    params.Anonymous.TransferData = CF_OPERATION_PARAMETERS_0_0 {
        Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
        CompletionStatus: STATUS_UNSUCCESSFUL,
        Buffer: core::ptr::null(),
        Offset: i64::try_from(offset).unwrap_or(0),
        Length: i64::try_from(end.saturating_sub(offset)).unwrap_or(0),
    };
    execute(info, CF_OPERATION_TYPE_TRANSFER_DATA, params);
}

/// A program reads a placeholder: fetch the requested range from rednet.
unsafe extern "system" fn on_fetch_data<T: Tree + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    // SAFETY: Windows passes valid pointers for the duration of the callback;
    // the context is the `Context` leaked by `mount`, alive until unmount.
    let (info, params, ctx) = unsafe {
        (
            &*info,
            &*params,
            &*info.as_ref().map_or(core::ptr::null(), |i| {
                i.CallbackContext.cast::<Context<T>>()
            }),
        )
    };
    // SAFETY: this callback is registered for FETCH_DATA only.
    let fetch = unsafe { params.Anonymous.FetchData };
    let start = u64::try_from(fetch.RequiredFileOffset).unwrap_or(0);
    let end = start + u64::try_from(fetch.RequiredLength).unwrap_or(0);
    let Some(path) = relative_path_of(ctx, info) else {
        fail(info, start, end);
        return;
    };
    let mut offset = start;
    while offset < end {
        let len = TRANSFER_CHUNK.min(end - offset);
        match ctx.runtime.block_on(ctx.fs.read_at(&path, offset, len)) {
            Ok(bytes) if !bytes.is_empty() => {
                transfer(
                    info,
                    i64::try_from(offset).unwrap_or(0),
                    &bytes,
                    STATUS_SUCCESS,
                );
                offset += bytes.len() as u64;
                // Windows rounds requests up to 4 KiB: a short read is the
                // end of the file, and the request is fully served.
                if (bytes.len() as u64) < len {
                    return;
                }
            }
            // Asked beyond the end of the file: nothing more to send.
            Ok(_) if offset > start => return,
            other => {
                if let Err(e) = other {
                    tracing::warn!(path, error = %e, "cannot fetch file content");
                }
                fail(info, offset, end);
                return;
            }
        }
    }
}

/// A placeholder is being deleted locally: delete it in rednet too.
unsafe extern "system" fn on_delete<T: Tree + 'static>(
    info: *const CF_CALLBACK_INFO,
    _params: *const CF_CALLBACK_PARAMETERS,
) {
    // SAFETY: as in `on_fetch_data`.
    let (info, ctx) = unsafe { (&*info, &*(*info).CallbackContext.cast::<Context<T>>()) };
    let status = match relative_path_of(ctx, info) {
        Some(path) => match ctx.runtime.block_on(ctx.fs.remove(&path)) {
            Ok(()) | Err(rednet_fs::FsError::NotFound) => STATUS_SUCCESS,
            Err(_) => STATUS_UNSUCCESSFUL,
        },
        None => STATUS_SUCCESS,
    };
    let mut params = CF_OPERATION_PARAMETERS::default();
    params.Anonymous.AckDelete = CF_OPERATION_PARAMETERS_0_7 {
        Flags: CF_OPERATION_ACK_DELETE_FLAG_NONE,
        CompletionStatus: status,
    };
    execute(info, CF_OPERATION_TYPE_ACK_DELETE, params);
}

/// A placeholder is being renamed or moved locally: do the same in rednet.
unsafe extern "system" fn on_rename<T: Tree + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    // SAFETY: as in `on_fetch_data`; this callback is registered for RENAME.
    let (info, params, ctx) = unsafe {
        (
            &*info,
            &*params,
            &*(*info).CallbackContext.cast::<Context<T>>(),
        )
    };
    // SAFETY: registered for NOTIFY_RENAME, so the union holds `Rename`.
    let target = unsafe { params.Anonymous.Rename.TargetPath };
    // SAFETY: Windows passes a NUL-terminated volume-relative path.
    let target = unsafe { target.to_string() }.unwrap_or_default();
    let status = match (relative_path_of(ctx, info), tree_path(&ctx.root, &target)) {
        (Some(from), Some(to)) => match ctx.runtime.block_on(ctx.fs.rename(&from, &to)) {
            // Not uploaded yet: the next pass uploads it under its new name.
            Ok(()) | Err(rednet_fs::FsError::NotFound) => STATUS_SUCCESS,
            Err(_) => STATUS_UNSUCCESSFUL,
        },
        // Moved out of the sync root: treat as a deletion.
        (Some(from), None) => match ctx.runtime.block_on(ctx.fs.remove(&from)) {
            Ok(()) => STATUS_SUCCESS,
            Err(_) => STATUS_UNSUCCESSFUL,
        },
        _ => STATUS_SUCCESS,
    };
    let mut ack = CF_OPERATION_PARAMETERS::default();
    ack.Anonymous.AckRename = CF_OPERATION_PARAMETERS_0_6 {
        Flags: CF_OPERATION_ACK_RENAME_FLAG_NONE,
        CompletionStatus: status,
    };
    execute(info, CF_OPERATION_TYPE_ACK_RENAME, ack);
}

/// Tree path of a volume-relative Windows path inside the sync root.
fn tree_path(root: &Path, volume_relative: &str) -> Option<String> {
    let root = root.to_string_lossy().replace('/', "\\");
    let root = root
        .split_once(':')
        .map_or(root.as_str(), |(_, rest)| rest)
        .trim_end_matches('\\')
        .to_owned();
    // Windows paths are case-insensitive.
    let head = volume_relative.get(..root.len())?;
    if !head.eq_ignore_ascii_case(&root) {
        return None;
    }
    let rest = volume_relative.get(root.len()..)?;
    if !(rest.is_empty() || rest.starts_with('\\')) {
        return None; // a sibling folder sharing the prefix
    }
    Some(rest.trim_start_matches('\\').replace('\\', "/"))
}

fn open(path: &Path, write: bool) -> windows::core::Result<HANDLE> {
    let name = wide(path.as_os_str());
    let access = if write {
        FILE_WRITE_ATTRIBUTES.0 | FILE_READ_ATTRIBUTES.0
    } else {
        FILE_READ_ATTRIBUTES.0
    };
    // SAFETY: `name` is NUL-terminated and outlives the call.
    unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
}

struct Closing(HANDLE);

impl Drop for Closing {
    fn drop(&mut self) {
        // SAFETY: the handle comes from CreateFileW and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Placeholder state of a local file: (is a placeholder, is in sync,
/// Explorer's pin choice).
fn placeholder_state(path: &Path) -> (bool, bool, Option<bool>) {
    let Ok(handle) = open(path, false) else {
        return (false, false, None);
    };
    let handle = Closing(handle);
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: `tag` is a properly sized output buffer for this class.
    let got = unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileAttributeTagInfo,
            (&raw mut tag).cast(),
            u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(0),
        )
    };
    if got.is_err() {
        return (false, false, None);
    }
    let pinned = if tag.FileAttributes & FILE_ATTRIBUTE_PINNED != 0 {
        Some(true)
    } else if tag.FileAttributes & FILE_ATTRIBUTE_UNPINNED != 0 {
        Some(false)
    } else {
        None
    };
    // SAFETY: pure function of its arguments.
    let state =
        unsafe { CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes, tag.ReparseTag) };
    (
        state.0 & CF_PLACEHOLDER_STATE_PLACEHOLDER.0 != 0,
        state.0 & CF_PLACEHOLDER_STATE_IN_SYNC.0 != 0,
        pinned,
    )
}

/// Shows rednet's offline choice in Explorer (recursively for folders).
fn set_pin(root: &Path, path: &str, pinned: bool) -> windows::core::Result<()> {
    let local = root.join(path.replace('/', "\\"));
    let flags = if local.is_dir() {
        CF_SET_PIN_FLAG_RECURSE
    } else {
        CF_SET_PIN_FLAG_NONE
    };
    let state = if pinned {
        CF_PIN_STATE_PINNED
    } else {
        CF_PIN_STATE_UNSPECIFIED
    };
    let handle = Closing(open(&local, true)?);
    // SAFETY: the handle is open for the call; no overlapped I/O.
    unsafe { CfSetPinState(handle.0, state, flags, None) }
}

fn metadata(remote: &Remote) -> CF_FS_METADATA {
    let time = unix_ms_to_filetime(remote.mtime);
    let attributes = match remote.kind {
        Kind::Dir => FILE_ATTRIBUTE_DIRECTORY.0,
        Kind::File => FILE_ATTRIBUTE_NORMAL.0,
    };
    CF_FS_METADATA {
        BasicInfo: FILE_BASIC_INFO {
            CreationTime: time,
            LastAccessTime: time,
            LastWriteTime: time,
            ChangeTime: time,
            FileAttributes: attributes,
        },
        FileSize: if remote.kind == Kind::File {
            i64::try_from(remote.size).unwrap_or(0)
        } else {
            0
        },
    }
}

fn create_placeholder(root: &Path, remote: &Remote) -> windows::core::Result<()> {
    let (parent, name) = remote.path.rsplit_once('/').unwrap_or(("", &remote.path));
    let base = wide(root.join(parent.replace('/', "\\")).as_os_str());
    let name = wide(std::ffi::OsStr::new(name));
    let identity = remote.path.as_bytes();
    let mut flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
    if remote.kind == Kind::Dir {
        // Directories are populated by us, not on demand.
        flags |= CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION;
    }
    let mut info = [CF_PLACEHOLDER_CREATE_INFO {
        RelativeFileName: PCWSTR(name.as_ptr()),
        FsMetadata: metadata(remote),
        FileIdentity: identity.as_ptr().cast(),
        FileIdentityLength: u32::try_from(identity.len()).unwrap_or(0),
        Flags: flags,
        ..Default::default()
    }];
    // SAFETY: every pointer in `info` points to buffers alive across the call.
    unsafe { CfCreatePlaceholders(PCWSTR(base.as_ptr()), &mut info, CF_CREATE_FLAG_NONE, None) }
}

fn update_placeholder(root: &Path, remote: &Remote) -> windows::core::Result<()> {
    let handle = Closing(open(&root.join(remote.path.replace('/', "\\")), true)?);
    let meta = metadata(remote);
    let identity = remote.path.as_bytes();
    // SAFETY: pointers are valid for the call; dehydrating drops stale data.
    unsafe {
        CfUpdatePlaceholder(
            handle.0,
            Some(&meta),
            Some(identity.as_ptr().cast()),
            u32::try_from(identity.len()).unwrap_or(0),
            None,
            CF_UPDATE_FLAG_MARK_IN_SYNC | CF_UPDATE_FLAG_DEHYDRATE,
            None,
            None,
        )
    }
}

/// Updates a placeholder's metadata without dropping its local data.
fn refresh_metadata(root: &Path, remote: &Remote) -> windows::core::Result<()> {
    let handle = Closing(open(&root.join(remote.path.replace('/', "\\")), true)?);
    let meta = metadata(remote);
    // SAFETY: valid handle and metadata for the duration of the call.
    unsafe {
        CfUpdatePlaceholder(
            handle.0,
            Some(&meta),
            None,
            0,
            None,
            CF_UPDATE_FLAG_MARK_IN_SYNC,
            None,
            None,
        )
    }
}

fn mark_in_sync(root: &Path, path: &str, placeholder: bool) -> windows::core::Result<()> {
    let handle = Closing(open(&root.join(path.replace('/', "\\")), true)?);
    let identity = path.as_bytes();
    // SAFETY: valid handle and identity buffer for the duration of the call.
    unsafe {
        if placeholder {
            CfSetInSyncState(
                handle.0,
                CF_IN_SYNC_STATE_IN_SYNC,
                CF_SET_IN_SYNC_FLAG_NONE,
                None,
            )
        } else {
            CfConvertToPlaceholder(
                handle.0,
                Some(identity.as_ptr().cast()),
                u32::try_from(identity.len()).unwrap_or(0),
                CF_CONVERT_FLAG_MARK_IN_SYNC,
                None,
                None,
            )
        }
    }
}

fn local_entries(root: &Path) -> Vec<Local> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(root.join(&relative)) else {
            continue;
        };
        for entry in entries.flatten() {
            let rel = relative.join(entry.file_name());
            let Ok(meta) = entry.metadata() else { continue };
            let path = rel.to_string_lossy().replace('\\', "/");
            let (placeholder, in_sync, pinned) = placeholder_state(&root.join(&rel));
            let kind = if meta.is_dir() { Kind::Dir } else { Kind::File };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
            if kind == Kind::Dir {
                stack.push(rel);
            }
            out.push(Local {
                path,
                kind,
                size: meta.len(),
                mtime,
                placeholder,
                in_sync,
                pinned,
            });
        }
    }
    out
}

async fn remote_entries<T: Tree>(fs: &T) -> Vec<Remote> {
    let mut out = Vec::new();
    let mut stack = vec![String::new()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.read_dir(&format!("/{dir}")).await else {
            continue;
        };
        for entry in entries {
            let path = if dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{dir}/{}", entry.name)
            };
            let kind = match entry.kind {
                rednet_fs::Kind::Dir => Kind::Dir,
                rednet_fs::Kind::File => Kind::File,
            };
            if kind == Kind::Dir {
                stack.push(path.clone());
            }
            out.push(Remote {
                path,
                kind,
                size: entry.size,
                mtime: entry.mtime,
            });
        }
    }
    out
}

fn reconcile<T: Tree>(ctx: &Context<T>) {
    let remote = ctx.runtime.block_on(remote_entries(ctx.fs.as_ref()));
    let local = local_entries(&ctx.root);
    let placeholders: std::collections::BTreeMap<String, bool> = local
        .iter()
        .map(|l| (l.path.clone(), l.placeholder))
        .collect();
    for action in plan(&remote, &local) {
        let result = match &action {
            Action::CreatePlaceholder(r) => {
                create_placeholder(&ctx.root, r).map_err(|e| e.to_string())
            }
            Action::UpdatePlaceholder(r) => {
                update_placeholder(&ctx.root, r).map_err(|e| e.to_string())
            }
            Action::Upload(path) => std::fs::read(ctx.root.join(path.replace('/', "\\")))
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    ctx.runtime
                        .block_on(ctx.fs.write(path, data))
                        .map_err(|e| e.to_string())
                })
                .and_then(|()| {
                    mark_in_sync(
                        &ctx.root,
                        path,
                        placeholders.get(path).copied().unwrap_or(false),
                    )
                    .map_err(|e| e.to_string())
                })
                .and_then(|()| {
                    // Align size and date with the version just stored, so
                    // the next pass does not see a remote change.
                    let stat = ctx
                        .runtime
                        .block_on(ctx.fs.stat(path))
                        .map_err(|e| e.to_string())?;
                    let remote = Remote {
                        path: path.clone(),
                        kind: Kind::File,
                        size: stat.size,
                        mtime: stat.mtime,
                    };
                    refresh_metadata(&ctx.root, &remote).map_err(|e| e.to_string())
                }),
            Action::CreateRemoteDir(path) => ctx
                .runtime
                .block_on(ctx.fs.mkdir(path))
                .or_else(|e| {
                    if e == rednet_fs::FsError::Exists {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .map_err(|e| e.to_string())
                .and_then(|()| mark_in_sync(&ctx.root, path, false).map_err(|e| e.to_string())),
            Action::RemoveLocal(path) => {
                let local = ctx.root.join(path.replace('/', "\\"));
                if local.is_dir() {
                    std::fs::remove_dir(local)
                } else {
                    std::fs::remove_file(local)
                }
                .map_err(|e| e.to_string())
            }
        };
        match result {
            Ok(()) => tracing::info!(?action, "synchronised"),
            Err(e) => tracing::warn!(?action, error = %e, "synchronisation step failed"),
        }
    }
    sync_pins(ctx, &local);
}

/// Aligns Explorer's "Always keep on this device" with rednet's offline
/// paths, in whichever direction changed.
fn sync_pins<T: Tree>(ctx: &Context<T>, local: &[Local]) {
    let Ok(offline) = ctx.runtime.block_on(ctx.fs.offline_paths()) else {
        return;
    };
    let mut now: std::collections::BTreeSet<String> = offline.into_iter().collect();
    let Ok(mut before) = ctx.offline_before.lock() else {
        return;
    };
    for action in pins(local, &now, &before) {
        let result = match &action {
            PinAction::SetOffline(path, offline) => ctx
                .runtime
                .block_on(ctx.fs.keep_offline(path, *offline))
                .map(|()| {
                    if *offline {
                        now.insert(path.clone());
                    } else {
                        now.remove(path);
                    }
                })
                .map_err(|e| e.to_string()),
            PinAction::PinLocal(path, pinned) => {
                set_pin(&ctx.root, path, *pinned).map_err(|e| e.to_string())
            }
        };
        match result {
            Ok(()) => tracing::info!(?action, "offline choice synchronised"),
            Err(e) => tracing::warn!(?action, error = %e, "offline choice not synchronised"),
        }
    }
    *before = remembered(local, &now, &before);
}

/// String SID of the user running this process.
fn current_user_sid() -> windows::core::Result<String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle of the current process is always valid.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)? };
    let token = Closing(token);
    let mut needed = 0u32;
    // SAFETY: first call only queries the required size.
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` has the size Windows asked for.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )?
    };
    // SAFETY: the buffer now holds a TOKEN_USER.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text = windows::core::PWSTR::null();
    // SAFETY: the SID pointer is valid while `buffer` lives.
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text)? };
    // SAFETY: Windows returned a NUL-terminated string we must free.
    let sid = unsafe { text.to_string() }.unwrap_or_default();
    // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc.
    unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    Ok(sid)
}

/// Registers the sync root with the shell so that it shows in Explorer's
/// navigation pane, like OneDrive. Falls back to a plain Cloud Files
/// registration (folder works, no navigation pane entry) if refused.
fn register(root: &Path, root_wide: &[u16]) -> windows::core::Result<()> {
    use windows::Storage::Provider::{
        StorageProviderHardlinkPolicy, StorageProviderHydrationPolicy,
        StorageProviderHydrationPolicyModifier, StorageProviderInSyncPolicy,
        StorageProviderPopulationPolicy, StorageProviderSyncRootInfo,
        StorageProviderSyncRootManager,
    };
    use windows::Storage::StorageFolder;
    use windows::core::HSTRING;

    let shell = (|| -> windows::core::Result<()> {
        let info = StorageProviderSyncRootInfo::new()?;
        info.SetId(&HSTRING::from(format!(
            "rednet!{}!default",
            current_user_sid()?
        )))?;
        let folder =
            StorageFolder::GetFolderFromPathAsync(&HSTRING::from(root.as_os_str()))?.join()?;
        info.SetPath(&folder)?;
        info.SetDisplayNameResource(&HSTRING::from("rednet"))?;
        // Cloud-folder icon from the system image library.
        info.SetIconResource(&HSTRING::from(r"%SystemRoot%\system32\imageres.dll,-1043"))?;
        info.SetHydrationPolicy(StorageProviderHydrationPolicy::Progressive)?;
        info.SetHydrationPolicyModifier(StorageProviderHydrationPolicyModifier::None)?;
        info.SetPopulationPolicy(StorageProviderPopulationPolicy::AlwaysFull)?;
        info.SetInSyncPolicy(StorageProviderInSyncPolicy::Default)?;
        info.SetHardlinkPolicy(StorageProviderHardlinkPolicy::None)?;
        info.SetVersion(&HSTRING::from(env!("CARGO_PKG_VERSION")))?;
        info.SetShowSiblingsAsGroup(false)?;
        info.SetAllowPinning(true)?;
        StorageProviderSyncRootManager::Register(&info)
    })();
    if let Err(e) = &shell {
        tracing::warn!(error = %e, "shell registration refused; registering without a navigation pane entry");
    } else {
        return Ok(());
    }
    let name = wide(std::ffi::OsStr::new("rednet"));
    let version = wide(std::ffi::OsStr::new(env!("CARGO_PKG_VERSION")));
    let identity = b"rednet";
    let registration = CF_SYNC_REGISTRATION {
        StructSize: u32::try_from(size_of::<CF_SYNC_REGISTRATION>()).unwrap_or(0),
        ProviderName: PCWSTR(name.as_ptr()),
        ProviderVersion: PCWSTR(version.as_ptr()),
        SyncRootIdentity: identity.as_ptr().cast(),
        SyncRootIdentityLength: u32::try_from(identity.len()).unwrap_or(0),
        ProviderId: PROVIDER_ID,
        ..Default::default()
    };
    let policies = CF_SYNC_POLICIES {
        StructSize: u32::try_from(size_of::<CF_SYNC_POLICIES>()).unwrap_or(0),
        Hydration: CF_HYDRATION_POLICY {
            Primary: CF_HYDRATION_POLICY_PROGRESSIVE,
            Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE,
        },
        Population: CF_POPULATION_POLICY {
            Primary: CF_POPULATION_POLICY_ALWAYS_FULL,
            Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
        },
        InSync: CF_INSYNC_POLICY_TRACK_ALL,
        HardLink: CF_HARDLINK_POLICY_NONE,
        PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    };
    // SAFETY: all pointers reference buffers alive across the call.
    unsafe {
        CfRegisterSyncRoot(
            PCWSTR(root_wide.as_ptr()),
            &registration,
            &policies,
            CF_REGISTER_FLAG_UPDATE,
        )
    }
}

/// Removes the sync root registration (uninstall).
///
/// # Errors
///
/// Fails if it was not registered.
pub fn unregister(root: &Path) -> windows::core::Result<()> {
    if let Ok(sid) = current_user_sid() {
        let id = windows::core::HSTRING::from(format!("rednet!{sid}!default"));
        let _ = windows::Storage::Provider::StorageProviderSyncRootManager::Unregister(&id);
    }
    let root_wide = wide(root.as_os_str());
    // SAFETY: NUL-terminated path alive across the call.
    unsafe { CfUnregisterSyncRoot(PCWSTR(root_wide.as_ptr())) }
}

/// Registers `root` as a rednet sync root and connects it: rednet files
/// appear in Explorer and are downloaded when opened.
///
/// # Errors
///
/// Fails if the folder cannot be registered or connected.
pub fn mount<T: Tree + 'static>(
    fs: Arc<T>,
    runtime: Handle,
    root: &Path,
) -> windows::core::Result<CloudMount> {
    std::fs::create_dir_all(root)
        .map_err(|e| windows::core::Error::new(windows::core::HRESULT(-1), e.to_string()))?;
    let root_wide = wide(root.as_os_str());
    register(root, &root_wide)?;

    let context = Box::leak(Box::new(Context {
        fs,
        offline_before: std::sync::Mutex::new(std::collections::BTreeSet::new()),
        runtime,
        root: root.to_owned(),
    }));
    let callbacks = [
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_FETCH_DATA,
            Callback: Some(on_fetch_data::<T>),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_DELETE,
            Callback: Some(on_delete::<T>),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_RENAME,
            Callback: Some(on_rename::<T>),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NONE,
            Callback: None,
        },
    ];
    // SAFETY: the callback table is terminated by CF_CALLBACK_TYPE_NONE and
    // the context lives for the rest of the process.
    let connection = unsafe {
        CfConnectSyncRoot(
            PCWSTR(root_wide.as_ptr()),
            callbacks.as_ptr(),
            Some((&raw const *context).cast()),
            CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
        )?
    };
    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let stop = stop.clone();
        let context: &'static Context<T> = context;
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                reconcile(context);
                std::thread::sleep(Duration::from_secs(5));
            }
        })
    };
    let _ = std::ffi::OsString::from_wide(&[]);
    Ok(CloudMount {
        connection,
        stop,
        worker: Some(worker),
    })
}
