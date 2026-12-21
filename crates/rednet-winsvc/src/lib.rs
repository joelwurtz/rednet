//! rednetd as a Windows service (`docs/design.md` §11.1).
//!
//! The service holds the node: it keeps serving the registry while nobody
//! is logged in. Its control pipe is restricted to the system, the
//! administrators and the user who installed it; that user's session agent
//! (the desktop app, the virtual disk) drives it through the pipe.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Name of the service.
pub const SERVICE_NAME: &str = "rednet";
/// Control pipe of the service.
pub const PIPE_NAME: &str = r"\\.\pipe\rednetd";

/// Data directory of the service (`%ProgramData%\rednet`).
#[must_use]
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| OsString::from(r"C:\ProgramData"));
    PathBuf::from(base).join("rednet")
}

/// String SID of the user running this process.
///
/// # Errors
///
/// Fails if the process token cannot be read.
pub fn current_user_sid() -> windows::core::Result<String> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle of the current process is always valid.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)? };
    let mut needed = 0u32;
    // SAFETY: the first call only queries the size.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` has the size Windows asked for.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )?
    };
    // SAFETY: the buffer holds a TOKEN_USER now.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text = windows::core::PWSTR::null();
    // SAFETY: the SID pointer is valid while `buffer` lives.
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text)? };
    // SAFETY: NUL-terminated string allocated by Windows.
    let sid = unsafe { text.to_string() }.unwrap_or_default();
    // SAFETY: allocated with LocalAlloc by ConvertSidToStringSidW.
    unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    // SAFETY: handle opened above, closed once.
    let _ = unsafe { windows::Win32::Foundation::CloseHandle(token) };
    Ok(sid)
}

/// Security attributes of the control pipe, valid for the process lifetime.
#[derive(Clone, Copy)]
pub struct PipeSecurity(&'static SECURITY_ATTRIBUTES);

// SAFETY: the attributes and the descriptor they point to are leaked,
// never mutated after creation, and only read by CreateNamedPipe.
unsafe impl Send for PipeSecurity {}
// SAFETY: as above, shared read-only access is sound.
unsafe impl Sync for PipeSecurity {}

/// Security attributes letting only SYSTEM, administrators and `owner_sid`
/// open the pipe. Valid for the life of the process.
///
/// # Errors
///
/// Fails if the SID is malformed.
pub fn pipe_security(owner_sid: &str) -> windows::core::Result<PipeSecurity> {
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: NUL-terminated SDDL; Windows allocates the descriptor, kept
    // alive for the whole process (leaked on purpose).
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
    }
    let attributes = Box::leak(Box::new(SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    }));
    Ok(PipeSecurity(attributes))
}

/// Creates a pipe instance restricted by `security`.
///
/// # Errors
///
/// Fails if the pipe cannot be created.
pub fn create_pipe(
    first: bool,
    security: PipeSecurity,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    options.first_pipe_instance(first);
    // SAFETY: `security` points to valid, process-lifetime attributes.
    unsafe {
        options.create_with_security_attributes_raw(
            PIPE_NAME,
            (&raw const *security.0).cast_mut().cast(),
        )
    }
}

/// File recording which user owns the service (may drive it).
fn owner_file() -> PathBuf {
    data_dir().join("owner")
}

/// SID of the user allowed to drive the service.
#[must_use]
pub fn owner_sid() -> Option<String> {
    std::fs::read_to_string(owner_file())
        .ok()
        .map(|s| s.trim().to_owned())
}

/// Installs and starts the service; the current user becomes its owner.
/// Must run elevated (the installer does).
///
/// # Errors
///
/// Fails without administrator rights.
pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir())?;
    std::fs::write(owner_file(), current_user_sid()?)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("rednet"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![OsString::from("service"), OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    // An update finds the service already there: refresh it instead.
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(existing) => {
            existing.change_config(&info)?;
            existing
        }
        Err(_) => manager.create_service(&info, access)?,
    };
    service.set_description(
        "Stores encrypted fragments for your rednet registry and keeps your files available.",
    )?;
    if service.query_status()?.current_state == ServiceState::Stopped {
        service.start::<&str>(&[])?;
    }
    Ok(())
}

/// Stops and removes the service (data is kept).
///
/// # Errors
///
/// Fails without administrator rights.
pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    )?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        std::thread::sleep(Duration::from_secs(2));
    }
    service.delete()?;
    Ok(())
}

/// What the service runs: a future resolving when the daemon stops, given
/// a signal resolved when Windows asks the service to stop.
pub type Body = Box<
    dyn FnOnce(
            tokio::sync::oneshot::Receiver<()>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send,
>;

static BODY: std::sync::Mutex<Option<Body>> = std::sync::Mutex::new(None);

windows_service::define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    let Some(body) = BODY.lock().ok().and_then(|mut b| b.take()) else {
        return;
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let stop_tx = std::sync::Mutex::new(Some(stop_tx));
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().ok().and_then(|mut t| t.take()) {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else {
        return;
    };
    let report = |state, accept| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    );
    if let Ok(runtime) = tokio::runtime::Runtime::new() {
        runtime.block_on(body(stop_rx));
    }
    report(ServiceState::Stopped, ServiceControlAccept::empty());
}

/// Hands control to the Windows service manager (called as
/// `rednetd service run` by the SCM).
///
/// # Errors
///
/// Fails if not started by the service manager.
pub fn run(body: Body) -> Result<(), windows_service::Error> {
    if let Ok(mut slot) = BODY.lock() {
        *slot = Some(body);
    }
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}
