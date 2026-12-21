//! rednet desktop app: sets up a registry, shows the node's state, changes
//! settings and keeps the virtual disk mounted. It runs in the user's
//! session and drives the daemon (or Windows service) through its control
//! channel (`docs/design.md` §11.1).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager, State, WindowEvent};

/// Page asked on the command line (`--open <page> <path>`), e.g. by
/// Explorer's context menu: shown once the window is ready.
#[derive(Debug, Clone, Serialize)]
struct OpenPage {
    page: String,
    /// Tree path, when the page is about a file or folder.
    path: Option<String>,
}

fn open_page_of(args: &[String], mountpoint: Option<&str>) -> Option<OpenPage> {
    let at = args.iter().position(|a| a == "--open")?;
    let page = args.get(at + 1)?.clone();
    let path = args
        .get(at + 2)
        .map(|local| tree_path(local, mountpoint).unwrap_or_else(|| local.clone()));
    Some(OpenPage { page, path })
}

/// Tree path of a local path inside the mounted disk.
fn tree_path(local: &str, mountpoint: Option<&str>) -> Option<String> {
    let root = std::path::Path::new(mountpoint?);
    let relative = std::path::Path::new(local).strip_prefix(root).ok()?;
    let parts: Vec<String> = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(format!("/{}", parts.join("/")))
}

/// Settings of the app itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AppSettings {
    /// Where the virtual disk is mounted (remounted at start).
    mountpoint: Option<String>,
}

struct App {
    client: rednet_client::Client,
    /// Page asked when the app was launched.
    launch_page: Mutex<Option<OpenPage>>,
    settings_file: PathBuf,
    settings: Mutex<AppSettings>,
    /// Runtime serving the Windows virtual disk callbacks.
    #[cfg(windows)]
    runtime: tokio::runtime::Runtime,
    #[cfg(windows)]
    mounted: Mutex<Option<rednet_cloudfiles::CloudMount>>,
}

fn daemon_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("REDNET_DIR") {
        return PathBuf::from(dir);
    }
    let home = PathBuf::from(
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .unwrap_or_default(),
    );
    if cfg!(target_os = "macos") {
        // Shared with the sandboxed File Provider extension.
        return home.join("Library/Group Containers/group.org.rednet/rednet");
    }
    home.join(".rednet")
}

/// The daemon binary shipped next to the app (Tauri sidecar).
fn sidecar(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
    dir.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    })
}

/// Starts the daemon if it does not answer: the systemd user service on
/// Linux, the bundled binary otherwise. On Windows the installer runs it as
/// a service.
fn ensure_daemon(client: &rednet_client::Client) {
    let reachable = |client: &rednet_client::Client| {
        let client = client.clone();
        tauri::async_runtime::block_on(async move {
            client.request(json!({ "cmd": "status" })).await.is_ok()
        })
    };
    if cfg!(windows) || reachable(client) {
        return;
    }
    if cfg!(target_os = "linux") {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "enable", "--now", "rednetd.service"])
            .status();
        for _ in 0..20 {
            if reachable(client) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    let dir = daemon_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Err(e) = std::process::Command::new(sidecar("rednetd"))
        .arg("--dir")
        .arg(&dir)
        .spawn()
    {
        eprintln!("cannot start rednetd: {e}");
    }
}

#[cfg(target_os = "macos")]
mod file_provider {
    //! Registers the rednet File Provider domain, so that the extension
    //! shipped in the app shows the tree in Finder.
    #![allow(unsafe_code)]

    use block2::RcBlock;
    use objc2::AllocAnyThread;
    use objc2::rc::Retained;
    use objc2_file_provider::{
        NSFileProviderDomain, NSFileProviderErrorCode, NSFileProviderErrorDomain,
        NSFileProviderManager, NSFileProviderWorkingSetContainerItemIdentifier,
    };
    use objc2_foundation::{NSError, NSString};

    /// How often Finder is told to look for changes made elsewhere.
    const CHANGES_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

    fn domain() -> Retained<NSFileProviderDomain> {
        let identifier = NSString::from_str("rednet");
        let name = NSString::from_str("rednet");
        // SAFETY: plain Objective-C initialiser with valid, retained arguments.
        unsafe {
            NSFileProviderDomain::initWithIdentifier_displayName(
                NSFileProviderDomain::alloc(),
                &identifier,
                &name,
            )
        }
    }

    /// Registers the domain, then keeps Finder up to date with changes made
    /// on other devices (the extension reports them when signalled), and
    /// lets Finder retry what failed while the daemon was unreachable.
    pub fn register(client: rednet_client::Client) {
        let done = RcBlock::new(|error: *mut NSError| {
            if !error.is_null() {
                eprintln!("File Provider domain not registered");
            }
        });
        // SAFETY: plain Objective-C call with a valid domain; the completion
        // block is retained by the framework.
        unsafe { NSFileProviderManager::addDomain_completionHandler(&domain(), &done) };
        std::thread::spawn(move || {
            // Errors from a previous session are resolved as soon as the
            // daemon answers.
            let mut was_down = true;
            loop {
                std::thread::sleep(CHANGES_EVERY);
                let client = client.clone();
                let up = tauri::async_runtime::block_on(async move {
                    client
                        .request(serde_json::json!({ "cmd": "status" }))
                        .await
                        .is_ok()
                });
                if up && was_down {
                    signal_reachable();
                }
                was_down = !up;
                if up {
                    signal_changes();
                }
            }
        });
    }

    fn manager() -> Option<Retained<NSFileProviderManager>> {
        // SAFETY: plain Objective-C call with a valid domain.
        unsafe { NSFileProviderManager::managerForDomain(&domain()) }
    }

    /// Finder holds back items that failed with "server unreachable" until
    /// told the daemon is back.
    fn signal_reachable() {
        let Some(manager) = manager() else { return };
        let done = RcBlock::new(|_: *mut NSError| {});
        // SAFETY: the error domain is a framework constant; the block is
        // retained by the framework.
        unsafe {
            let error = NSError::new(
                NSFileProviderErrorCode::ServerUnreachable.0,
                NSFileProviderErrorDomain,
            );
            manager.signalErrorResolved_completionHandler(&error, &done);
        }
    }

    fn signal_changes() {
        let done = RcBlock::new(|_: *mut NSError| {});
        let Some(manager) = manager() else { return };
        // SAFETY: the working set identifier is a framework constant; the
        // block is retained by the framework.
        unsafe {
            manager.signalEnumeratorForContainerItemIdentifier_completionHandler(
                NSFileProviderWorkingSetContainerItemIdentifier,
                &done,
            );
        }
    }
}

/// Explorer's right-click entries on files and folders of the rednet disk.
#[cfg(windows)]
mod context_menu {
    const VERBS: [(&str, &str); 3] = [
        ("share", "Partager avec rednet…"),
        ("versions", "Versions précédentes (rednet)…"),
        ("history", "Historique (rednet)…"),
    ];

    fn reg(args: &[&str]) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("reg")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }

    /// Adds the entries, shown only under `root`.
    pub fn register(root: &str) {
        let exe = std::env::current_exe().unwrap_or_default();
        let exe = exe.display();
        let applies = format!("System.ItemPathDisplay:~<\"{root}\"");
        for class in ["*", "Directory"] {
            for (verb, label) in VERBS {
                let key = format!("HKCU\\Software\\Classes\\{class}\\shell\\rednet.{verb}");
                let command = format!("\"{exe}\" --open {verb} \"%1\"");
                reg(&["add", &key, "/v", "MUIVerb", "/d", label, "/f"]);
                reg(&["add", &key, "/v", "AppliesTo", "/d", &applies, "/f"]);
                reg(&["add", &key, "/v", "Icon", "/d", &exe.to_string(), "/f"]);
                reg(&[
                    "add",
                    &format!("{key}\\command"),
                    "/ve",
                    "/d",
                    &command,
                    "/f",
                ]);
            }
        }
    }

    /// Removes the entries.
    pub fn unregister() {
        for class in ["*", "Directory"] {
            for (verb, _) in VERBS {
                let key = format!("HKCU\\Software\\Classes\\{class}\\shell\\rednet.{verb}");
                reg(&["delete", &key, "/f"]);
            }
        }
    }
}

/// Name of this computer, suggested for the device name.
fn hostname() -> String {
    if let Some(name) = std::env::var_os("COMPUTERNAME") {
        return name.to_string_lossy().into_owned();
    }
    if cfg!(target_os = "macos")
        && let Ok(out) = std::process::Command::new("scutil")
            .args(["--get", "ComputerName"])
            .output()
    {
        let name = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !name.is_empty() {
            return name;
        }
    }
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

impl App {
    fn save(&self) {
        if let Ok(settings) = self.settings.lock()
            && let Ok(bytes) = serde_json::to_vec_pretty(&*settings)
        {
            let _ = std::fs::write(&self.settings_file, bytes);
        }
    }

    #[cfg(windows)]
    fn mount(&self, path: &str) -> Result<(), String> {
        // Already connected there (e.g. remounted at start): nothing to do.
        let current = self.settings.lock().ok().and_then(|s| s.mountpoint.clone());
        if current.as_deref() == Some(path) && self.mounted.lock().is_ok_and(|m| m.is_some()) {
            return Ok(());
        }
        // Moving the disk: disconnect the old sync root first.
        if let Ok(mut slot) = self.mounted.lock() {
            *slot = None;
        }
        let tree = std::sync::Arc::new(self.client.clone());
        let mount = rednet_cloudfiles::mount(
            tree,
            self.runtime.handle().clone(),
            std::path::Path::new(path),
        )
        .map_err(|e| e.to_string())?;
        if let Ok(mut slot) = self.mounted.lock() {
            *slot = Some(mount);
        }
        context_menu::register(path);
        Ok(())
    }

    #[cfg(not(windows))]
    fn mount(&self, path: &str) -> Result<(), String> {
        // FUSE runs inside the daemon (a user service on Linux).
        let client = self.client.clone();
        let path = path.to_owned();
        tauri::async_runtime::block_on(async move {
            client
                .request(json!({ "cmd": "mount", "mountpoint": path }))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }

    #[cfg(windows)]
    fn unmount(&self) {
        if let Ok(mut slot) = self.mounted.lock() {
            *slot = None;
        }
        context_menu::unregister();
    }

    #[cfg(not(windows))]
    fn unmount(&self) {
        let client = self.client.clone();
        let _ = tauri::async_runtime::block_on(async move {
            client.request(json!({ "cmd": "unmount" })).await
        });
    }
}

/// Forwards a request to the daemon (see `rednetd::Request`).
#[tauri::command]
async fn daemon(app: State<'_, App>, request: Value) -> Result<Value, String> {
    app.client.request(request).await.map_err(|e| e.to_string())
}

/// Copies a local file into the tree.
#[tauri::command]
async fn upload_file(app: State<'_, App>, local: String, remote: String) -> Result<(), String> {
    use rednet_fs::Tree;
    let data = tokio::fs::read(&local).await.map_err(|e| e.to_string())?;
    app.client
        .write(&remote, data)
        .await
        .map_err(|e| e.to_string())
}

/// Copies a file of the tree to a local file.
#[tauri::command]
async fn download_file(app: State<'_, App>, remote: String, local: String) -> Result<(), String> {
    use rednet_fs::Tree;
    use tokio::io::AsyncWriteExt;
    const CHUNK: u64 = 4 << 20;
    let mut out = tokio::fs::File::create(&local)
        .await
        .map_err(|e| e.to_string())?;
    let mut offset = 0;
    loop {
        let data = app
            .client
            .read_at(&remote, offset, CHUNK)
            .await
            .map_err(|e| e.to_string())?;
        out.write_all(&data).await.map_err(|e| e.to_string())?;
        offset += data.len() as u64;
        if (data.len() as u64) < CHUNK {
            break;
        }
    }
    out.flush().await.map_err(|e| e.to_string())
}

/// Facts about this computer for the setup assistant.
#[tauri::command]
fn computer() -> Value {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_default();
    json!({
        "hostname": hostname(),
        "platform": std::env::consts::OS,
        "home": PathBuf::from(home).display().to_string(),
    })
}

/// Page asked at launch, if any (taken once).
#[tauri::command]
fn launch_page(app: State<'_, App>) -> Option<OpenPage> {
    app.launch_page.lock().ok().and_then(|mut p| p.take())
}

/// Mounts the virtual disk and remembers where.
#[tauri::command]
fn mount_drive(app: State<'_, App>, path: String) -> Result<(), String> {
    std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    app.mount(&path)?;
    if let Ok(mut settings) = app.settings.lock() {
        settings.mountpoint = Some(path);
    }
    app.save();
    Ok(())
}

/// Unmounts the virtual disk.
#[tauri::command]
fn unmount_drive(app: State<'_, App>) {
    app.unmount();
    if let Ok(mut settings) = app.settings.lock() {
        settings.mountpoint = None;
    }
    app.save();
}

/// Where the disk is mounted, and the default place to mount it.
#[tauri::command]
fn drive(app: State<'_, App>) -> Value {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_default();
    let default = PathBuf::from(home).join("rednet").display().to_string();
    let mounted = app.settings.lock().ok().and_then(|s| s.mountpoint.clone());
    json!({ "mounted": mounted, "default": default, "platform": std::env::consts::OS })
}

fn main() {
    tauri::Builder::default()
        // A second launch (e.g. from Explorer's context menu) shows the
        // asked page in the running app instead.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            let mountpoint = app
                .try_state::<App>()
                .and_then(|a| a.settings.lock().ok().and_then(|s| s.mountpoint.clone()));
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
            if let Some(page) = open_page_of(&argv, mountpoint.as_deref()) {
                let _ = app.emit("open-page", page);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .invoke_handler(tauri::generate_handler![
            daemon,
            mount_drive,
            unmount_drive,
            drive,
            upload_file,
            download_file,
            computer,
            launch_page
        ])
        .setup(|tauri_app| {
            let config_dir = tauri_app.path().app_config_dir()?;
            std::fs::create_dir_all(&config_dir)?;
            let settings_file = config_dir.join("settings.json");
            let settings: AppSettings = std::fs::read(&settings_file)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let client = rednet_client::Client::new(&daemon_dir());
            ensure_daemon(&client);
            #[cfg(target_os = "macos")]
            file_provider::register(client.clone());
            let args: Vec<String> = std::env::args().collect();
            let app = App {
                launch_page: Mutex::new(open_page_of(&args, settings.mountpoint.as_deref())),
                client,
                settings_file,
                settings: Mutex::new(settings.clone()),
                #[cfg(windows)]
                runtime: tokio::runtime::Runtime::new()?,
                #[cfg(windows)]
                mounted: Mutex::new(None),
            };
            if let Some(path) = settings.mountpoint
                && let Err(e) = app.mount(&path)
            {
                eprintln!("cannot remount {path}: {e}");
            }
            tauri_app.manage(app);

            let open = MenuItem::with_id(tauri_app, "open", "Ouvrir rednet", true, None::<&str>)?;
            let quit = MenuItem::with_id(tauri_app, "quit", "Quitter", true, None::<&str>)?;
            let menu = Menu::with_items(tauri_app, &[&open, &quit])?;
            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("rednet")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                });
            if let Some(icon) = tauri_app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(tauri_app)?;
            if std::env::args().any(|a| a == "--hidden")
                && let Some(window) = tauri_app.get_webview_window("main")
            {
                let _ = window.hide();
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps rednet running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .unwrap_or_else(|e| eprintln!("rednet desktop failed: {e}"));
}
