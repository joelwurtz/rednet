//! `rednet`: command line for the local rednet daemon.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

/// Drives the local rednet daemon (`rednetd`).
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Data directory of the daemon.
    #[arg(long, env = "REDNET_DIR", default_value = "~/.rednet")]
    dir: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Shows the node, the registry and your quota.
    Status,
    /// Creates a registry; prints your 24-word recovery phrase.
    Create {
        /// Registry name.
        name: String,
        /// Your display name.
        #[arg(long)]
        user: String,
        /// This device's name.
        #[arg(long, default_value = "device")]
        device: String,
    },
    /// Creates a single-use invitation link (admins).
    Invite {
        /// Make the new member an admin.
        #[arg(long)]
        admin: bool,
        /// Require confirming the member with a verification code.
        #[arg(long)]
        confirm: bool,
        /// Validity in hours.
        #[arg(long, default_value_t = 48)]
        hours: u32,
    },
    /// Joins a registry; prints your 24-word recovery phrase.
    Join {
        /// Invitation link.
        link: String,
        /// Your display name.
        #[arg(long)]
        user: String,
        /// This device's name.
        #[arg(long, default_value = "device")]
        device: String,
    },
    /// Adds this device to your identity (asks for your recovery phrase).
    AddDevice {
        /// Address of any member device (see `status`).
        peer: String,
        /// This device's name.
        #[arg(long, default_value = "device")]
        device: String,
    },
    /// Confirms a member who joined with a confirmation invitation.
    Confirm {
        /// Member id (see `status`).
        user: String,
    },
    /// Grants (or with --revoke, removes) the admin role.
    Admin {
        /// Member id.
        user: String,
        /// Remove the role instead (delayed).
        #[arg(long)]
        revoke: bool,
    },
    /// Excludes a member (takes effect after the opposition delay).
    Exclude {
        /// Member id.
        user: String,
    },
    /// Cancels another admin's pending destructive action.
    Cancel {
        /// Operation id (see `status`).
        op: String,
    },
    /// Announces your departure (data stays during the notice period).
    Leave,
    /// Purges a departed or excluded member's data (delayed).
    Purge {
        /// Member id.
        user: String,
    },
    /// Declares this device as a storage node.
    Serve {
        /// Failure domain, e.g. your home ("maison-dupont").
        #[arg(long)]
        domain: String,
        /// Space to give, e.g. 500G, 2T.
        #[arg(long)]
        capacity: String,
    },
    /// Stops storing data for the registry on this device.
    Retire,
    /// Gives another disk of this device to the registry, e.g.
    /// `rednet add-disk /mnt/disk2/rednet --capacity 2T`.
    AddDisk {
        /// Directory on that disk (created if needed).
        path: String,
        /// Space to give on it.
        #[arg(long)]
        capacity: String,
    },
    /// Stops using an extra disk (its data moves to this device's other disks).
    RemoveDisk {
        /// Directory given with `add-disk`.
        path: String,
    },
    /// Announces that this storage node will be away (holidays); up to 14
    /// days needs no approval, longer needs an admin (at most 60 days).
    Away {
        /// Announced return, e.g. 2027-01-10.
        #[arg(long)]
        until: String,
        /// Start, e.g. 2026-12-24 (default: now).
        #[arg(long)]
        from: Option<String>,
    },
    /// This storage node is back (ends its current absence).
    Back,
    /// Accepts another member's long absence (admins; see `status`).
    ApproveAbsence {
        /// The announcement (see `status`, registry.absences).
        absence: String,
    },
    /// Revokes one of your devices (asks for your recovery phrase).
    RevokeDevice {
        /// Device id.
        device: String,
    },
    /// Gives part of your quota to another member, e.g. 200G of useful
    /// space (as `rednet status` shows it).
    Give {
        /// Member id.
        to: String,
        /// Amount.
        amount: String,
    },
    /// Splits your recovery phrase among members (asks for it).
    Recovery {
        /// Shares needed to recover.
        #[arg(long)]
        threshold: u8,
        /// Member ids keeping a share.
        holders: Vec<String>,
    },
    /// Shows the registry audit log.
    Audit,
    /// Stores a file (up to 64 MiB); prints a reference to read it back.
    Put {
        /// File.
        path: PathBuf,
    },
    /// Reads back a file stored with `put`.
    Get {
        /// Reference printed by `put`.
        reference: String,
        /// Where to write it.
        path: PathBuf,
    },
    /// Lists a directory of your tree.
    Ls {
        /// Path in the tree.
        #[arg(default_value = "/")]
        path: String,
    },
    /// Creates a directory in your tree.
    Mkdir {
        /// Path in the tree.
        path: String,
    },
    /// Copies a local file into your tree.
    Upload {
        /// Local file.
        source: PathBuf,
        /// Path in the tree.
        path: String,
    },
    /// Copies a file of your tree to a local file.
    Download {
        /// Path in the tree.
        path: String,
        /// Local file.
        dest: PathBuf,
    },
    /// Removes a file or empty directory (restorable during retention).
    Rm {
        /// Path in the tree.
        path: String,
    },
    /// Moves or renames a file or directory.
    Mv {
        /// Source path.
        from: String,
        /// Destination path.
        to: String,
    },
    /// Lists the versions of a file.
    Versions {
        /// Path in the tree.
        path: String,
    },
    /// Makes an older version of a file current again.
    Restore {
        /// Path in the tree.
        path: String,
        /// Version id (see `versions`).
        version: String,
    },
    /// Keeps a file or directory always available offline.
    Offline {
        /// Path in the tree.
        path: String,
        /// Stop keeping it offline.
        #[arg(long)]
        off: bool,
    },
    /// Sets the local cache size, e.g. 20G.
    Cache {
        /// Size.
        size: String,
    },
    /// Mounts your tree as a disk.
    Mount {
        /// Empty directory.
        mountpoint: PathBuf,
    },
    /// Unmounts your tree.
    Unmount,
    /// Shares a file or folder with a member.
    Share {
        /// Path in your tree.
        path: String,
        /// Member id (see `status`).
        to: String,
        /// Allow them to write (their writes count against your quota).
        #[arg(long)]
        write: bool,
        /// Expire after this many hours.
        #[arg(long)]
        hours: Option<u32>,
    },
    /// Revokes a share (the folder gets new keys).
    Unshare {
        /// Share id (see `shares`).
        id: String,
    },
    /// Lists the shares you granted and received.
    Shares,
    /// Shows the audit log of a folder or file.
    History {
        /// Path in your tree.
        path: String,
    },
    /// Limits this node's bandwidth (kB/s), optionally not between two hours.
    Bandwidth {
        /// Upload limit in kB/s.
        #[arg(long)]
        up: Option<u64>,
        /// Download limit in kB/s.
        #[arg(long)]
        down: Option<u64>,
        /// Lift the limits from this hour (0-23)...
        #[arg(long)]
        unlimited_from: Option<u8>,
        /// ...until this hour.
        #[arg(long)]
        unlimited_to: Option<u8>,
    },
    /// Names the registry's own relays (admins), used when nodes cannot
    /// connect directly; `rednet status` lists them.
    Relays {
        /// Relay URLs, e.g. https://relay.example.org/?token=SECRET
        /// (the token is the one set on the relay server).
        urls: Vec<String>,
        /// Go back to the public relays.
        #[arg(long, conflicts_with = "urls")]
        public: bool,
    },
    /// Sets how many days your old versions are kept.
    Retention {
        /// Days (at least the registry's minimum).
        days: u32,
    },
    /// Deletes your old versions now (asks for your recovery phrase).
    PurgeVersions,
    /// Opens the recovery share you keep for a member who lost their phrase.
    RecoveryShare {
        /// Member id.
        user: String,
    },
    /// Rebuilds your recovery phrase from shares handed by members.
    Recover {
        /// Shares needed.
        #[arg(long)]
        threshold: u8,
        /// Shares (hex).
        shares: Vec<String>,
    },
    /// Stops the daemon.
    Stop,
}

fn parse_size(text: &str) -> anyhow::Result<u64> {
    let text = text.trim().to_ascii_uppercase();
    let (number, unit) = text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    );
    let number: u64 = number.parse().context("invalid size")?;
    let factor: u64 = match unit.trim_end_matches('B') {
        "" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        other => bail!("unknown size unit {other}"),
    };
    number.checked_mul(factor).context("size too large")
}

fn ask_mnemonic() -> anyhow::Result<String> {
    eprint!("Recovery phrase (24 words): ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn absolute(path: &std::path::Path) -> anyhow::Result<String> {
    Ok(std::path::absolute(path)?.display().to_string())
}

fn request(command: Command) -> anyhow::Result<Value> {
    Ok(match command {
        Command::Status => json!({ "cmd": "status" }),
        Command::Create { name, user, device } => {
            json!({ "cmd": "create", "registry": name, "user": user, "device": device })
        }
        Command::Invite {
            admin,
            confirm,
            hours,
        } => json!({ "cmd": "invite", "admin": admin, "confirm": confirm, "valid_hours": hours }),
        Command::Join { link, user, device } => {
            json!({ "cmd": "join", "link": link, "user": user, "device": device })
        }
        Command::AddDevice { peer, device } => {
            json!({ "cmd": "join_device", "peer": peer, "mnemonic": ask_mnemonic()?, "device": device })
        }
        Command::Confirm { user } => json!({ "cmd": "confirm", "user": user }),
        Command::Admin { user, revoke } => {
            json!({ "cmd": "set_role", "user": user, "admin": !revoke })
        }
        Command::Exclude { user } => json!({ "cmd": "exclude", "user": user }),
        Command::Cancel { op } => json!({ "cmd": "cancel", "op": op }),
        Command::Leave => json!({ "cmd": "leave" }),
        Command::Purge { user } => json!({ "cmd": "purge", "user": user }),
        Command::Serve { domain, capacity } => {
            json!({ "cmd": "register_node", "domain": domain, "capacity_bytes": parse_size(&capacity)? })
        }
        Command::Retire => json!({ "cmd": "retire_node" }),
        Command::Away { until, from } => {
            let from = from.as_deref().map(local_midnight).transpose()?;
            json!({ "cmd": "announce_absence", "from": from, "until": local_midnight(&until)? })
        }
        Command::Back => json!({ "cmd": "end_absence" }),
        Command::AddDisk { path, capacity } => json!({
            "cmd": "add_disk",
            "path": std::path::absolute(&path)?.display().to_string(),
            "capacity_bytes": parse_size(&capacity)?,
        }),
        Command::RemoveDisk { path } => json!({
            "cmd": "remove_disk",
            "path": std::path::absolute(&path)?.display().to_string(),
        }),
        Command::ApproveAbsence { absence } => {
            json!({ "cmd": "approve_absence", "absence": absence })
        }
        Command::RevokeDevice { device } => {
            json!({ "cmd": "revoke_device", "device": device, "mnemonic": ask_mnemonic()? })
        }
        Command::Give { to, amount } => {
            json!({ "cmd": "delegate", "to": to, "bytes": parse_size(&amount)? })
        }
        Command::Recovery { threshold, holders } => {
            json!({ "cmd": "set_recovery", "threshold": threshold, "holders": holders, "mnemonic": ask_mnemonic()? })
        }
        Command::Audit => json!({ "cmd": "audit" }),
        Command::Put { path } => json!({ "cmd": "put_file", "path": absolute(&path)? }),
        Command::Get { reference, path } => {
            json!({ "cmd": "get_file", "reference": reference, "path": absolute(&path)? })
        }
        Command::Ls { path } => json!({ "cmd": "ls", "path": path }),
        Command::Mkdir { path } => json!({ "cmd": "mkdir", "path": path }),
        Command::Upload { source, path } => {
            json!({ "cmd": "write", "path": path, "source": absolute(&source)? })
        }
        Command::Download { path, dest } => {
            json!({ "cmd": "read", "path": path, "dest": absolute(&dest)? })
        }
        Command::Rm { path } => json!({ "cmd": "rm", "path": path }),
        Command::Mv { from, to } => json!({ "cmd": "mv", "from": from, "to": to }),
        Command::Versions { path } => json!({ "cmd": "versions", "path": path }),
        Command::Restore { path, version } => {
            json!({ "cmd": "restore", "path": path, "version": version })
        }
        Command::Offline { path, off } => {
            json!({ "cmd": "offline", "path": path, "enabled": !off })
        }
        Command::Cache { size } => json!({ "cmd": "cache_size", "bytes": parse_size(&size)? }),
        Command::Mount { mountpoint } => {
            json!({ "cmd": "mount", "mountpoint": absolute(&mountpoint)? })
        }
        Command::Unmount => json!({ "cmd": "unmount" }),
        Command::Share {
            path,
            to,
            write,
            hours,
        } => {
            json!({ "cmd": "share", "path": path, "to": to, "write": write, "expires_hours": hours })
        }
        Command::Unshare { id } => json!({ "cmd": "unshare", "id": id }),
        Command::Shares => json!({ "cmd": "shares" }),
        Command::History { path } => json!({ "cmd": "history", "path": path }),
        Command::Bandwidth {
            up,
            down,
            unlimited_from,
            unlimited_to,
        } => json!({
            "cmd": "bandwidth", "up_kbps": up, "down_kbps": down,
            "unlimited_from": unlimited_from, "unlimited_to": unlimited_to,
        }),
        Command::Relays { urls, public } => {
            if urls.is_empty() && !public {
                anyhow::bail!("give the relay URLs, or --public for the public relays");
            }
            json!({ "cmd": "set_relays", "relays": urls })
        }
        Command::Retention { days } => json!({ "cmd": "retention", "days": days }),
        Command::PurgeVersions => json!({ "cmd": "purge_versions", "mnemonic": ask_mnemonic()? }),
        Command::RecoveryShare { user } => json!({ "cmd": "recovery_share", "user": user }),
        Command::Recover { threshold, shares } => {
            json!({ "cmd": "recover", "threshold": threshold, "shares": shares })
        }
        Command::Stop => json!({ "cmd": "shutdown" }),
    })
}

fn expand(dir: &str) -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (dir.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(dir),
    }
}

trait Channel: Read + Write {}
impl<T: Read + Write> Channel for T {}

#[cfg(unix)]
fn connect(socket: &std::path::Path) -> anyhow::Result<Box<dyn Channel>> {
    let stream = std::os::unix::net::UnixStream::connect(socket).with_context(|| {
        format!(
            "cannot reach rednetd at {} (is it running?)",
            socket.display()
        )
    })?;
    Ok(Box::new(stream))
}

#[cfg(windows)]
fn connect(_socket: &std::path::Path) -> anyhow::Result<Box<dyn Channel>> {
    // The service's pipe first, then a daemon run in this session.
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_owned());
    let pipes = [
        r"\\.\pipe\rednetd".to_owned(),
        format!(r"\\.\pipe\rednetd-{user}"),
    ];
    for pipe in &pipes {
        if let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe)
        {
            return Ok(Box::new(file));
        }
    }
    anyhow::bail!("cannot reach rednetd (is the service running?)")
}

/// On Windows the virtual disk runs in the user's session (this process),
/// talking to the daemon or service through its pipe, until Ctrl+C.
#[cfg(windows)]
fn mount_in_session(dir: &std::path::Path, mountpoint: &std::path::Path) -> anyhow::Result<()> {
    // The disk usually runs without a console: log to a file.
    let logs = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("rednet");
    std::fs::create_dir_all(&logs)?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(logs.join("mount.log"))?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::sync::Mutex::new(log))
        .with_ansi(false)
        .init();
    let runtime = tokio::runtime::Runtime::new()?;
    let client = std::sync::Arc::new(rednet_client::Client::new(dir));
    let mount = rednet_cloudfiles::mount(client, runtime.handle().clone(), mountpoint)?;
    eprintln!(
        "rednet is available in {} (Ctrl+C to stop)",
        mountpoint.display()
    );
    runtime.block_on(tokio::signal::ctrl_c())?;
    drop(mount);
    Ok(())
}

/// Milliseconds since the epoch at local midnight of `date` (YYYY-MM-DD).
fn local_midnight(date: &str) -> anyhow::Result<u64> {
    use chrono::TimeZone;
    let parts: Vec<&str> = date.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        anyhow::bail!("expected a date like 2027-01-10, got {date}");
    };
    let date = chrono::NaiveDate::from_ymd_opt(year.parse()?, month.parse()?, day.parse()?)
        .ok_or_else(|| anyhow::anyhow!("no such date: {date}"))?;
    let midnight = chrono::Local
        .from_local_datetime(&date.and_time(chrono::NaiveTime::MIN))
        .earliest()
        .ok_or_else(|| anyhow::anyhow!("no local midnight on {date}"))?;
    Ok(u64::try_from(midnight.timestamp_millis())?)
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    #[cfg(windows)]
    if let Command::Mount { mountpoint } = &cli.command {
        return mount_in_session(&expand(&cli.dir), &std::path::absolute(mountpoint)?);
    }
    let socket = expand(&cli.dir).join("rednetd.sock");
    let message = request(cli.command)?;
    let mut stream = connect(&socket)?;
    writeln!(stream, "{message}")?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply)?;
    let reply: Value = serde_json::from_str(&reply).context("invalid reply from rednetd")?;
    if let Some(error) = reply.get("error") {
        bail!("{}", error.as_str().unwrap_or("unknown error"));
    }
    let mut value = reply["ok"].clone();
    if let Some(words) = value.as_object_mut().and_then(|o| o.remove("mnemonic")) {
        eprintln!(
            "Write down your recovery phrase and keep it offline. It is the only way to recover your data:\n"
        );
        eprintln!("    {}\n", words.as_str().unwrap_or_default());
        eprintln!(
            "Once other members have joined, protect this phrase with social recovery:\n    rednet recovery --threshold 2 <member-id> <member-id> <member-id>\n"
        );
    }
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_accept_common_units() {
        assert_eq!(parse_size("500G").ok(), Some(500 << 30));
        assert_eq!(parse_size("2T").ok(), Some(2 << 40));
        assert_eq!(parse_size("10mb").ok(), Some(10 << 20));
        assert_eq!(parse_size("1234").ok(), Some(1234));
        assert!(parse_size("12X").is_err());
    }
}
