//! `rednetd`: the rednet daemon.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use rednet_net::Relays;
use rednetd::{Daemon, DaemonConfig};

/// Runs a rednet node.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Data directory.
    #[arg(long, env = "REDNET_DIR", default_value = "~/.rednet")]
    dir: String,
    /// Address to listen on (e.g. 0.0.0.0:4433).
    #[arg(long, env = "REDNET_BIND")]
    bind: Option<std::net::SocketAddr>,
    /// Disable relays (direct connections only), e.g. when every node is
    /// on the same Tailscale network.
    #[arg(long, env = "REDNET_NO_RELAY")]
    no_relay: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Windows service management.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand, Clone, Copy)]
enum ServiceAction {
    /// Installs and starts the service (run as administrator); the current
    /// user becomes its owner.
    Install,
    /// Stops and removes the service (data is kept).
    Uninstall,
    /// Entry point used by the Windows service manager.
    Run,
}

fn expand(dir: &str) -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (dir.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(dir),
    }
}

fn config(dir: PathBuf, args: &Args) -> DaemonConfig {
    DaemonConfig {
        relays: if args.no_relay {
            Relays::Disabled
        } else {
            Relays::Public
        },
        bind: args.bind,
        ..DaemonConfig::new(dir)
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    match args.command {
        Some(Command::Service { action }) => service(action, &args),
        None => {
            let dir = expand(&args.dir);
            let config = config(dir.clone(), &args);
            tokio::runtime::Runtime::new()?.block_on(async move {
                let daemon = Daemon::start(config).await?;
                tracing::info!(node = %hex::encode(daemon.node_id().as_bytes()), address = daemon.address(), "rednetd started");
                rednetd::control::serve(daemon, &dir.join("rednetd.sock")).await
            })
        }
    }
}

#[cfg(windows)]
fn service(action: ServiceAction, args: &Args) -> anyhow::Result<()> {
    match action {
        ServiceAction::Install => rednet_winsvc::install().map_err(|e| anyhow::anyhow!("{e}")),
        ServiceAction::Uninstall => rednet_winsvc::uninstall().map_err(|e| anyhow::anyhow!("{e}")),
        ServiceAction::Run => {
            let config = config(rednet_winsvc::data_dir(), args);
            let owner = rednet_winsvc::owner_sid()
                .ok_or_else(|| anyhow::anyhow!("service owner unknown: reinstall"))?;
            rednet_winsvc::run(Box::new(move |stop| {
                Box::pin(async move {
                    let daemon = match Daemon::start(config).await {
                        Ok(daemon) => daemon,
                        Err(e) => {
                            tracing::error!(error = %e, "cannot start");
                            return;
                        }
                    };
                    tokio::select! {
                        result = rednetd::control::serve_service(daemon.clone(), &owner) => {
                            if let Err(e) = result {
                                tracing::error!(error = %e, "control pipe failed");
                            }
                        }
                        _ = stop => {
                            let _ = daemon.request(rednetd::Request::Shutdown).await;
                        }
                    }
                })
            }))
            .map_err(|e| anyhow::anyhow!("{e}"))
        }
    }
}

#[cfg(not(windows))]
fn service(_action: ServiceAction, _args: &Args) -> anyhow::Result<()> {
    anyhow::bail!("services are managed by systemd (Linux) or launchd (macOS): see packaging/")
}
