//! `rednetd`: the rednet daemon.

use std::path::PathBuf;

use clap::Parser;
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
    #[arg(long)]
    bind: Option<std::net::SocketAddr>,
    /// Disable relays (direct connections only).
    #[arg(long)]
    no_relay: bool,
}

fn expand(dir: &str) -> PathBuf {
    match (dir.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(dir),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let dir = expand(&args.dir);
    let config = DaemonConfig {
        relays: if args.no_relay {
            Relays::Disabled
        } else {
            Relays::Public
        },
        bind: args.bind,
        ..DaemonConfig::new(&dir)
    };
    let daemon = Daemon::start(config).await?;
    tracing::info!(node = %hex::encode(daemon.node_id().as_bytes()), address = daemon.address(), "rednetd started");
    rednetd::control::serve(daemon, &dir.join("rednetd.sock")).await
}
