//! rednet daemon (`docs/design.md` §14, milestone 4).
//!
//! Runs one [`rednet_node::Node`] over the iroh transport, keeps the
//! registry log in sync with the other members, persists everything under a
//! data directory, and serves local requests (CLI, file system) through
//! [`Daemon::request`] or a Unix control socket.

pub mod backend;
pub mod control;
pub mod daemon;
pub mod disk;
pub mod files;

pub use daemon::{Daemon, DaemonConfig, Request};
