//! rednet on Windows: the tree appears in Explorer as a cloud folder whose
//! files are downloaded on demand, like OneDrive (`docs/design.md` §7.4).
//!
//! [`plan`] holds the platform-independent reconciliation logic; the Win32
//! layer (`provider`, Windows only) registers the sync root, serves
//! hydration requests and applies the plan.

pub mod plan;

#[cfg(windows)]
mod provider;

#[cfg(windows)]
pub use provider::{CloudMount, mount, unregister};
