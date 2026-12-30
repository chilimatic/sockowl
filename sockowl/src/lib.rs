//! sockowl: eBPF network monitor and firewall. The `sockowl` binary is a thin
//! wrapper around [`run`].

mod app;
mod ask;
mod blocklist;
mod btf;
mod capture;
mod client;
mod collector;
mod connlog;
mod daemon;
mod decode;
#[cfg(feature = "demo")]
mod demo;
mod devices;
mod dnslog;
mod engine;
#[cfg(feature = "fleet")]
mod fleet;
#[cfg(feature = "fleet")]
mod fleet_cli;
#[cfg(feature = "fleet")]
mod fleet_send;
mod geo;
mod graph;
mod ifaces;
mod learn;
#[cfg(feature = "fleet")]
mod ledger;
#[cfg(feature = "fleet")]
mod ledgerkey;
mod linkwatch;
mod listupdate;
mod monitor;
mod names;
mod netns;
use sockowl_client::pfilter;
mod notify;
mod probe;
mod profile;
mod procmap;
mod proto;
mod remote;
mod rulefile;
mod rulemenu;
mod rules;
mod stream;
mod text;
mod tui;
mod ui;
mod usage;

/// Tests that create directories hold this lock: the socket bind test sets
/// a narrow umask for a moment, and a directory made in that moment gets
/// no execute bit.
#[cfg(test)]
pub(crate) fn test_fs_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub use daemon::run as run_daemon;
#[cfg(feature = "fleet")]
pub use fleet_cli::run as run_fleet;
#[cfg(feature = "demo")]
pub use demo::run as run_demo;
pub use monitor::RulesFileError;
pub use listupdate::run as run_blocklist_update;
pub use notify::run as run_notify;
pub use tui::run;
