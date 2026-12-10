mod core;
mod network;

pub use core::DuneCore;
pub use dune_xray::{ProxyEngine, ProxySession};
pub use network::{NetworkController, ProxyEndpoint, UnavailableNetwork};

use dune_domain::{ConnectionSnapshot, Settings, TrafficSample};

#[derive(Debug, Clone)]
pub enum CoreEvent {
    Snapshot(ConnectionSnapshot),
    Traffic(TrafficSample),
    SettingsChanged(Settings),
    ServersChanged,
    AccountChanged(dune_api::Account),
    Warning(String),
}
