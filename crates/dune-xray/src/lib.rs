mod config;
mod engine;

pub use config::build_xray_config;
pub use engine::{stats, stats_singbox, stats_v2ray, XrayEngine, XraySession};

use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, ServerConfig, TrafficSample};

#[async_trait]
pub trait ProxyEngine: Send + Sync {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError>;
}

#[async_trait]
pub trait ProxySession: Send {
    async fn traffic(&self) -> Result<TrafficSample, DuneError>;
    async fn probe(&self) -> Result<u32, DuneError>;
    async fn stop(&mut self) -> Result<(), DuneError>;
    fn socks_address(&self) -> String;
    /// Loopback HTTP proxy endpoint, or an empty string when the engine has no
    /// real HTTP listener. A SOCKS endpoint must never be substituted here.
    fn http_address(&self) -> String;
}
