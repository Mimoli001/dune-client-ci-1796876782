use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, RoutingMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub socks: String,
    pub http: String,
    pub server_address: String,
    pub server_port: u16,
    pub rules: Vec<RouteRule>,
    pub default_proxy: bool,
}

#[async_trait]
pub trait NetworkController: Send + Sync {
    async fn attach(
        &self,
        endpoint: &ProxyEndpoint,
        mode: RoutingMode,
        kill_switch: bool,
        bypass_lan: bool,
    ) -> Result<(), DuneError>;
    async fn detach(&self, intentional: bool) -> Result<(), DuneError>;
}

/// Used only when no platform integration has been selected. It fails loudly;
/// the UI must never display Connected without a real packet path.
#[derive(Debug, Default)]
pub struct UnavailableNetwork;

#[async_trait]
impl NetworkController for UnavailableNetwork {
    async fn attach(
        &self,
        _: &ProxyEndpoint,
        _: RoutingMode,
        _: bool,
        _: bool,
    ) -> Result<(), DuneError> {
        Err(DuneError::UnsupportedPlatform(
            "no network controller is installed",
        ))
    }
    async fn detach(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
}
