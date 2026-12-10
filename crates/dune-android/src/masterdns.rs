//! Android MasterDnsVPN engine: the dedicated upstream client process plus
//! a libbox TUN wrapper forwarding into its SOCKS listener.
//!
//! Order matters. The inner engine starts the client binary and waits for
//! its SOCKS greeting; `startRouter` then establishes the VPN service and
//! TUN, so when app traffic later triggers upstream socket creation the
//! FD-protect server can reach a live `VpnService` instance and call
//! `protect(fd)` before the socket is connected. Without the wrapper, the
//! desktop engine alone would never establish a TUN on Android (the
//! platform attach step is a no-op there).

use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, RuleKind, ServerConfig, TrafficSample};
use dune_masterdnsvpn::MasterDnsVpnEngine;
use dune_xray::{ProxyEngine, ProxySession};
use jni::objects::JValue;
use serde_json::json;

#[derive(Debug)]
pub struct AndroidMasterDnsVpnEngine {
    inner: MasterDnsVpnEngine,
}

impl AndroidMasterDnsVpnEngine {
    pub fn new(inner: MasterDnsVpnEngine) -> Self {
        Self { inner }
    }

    pub fn from_environment() -> Self {
        Self::new(MasterDnsVpnEngine::from_environment())
    }

    pub fn with_fd_control_socket(inner: MasterDnsVpnEngine, path: impl Into<String>) -> Self {
        Self::new(inner.with_fd_control_socket(path))
    }
}

#[async_trait]
impl ProxyEngine for AndroidMasterDnsVpnEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        let mut inner_session = self
            .inner
            .start(server, rules, default_proxy, bypass_lan)
            .await?;
        let socks_endpoint = inner_session.socks_address();
        let http_endpoint = inner_session.http_address();
        let socks_port = parse_port(&socks_endpoint)?;
        let config = tun_wrapper(socks_port, rules, default_proxy, bypass_lan);
        if let Err(error) = start_router(&config) {
            let _ = inner_session.stop().await;
            return Err(error);
        }
        Ok(Box::new(AndroidMasterDnsSession {
            socks_endpoint,
            http_endpoint,
            inner: Some(tokio::sync::Mutex::new(inner_session)),
            router_stopped: false,
            stopped: false,
        }))
    }
}

struct AndroidMasterDnsSession {
    socks_endpoint: String,
    http_endpoint: String,
    inner: Option<tokio::sync::Mutex<Box<dyn ProxySession>>>,
    router_stopped: bool,
    stopped: bool,
}

#[async_trait]
impl ProxySession for AndroidMasterDnsSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        ensure_router_running()?;
        match &self.inner {
            Some(inner) => inner.lock().await.traffic().await,
            None => Err(DuneError::Engine("MasterDnsVPN session is stopped".into())),
        }
    }

    async fn probe(&self) -> Result<u32, DuneError> {
        ensure_router_running()?;
        match &self.inner {
            Some(inner) => inner.lock().await.probe().await,
            None => Err(DuneError::Engine("MasterDnsVPN session is stopped".into())),
        }
    }

    async fn stop(&mut self) -> Result<(), DuneError> {
        if self.stopped && self.router_stopped {
            return Ok(());
        }
        let router_result = stop_router();
        if router_result.is_ok() {
            self.router_stopped = true;
        }
        let inner_result = if self.stopped {
            Ok(())
        } else {
            self.stopped = true;
            match self.inner.as_mut() {
                Some(inner) => inner.get_mut().stop().await,
                None => Ok(()),
            }
        };
        router_result.and(inner_result)
    }

    fn socks_address(&self) -> String {
        self.socks_endpoint.clone()
    }

    fn http_address(&self) -> String {
        self.http_endpoint.clone()
    }
}

impl Drop for AndroidMasterDnsSession {
    fn drop(&mut self) {
        self.stopped = true;
        if !self.router_stopped {
            let _ = stop_router();
        }
    }
}

fn tun_wrapper(
    socks_port: u16,
    rules: &[RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
) -> serde_json::Value {
    let application_rules = rules
        .iter()
        .filter(|rule| rule.enabled && rule.kind == RuleKind::Application)
        .filter_map(|rule| {
            let package = rule.value.trim();
            if package.is_empty() || package.contains('/') || package.contains('\\') {
                return None;
            }
            let outbound = if rule.action.is_proxy() {
                "masterdns"
            } else {
                "direct"
            };
            Some(json!({"package_name":[package],"outbound":outbound}))
        })
        .collect::<Vec<_>>();
    let mut route_rules = Vec::new();
    if bypass_lan {
        route_rules.push(json!({
            "ip_cidr": [
                "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10"
            ],
            "outbound": "direct"
        }));
    }
    route_rules.extend(application_rules);
    json!({
        "log": {"level": "warn"},
        "inbounds": [],
        "outbounds": [
            {"type": "socks", "tag": "masterdns", "server": "127.0.0.1", "server_port": socks_port, "version": "5"},
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rules": route_rules,
            "final": if default_proxy { "masterdns" } else { "direct" },
            "auto_detect_interface": true
        }
    })
}

fn parse_port(address: &str) -> Result<u16, DuneError> {
    address
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .ok_or_else(|| DuneError::Engine("MasterDnsVPN returned an invalid SOCKS address".into()))
}

fn start_router(config: &serde_json::Value) -> Result<(), DuneError> {
    let config = serde_json::to_string(config)
        .map_err(|error| DuneError::InvalidConfig(error.to_string()))?;
    let mut env = crate::jni_env()?;
    let java_config = env.new_string(config).map_err(engine_jni)?;
    env.call_static_method(
        crate::vpn_service_class()?,
        "startRouter",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&java_config)],
    )
    .map_err(engine_jni)?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android VpnService rejected the MasterDnsVPN tunnel".into(),
        ));
    }
    Ok(())
}

fn stop_router() -> Result<(), DuneError> {
    let mut env = crate::jni_env()?;
    env.call_static_method(crate::vpn_service_class()?, "stopRouter", "()V", &[])
        .map_err(engine_jni)?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android VpnService failed to stop".into(),
        ));
    }
    Ok(())
}

fn ensure_router_running() -> Result<(), DuneError> {
    let mut env = crate::jni_env()?;
    let running = env
        .call_static_method(crate::vpn_service_class()?, "isRouterRunning", "()Z", &[])
        .map_err(engine_jni)?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android could not query the VPN service state".into(),
        ));
    }
    if running.z().unwrap_or(false) {
        Ok(())
    } else {
        Err(DuneError::Cancelled)
    }
}

fn engine_jni(error: jni::errors::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dune_domain::RouteAction;

    #[test]
    fn tun_wrapper_forwards_to_the_masterdns_socks_listener() {
        let config = tun_wrapper(18081, &[], true, true);
        assert_eq!(config["inbounds"], json!([]));
        assert_eq!(config["outbounds"][0]["type"], "socks");
        assert_eq!(config["outbounds"][0]["tag"], "masterdns");
        assert_eq!(config["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(config["outbounds"][0]["server_port"], 18081);
        assert_eq!(config["outbounds"][0]["version"], "5");
        assert_eq!(config["route"]["final"], "masterdns");
        assert_eq!(config["route"]["rules"][0]["outbound"], "direct");

        let direct = tun_wrapper(18081, &[], false, false);
        assert_eq!(direct["route"]["final"], "direct");
        assert_eq!(direct["route"]["rules"], json!([]));
    }

    #[test]
    fn tun_wrapper_keeps_application_rules_on_the_masterdns_outbound() {
        let rules = vec![
            RouteRule::new(
                "org.example.proxy".into(),
                RuleKind::Application,
                RouteAction::Proxy,
            ),
            RouteRule::new(
                "org.example.direct".into(),
                RuleKind::Application,
                RouteAction::Direct,
            ),
            RouteRule::new(
                "bad/package".into(),
                RuleKind::Application,
                RouteAction::Proxy,
            ),
        ];
        let config = tun_wrapper(18081, &rules, true, false);
        let applied = config["route"]["rules"].as_array().unwrap();
        assert_eq!(applied.len(), 2);
        assert_eq!(applied[0]["outbound"], "masterdns");
        assert_eq!(applied[1]["outbound"], "direct");
    }

    #[test]
    fn parses_loopback_socks_ports() {
        assert_eq!(parse_port("127.0.0.1:18081").unwrap(), 18081);
        assert!(parse_port("127.0.0.1").is_err());
        assert!(parse_port("").is_err());
    }
}
