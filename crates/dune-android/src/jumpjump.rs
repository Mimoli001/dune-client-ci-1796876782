use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, RuleKind, ServerConfig, TrafficSample};
use dune_jumpjump::{
    build_config, migrate_jumpjump_tls_pins, CoreType, JumpJumpBundle, JumpJumpEngine, LocalPorts,
};
use dune_xray::{
    stats_singbox::{stats_service_client::StatsServiceClient, QueryStatsRequest},
    ProxyEngine, ProxySession,
};
use jni::objects::{JString, JValue};
use serde_json::json;
use std::{
    net::TcpListener,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::time::sleep;
use tonic::transport::{Channel, Endpoint};

use crate::engine::accumulate_stat;

#[derive(Debug, Clone)]
pub struct AndroidJumpJumpEngine {
    xray_binary: Option<PathBuf>,
    singbox_binary: PathBuf,
    naive_singbox_binary: PathBuf,
}

impl AndroidJumpJumpEngine {
    pub fn new(xray_binary: impl Into<PathBuf>) -> Self {
        Self {
            xray_binary: Some(xray_binary.into()),
            singbox_binary: PathBuf::new(),
            naive_singbox_binary: PathBuf::new(),
        }
    }

    pub fn from_environment() -> Self {
        Self {
            xray_binary: std::env::var_os("DUNE_JUMPJUMP_XRAY_PATH").map(PathBuf::from),
            singbox_binary: PathBuf::new(),
            naive_singbox_binary: PathBuf::new(),
        }
    }

    fn process_engine(&self, xray_binary: &std::path::Path) -> JumpJumpEngine {
        JumpJumpEngine::new(xray_binary.to_owned(), self.singbox_binary.clone())
            .with_naive_singbox(self.naive_singbox_binary.clone())
    }

    async fn start_singbox(
        &self,
        bundle: &JumpJumpBundle,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<AndroidJumpJumpSession, DuneError> {
        // Same online TLS preparation as the desktop engine and the Android
        // Xray (libxrayjump) path, which reaches it via JumpJumpEngine:
        // provider-anchored sing-box outbounds whose leaf validates as its
        // own anchor get the leaf embedded and `insecure` dropped before
        // libbox sees the config. Other provider shapes pass through
        // unchanged (see migrate_jumpjump_tls_pins trust documentation).
        let mut bundle = bundle.clone();
        migrate_jumpjump_tls_pins(&mut bundle).await?;
        bundle.validate()?;
        let original_count = bundle.original_inbound_count()?;
        let reservations = reserve(original_count + 3)?;
        let numbers = reservations
            .iter()
            .map(local_port)
            .collect::<Result<Vec<_>, _>>()?;
        let ports = LocalPorts {
            original: numbers[..original_count].to_vec(),
            mixed_or_socks: numbers[original_count],
            http: 0,
            api: numbers[original_count + 2],
        };
        let config = build_config(&bundle, rules, default_proxy, bypass_lan, &ports)?;
        // Release the temporary reservations before libbox binds the same ports,
        // exactly as the desktop engine does.
        drop(reservations);
        start_router(&config, &bundle)?;
        Ok(AndroidJumpJumpSession {
            socks_port: ports.mixed_or_socks,
            api_port: ports.api,
            socks_endpoint: format!("127.0.0.1:{}", ports.mixed_or_socks),
            http_endpoint: format!("127.0.0.1:{}", ports.mixed_or_socks),
            inner: None,
            router_stopped: false,
            stopped: false,
        })
    }

    async fn start_xray(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<AndroidJumpJumpSession, DuneError> {
        prepare_core_assets()?;
        let bundle = JumpJumpBundle::from_server(server)?;
        let xray_binary = match &self.xray_binary {
            Some(path) => path.clone(),
            None => native_binary_path("libxrayjump.so")?,
        };
        let mut inner = self
            .process_engine(&xray_binary)
            .start(server, rules, default_proxy, bypass_lan)
            .await?;
        let socks_endpoint = inner.socks_address();
        let http_endpoint = inner.http_address();
        let socks_port = parse_port(&socks_endpoint)?;
        let wrapper = xray_tun_wrapper(socks_port, rules);
        if let Err(error) = start_router(&wrapper, &bundle) {
            let _ = inner.stop().await;
            return Err(error);
        }
        Ok(AndroidJumpJumpSession {
            socks_port,
            api_port: 0,
            socks_endpoint,
            http_endpoint,
            inner: Some(tokio::sync::Mutex::new(inner)),
            router_stopped: false,
            stopped: false,
        })
    }
}

#[async_trait]
impl ProxyEngine for AndroidJumpJumpEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        let bundle = JumpJumpBundle::from_server(server)?;
        let mut session = match bundle.core_type {
            CoreType::Singbox => {
                self.start_singbox(&bundle, rules, default_proxy, bypass_lan)
                    .await?
            }
            CoreType::Xray => {
                return self
                    .start_xray(server, rules, default_proxy, bypass_lan)
                    .await
                    .map(|session| Box::new(session) as Box<dyn ProxySession>);
            }
        };
        // Deadline-based readiness wait: libbox startup latency varies
        // wildly across devices (seconds on real hardware, tens of
        // seconds under emulated CPUs), so a fixed attempt count is
        // not a reliable readiness bound.
        let mut last = None;
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            sleep(Duration::from_millis(200)).await;
            match session.traffic().await {
                Ok(_) if session.local_proxy_ready().await => return Ok(Box::new(session)),
                Ok(_) => {
                    last = Some(DuneError::Engine(
                        "Android JumpJump local SOCKS listener did not become ready".into(),
                    ));
                }
                Err(error) => last = Some(error),
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        let _ = session.stop().await;
        Err(last.unwrap_or_else(|| {
            DuneError::Engine("Android JumpJump statistics API did not become ready".into())
        }))
    }
}

struct AndroidJumpJumpSession {
    socks_port: u16,
    api_port: u16,
    socks_endpoint: String,
    http_endpoint: String,
    inner: Option<tokio::sync::Mutex<Box<dyn ProxySession>>>,
    router_stopped: bool,
    stopped: bool,
}

impl AndroidJumpJumpSession {
    async fn channel(&self) -> Result<Channel, DuneError> {
        Endpoint::from_shared(format!("http://127.0.0.1:{}", self.api_port))
            .map_err(|error| DuneError::Engine(error.to_string()))?
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2))
            .connect()
            .await
            .map_err(|error| DuneError::Engine(error.to_string()))
    }

    async fn local_proxy_ready(&self) -> bool {
        matches!(
            tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(("127.0.0.1", self.socks_port)),
            )
            .await,
            Ok(Ok(_))
        )
    }

    async fn local_traffic(&self) -> Result<TrafficSample, DuneError> {
        let response = StatsServiceClient::new(self.channel().await?)
            .query_stats(QueryStatsRequest {
                pattern: "inbound>>>".into(),
                reset: false,
            })
            .await
            .map_err(|error| DuneError::Engine(error.to_string()))?
            .into_inner();
        let mut sample = TrafficSample::default();
        for stat in response.stat {
            accumulate_stat(
                &mut sample,
                &stat.name,
                u64::try_from(stat.value).unwrap_or(0),
            );
        }
        Ok(sample)
    }

    async fn local_probe(&self) -> Result<u32, DuneError> {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.socks_port))
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let started = Instant::now();
        let status = client
            .get("https://cp.cloudflare.com/generate_204")
            .send()
            .await
            .map_err(|error| DuneError::Engine(error.to_string()))?
            .status();
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "JumpJump connectivity check returned HTTP {status}"
            )));
        }
        Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }
}

#[async_trait]
impl ProxySession for AndroidJumpJumpSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        ensure_router_running()?;
        match &self.inner {
            Some(inner) => inner.lock().await.traffic().await,
            None => self.local_traffic().await,
        }
    }

    async fn probe(&self) -> Result<u32, DuneError> {
        ensure_router_running()?;
        match &self.inner {
            Some(inner) => inner.lock().await.probe().await,
            None => self.local_probe().await,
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

impl Drop for AndroidJumpJumpSession {
    fn drop(&mut self) {
        self.stopped = true;
        if !self.router_stopped {
            let _ = stop_router();
        }
    }
}

fn prepare_core_assets() -> Result<(), DuneError> {
    let mut env = crate::jni_env()?;
    env.call_static_method(crate::vpn_service_class()?, "prepareCoreAssets", "()V", &[])
        .map_err(engine_jni)?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android could not prepare the Xray geo assets".into(),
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

fn start_router(config: &serde_json::Value, bundle: &JumpJumpBundle) -> Result<(), DuneError> {
    // Re-check at the JNI boundary: only the two validated protocol variables
    // are serialized into libbox's scoped environment. No process-global env is
    // read or modified for provider-controlled values.
    bundle.validate()?;
    let config = serde_json::to_string(config)
        .map_err(|error| DuneError::InvalidConfig(error.to_string()))?;
    let environment = serde_json::to_string(&bundle.core_runtime_env_vars)
        .map_err(|error| DuneError::InvalidConfig(error.to_string()))?;
    let mut env = crate::jni_env()?;
    let java_config = env.new_string(config).map_err(engine_jni)?;
    let java_environment = env.new_string(environment).map_err(engine_jni)?;
    env.call_static_method(
        crate::vpn_service_class()?,
        "startRouterWithEnv",
        "(Ljava/lang/String;Ljava/lang/String;)V",
        &[
            JValue::Object(&java_config),
            JValue::Object(&java_environment),
        ],
    )
    .map_err(engine_jni)?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android JumpJump VpnService rejected the tunnel".into(),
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
            "Android JumpJump VpnService failed to stop".into(),
        ));
    }
    Ok(())
}

fn native_binary_path(name: &str) -> Result<PathBuf, DuneError> {
    let mut env = crate::jni_env()?;
    let name = env.new_string(name).map_err(engine_jni)?;
    let result = env
        .call_static_method(
            crate::vpn_service_class()?,
            "nativeBinaryPath",
            "(Ljava/lang/String;)Ljava/lang/String;",
            &[JValue::Object(&name)],
        )
        .map_err(engine_jni)?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android could not resolve the native Xray path".into(),
        ));
    }
    let result = result.l().map_err(engine_jni)?;
    let result = JString::from(result);
    let value = env.get_string(&result).map_err(engine_jni)?;
    Ok(PathBuf::from(value.to_string_lossy().into_owned()))
}

fn reserve(count: usize) -> Result<Vec<TcpListener>, DuneError> {
    (0..count)
        .map(|_| TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io))
        .collect()
}

fn local_port(listener: &TcpListener) -> Result<u16, DuneError> {
    Ok(listener.local_addr().map_err(engine_io)?.port())
}

fn xray_tun_wrapper(socks_port: u16, rules: &[RouteRule]) -> serde_json::Value {
    let application_rules = rules
        .iter()
        .filter(|rule| rule.enabled && rule.kind == RuleKind::Application)
        .filter_map(|rule| {
            let package = rule.value.trim();
            if package.is_empty() || package.contains('/') || package.contains('\\') {
                return None;
            }
            let outbound = if rule.action.is_proxy() {
                "xray"
            } else {
                "direct"
            };
            Some(json!({"package_name":[package],"outbound":outbound}))
        })
        .collect::<Vec<_>>();
    json!({
        "log":{"level":"warn"},
        "inbounds":[],
        "outbounds":[
            {"type":"socks","tag":"xray","server":"127.0.0.1","server_port":socks_port,"version":"5"},
            {"type":"direct","tag":"direct"}
        ],
        "route":{"rules":application_rules,"final":"xray","auto_detect_interface":true}
    })
}

fn parse_port(address: &str) -> Result<u16, DuneError> {
    address
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .ok_or_else(|| DuneError::Engine("Xray returned an invalid local SOCKS address".into()))
}

fn engine_io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

fn engine_jni(error: jni::errors::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xray_wrapper_preserves_udp_capable_socks_path() {
        let config = xray_tun_wrapper(15432, &[]);
        assert_eq!(config["outbounds"][0]["type"], "socks");
        assert_eq!(config["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(config["outbounds"][0]["server_port"], 15432);
        assert_eq!(config["outbounds"][0]["version"], "5");
        assert_eq!(config["route"]["final"], "xray");

        let rules = vec![
            RouteRule::new(
                "org.example.proxy".into(),
                RuleKind::Application,
                dune_domain::RouteAction::Proxy,
            ),
            RouteRule::new(
                "org.example.direct".into(),
                RuleKind::Application,
                dune_domain::RouteAction::Direct,
            ),
        ];
        let config = xray_tun_wrapper(15432, &rules);
        assert_eq!(config["route"]["rules"][0]["outbound"], "xray");
        assert_eq!(config["route"]["rules"][1]["outbound"], "direct");
    }

    #[test]
    fn parses_loopback_endpoint_ports() {
        assert_eq!(parse_port("127.0.0.1:1080").unwrap(), 1080);
        assert!(parse_port("missing-port").is_err());
    }
}
