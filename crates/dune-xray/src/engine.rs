use crate::{
    config::{build_xray_config, finalize},
    ProxyEngine, ProxySession,
};
use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, ServerConfig, TrafficSample};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    sync::Mutex,
    time::sleep,
};
use tonic::transport::{Channel, Endpoint};

#[allow(clippy::result_large_err)]
pub mod stats {
    tonic::include_proto!("xray.app.stats.command");
}
#[allow(clippy::result_large_err)]
pub mod stats_v2ray {
    tonic::include_proto!("v2ray.app.stats.command");
}
#[allow(clippy::result_large_err)]
pub mod stats_singbox {
    tonic::include_proto!("v2ray.core.app.stats.command");
}
use stats::{stats_service_client::StatsServiceClient, QueryStatsRequest};

#[derive(Debug, Clone)]
pub struct XrayEngine {
    binary: PathBuf,
    probe_url: String,
}

impl XrayEngine {
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            probe_url: "https://cp.cloudflare.com/generate_204".into(),
        }
    }

    pub fn from_environment() -> Self {
        Self::new(
            std::env::var_os("DUNE_XRAY_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(default_binary_path),
        )
    }

    pub fn with_probe_url(mut self, url: impl Into<String>) -> Self {
        self.probe_url = url.into();
        self
    }

    fn validate_binary(&self) -> Result<(), DuneError> {
        if self.binary.as_os_str().is_empty() {
            return Err(DuneError::Engine("Xray binary path is empty".into()));
        }
        if !self.binary.exists() {
            return Err(DuneError::Engine(format!(
                "Xray was not found at {}. Run scripts/fetch-xray.sh or set DUNE_XRAY_PATH.",
                self.binary.display()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyEngine for XrayEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        self.validate_binary()?;
        // Keep all reservations alive together so the OS cannot assign the same
        // ephemeral port to two inbounds or to the statistics API.
        let socks = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let http = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let api = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let socks_port = local_port(&socks)?;
        let http_port = local_port(&http)?;
        let api_port = local_port(&api)?;
        let config = finalize(
            build_xray_config(
                server,
                rules,
                default_proxy,
                bypass_lan,
                socks_port,
                http_port,
                api_port,
            )?,
            default_proxy,
        );
        let bytes =
            serde_json::to_vec(&config).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        let mut command = Command::new(&self.binary);
        command
            .arg("run")
            .arg("-config")
            .arg("stdin:")
            .stdin(Stdio::piped())
            // Core logs can contain credentials from a provider configuration.
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        minimal_child_environment(&mut command);
        // Hold every reservation until the configured child is ready to spawn,
        // then release them together to avoid duplicate/foreign port selection.
        drop((socks, http, api));
        let mut child = command
            .spawn()
            .map_err(|e| DuneError::Engine(format!("cannot start Xray: {e}")))?;
        child
            .stdin
            .take()
            .ok_or_else(|| DuneError::Engine("cannot open Xray stdin".into()))?
            .write_all(&bytes)
            .await
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        let child = Arc::new(Mutex::new(child));
        let session = XraySession {
            child,
            api_port,
            socks_port,
            http_port,
            probe_url: self.probe_url.clone(),
        };
        let mut last_error = None;
        for _ in 0..25 {
            sleep(Duration::from_millis(120)).await;
            if let Some(status) = session
                .child
                .lock()
                .await
                .try_wait()
                .map_err(|e| DuneError::Engine(e.to_string()))?
            {
                return Err(DuneError::Engine(format!("Xray exited during startup ({status}); verify the configuration and sidecar version")));
            }
            match session.traffic().await {
                Ok(_) if session.local_listeners_ready().await => return Ok(Box::new(session)),
                Ok(_) => {
                    last_error = Some(DuneError::Engine(
                        "Xray local proxy listeners did not become ready".into(),
                    ));
                }
                Err(error) => last_error = Some(error),
            }
        }
        let mut session = session;
        let _ = session.stop().await;
        Err(last_error.unwrap_or_else(|| DuneError::Engine("Xray API did not become ready".into())))
    }
}

pub struct XraySession {
    child: Arc<Mutex<Child>>,
    api_port: u16,
    socks_port: u16,
    http_port: u16,
    probe_url: String,
}

impl XraySession {
    async fn client(&self) -> Result<StatsServiceClient<Channel>, DuneError> {
        let endpoint = Endpoint::from_shared(format!("http://127.0.0.1:{}", self.api_port))
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2));
        let channel = endpoint
            .connect()
            .await
            .map_err(|e| DuneError::Engine(format!("Xray stats API: {e}")))?;
        Ok(StatsServiceClient::new(channel))
    }

    async fn local_listeners_ready(&self) -> bool {
        for port in [self.socks_port, self.http_port] {
            let connected = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await;
            if !matches!(connected, Ok(Ok(_))) {
                return false;
            }
        }
        true
    }
}

#[async_trait]
impl ProxySession for XraySession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        let response = self
            .client()
            .await?
            .query_stats(QueryStatsRequest {
                pattern: "inbound>>>".into(),
                reset: false,
            })
            .await
            .map_err(|e| DuneError::Engine(format!("cannot read Xray statistics: {e}")))?
            .into_inner();
        let mut sample = TrafficSample::default();
        for stat in response.stat {
            if !(stat.name.starts_with("inbound>>>dune-socks>>>")
                || stat.name.starts_with("inbound>>>dune-http>>>"))
            {
                continue;
            }
            let value = u64::try_from(stat.value).unwrap_or(0);
            if stat.name.ends_with(">>>uplink") {
                sample.upload_bytes = sample.upload_bytes.saturating_add(value);
            }
            if stat.name.ends_with(">>>downlink") {
                sample.download_bytes = sample.download_bytes.saturating_add(value);
            }
        }
        Ok(sample)
    }

    async fn probe(&self) -> Result<u32, DuneError> {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.socks_port))
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        let started = Instant::now();
        let response = client
            .get(&self.probe_url)
            .send()
            .await
            .map_err(|e| DuneError::Engine(format!("proxy connectivity check failed: {e}")))?;
        if !response.status().is_success() {
            return Err(DuneError::Engine(format!(
                "connectivity check returned HTTP {}",
                response.status()
            )));
        }
        Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }

    async fn stop(&mut self) -> Result<(), DuneError> {
        let mut child = self.child.lock().await;
        if child
            .try_wait()
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .is_none()
        {
            child
                .kill()
                .await
                .map_err(|e| DuneError::Engine(e.to_string()))?;
        }
        let _ = child.wait().await;
        Ok(())
    }

    fn socks_address(&self) -> String {
        format!("127.0.0.1:{}", self.socks_port)
    }
    fn http_address(&self) -> String {
        format!("127.0.0.1:{}", self.http_port)
    }
}

fn local_port(listener: &TcpListener) -> Result<u16, DuneError> {
    Ok(listener.local_addr().map_err(engine_io)?.port())
}

fn engine_io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

fn minimal_child_environment(command: &mut Command) {
    command.env_clear();
    #[cfg(any(unix, target_os = "android"))]
    command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    #[cfg(target_os = "android")]
    for name in ["ANDROID_DATA", "ANDROID_ROOT", "LD_LIBRARY_PATH"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("PATH", PathBuf::from(&root).join("System32"));
        command.env("SystemRoot", root);
    }
}

fn default_binary_path() -> PathBuf {
    let name = if cfg!(windows) { "xray.exe" } else { "xray" };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.join("sidecar").join(name)))
        .unwrap_or_else(|| Path::new("sidecar").join(name))
}

impl Drop for XraySession {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.try_lock() {
            let _ = child.start_kill();
        }
    }
}
