use crate::build_singbox_config;
use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, ServerConfig, TrafficSample};
use dune_xray::{ProxyEngine, ProxySession};
use std::io::Write;
use std::{
    net::TcpListener,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    process::{Child, Command},
    time::sleep,
};
use tonic::transport::{Channel, Endpoint};

use dune_xray::stats_singbox::{stats_service_client::StatsServiceClient, QueryStatsRequest};

#[derive(Debug, Clone)]
pub struct SingBoxEngine {
    binary: PathBuf,
    probe_url: String,
}

impl SingBoxEngine {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            binary: path.into(),
            probe_url: "https://cp.cloudflare.com/generate_204".into(),
        }
    }
    pub fn from_environment() -> Self {
        let name = if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        };
        Self::new(
            std::env::var_os("DUNE_SINGBOX_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|p| p.join("sidecar").join(name)))
                        .unwrap_or_else(|| PathBuf::from(name))
                }),
        )
    }
}

#[async_trait]
impl ProxyEngine for SingBoxEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        if !self.binary.exists() {
            return Err(DuneError::Engine(format!("sing-box was not found at {}. Run scripts/fetch-sing-box.sh or set DUNE_SINGBOX_PATH.", self.binary.display())));
        }
        let mixed = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let api = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let mixed_port = local_port(&mixed)?;
        let api_port = local_port(&api)?;
        let config = build_singbox_config(
            server,
            rules,
            default_proxy,
            bypass_lan,
            mixed_port,
            api_port,
        )?;
        let bytes =
            serde_json::to_vec(&config).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        let mut config_file =
            tempfile::NamedTempFile::new().map_err(|e| DuneError::Engine(e.to_string()))?;
        config_file
            .write_all(&bytes)
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(config_file.path(), std::fs::Permissions::from_mode(0o600))
                .map_err(|e| DuneError::Engine(e.to_string()))?;
        }
        // Reservations must be released before the sidecar binds them.
        drop((mixed, api));
        let child = Command::new(&self.binary)
            .arg("run")
            .arg("-c")
            .arg(config_file.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| DuneError::Engine(format!("cannot start sing-box: {e}")))?;
        let mut session = SingBoxSession {
            child: Some(child),
            mixed_port,
            api_port,
            probe_url: self.probe_url.clone(),
            _config_file: Some(config_file),
        };
        let mut last = None;
        for _ in 0..25 {
            sleep(Duration::from_millis(120)).await;
            if session
                .child
                .as_mut()
                .unwrap()
                .try_wait()
                .ok()
                .flatten()
                .is_some()
            {
                return Err(DuneError::Engine(
                    "sing-box exited while reading its configuration".into(),
                ));
            }
            match session.traffic().await {
                Ok(_) => return Ok(Box::new(session)),
                Err(e) => last = Some(e),
            }
        }
        let _ = session.stop().await;
        Err(last
            .unwrap_or_else(|| DuneError::Engine("sing-box stats API did not become ready".into())))
    }
}

struct SingBoxSession {
    child: Option<Child>,
    mixed_port: u16,
    api_port: u16,
    probe_url: String,
    _config_file: Option<tempfile::NamedTempFile>,
}

impl SingBoxSession {
    async fn client(&self) -> Result<StatsServiceClient<Channel>, DuneError> {
        let channel = Endpoint::from_shared(format!("http://127.0.0.1:{}", self.api_port))
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2))
            .connect()
            .await
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        Ok(StatsServiceClient::new(channel))
    }
}

#[async_trait]
impl ProxySession for SingBoxSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        let response = self
            .client()
            .await?
            .query_stats(QueryStatsRequest {
                pattern: "inbound>>>".into(),
                reset: false,
            })
            .await
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .into_inner();
        let mut sample = TrafficSample::default();
        for stat in response.stat {
            let value = u64::try_from(stat.value).unwrap_or(0);
            if stat.name.starts_with("inbound>>>dune-mixed>>>") && stat.name.ends_with(">>>uplink")
            {
                sample.upload_bytes = value;
            }
            if stat.name.starts_with("inbound>>>dune-mixed>>>")
                && stat.name.ends_with(">>>downlink")
            {
                sample.download_bytes = value;
            }
        }
        Ok(sample)
    }
    async fn probe(&self) -> Result<u32, DuneError> {
        let client = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.mixed_port))
                    .map_err(|e| DuneError::Engine(e.to_string()))?,
            )
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        let start = Instant::now();
        let status = client
            .get(&self.probe_url)
            .send()
            .await
            .map_err(|e| DuneError::Engine(format!("proxy connectivity check failed: {e}")))?
            .status();
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "connectivity check returned HTTP {status}"
            )));
        }
        Ok(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }
    async fn stop(&mut self) -> Result<(), DuneError> {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                child
                    .kill()
                    .await
                    .map_err(|e| DuneError::Engine(e.to_string()))?;
            }
            let _ = child.wait().await;
        }
        Ok(())
    }
    fn socks_address(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }
    fn http_address(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }
}

impl Drop for SingBoxSession {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}
fn local_port(listener: &TcpListener) -> Result<u16, DuneError> {
    Ok(listener.local_addr().map_err(engine_io)?.port())
}

fn engine_io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}
