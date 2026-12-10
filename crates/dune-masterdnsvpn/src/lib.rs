use async_trait::async_trait;
use dune_config::MasterDnsProfile;
use dune_domain::{DuneError, EngineKind, Protocol, RouteRule, ServerConfig, TrafficSample};
use dune_xray::{ProxyEngine, ProxySession};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::{Child, Command},
    time::sleep,
};

#[derive(Debug, Clone)]
pub struct MasterDnsVpnEngine {
    binary: PathBuf,
    probe_url: String,
    fd_control_socket: Option<String>,
}

impl MasterDnsVpnEngine {
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            probe_url: "https://cp.cloudflare.com/generate_204".into(),
            fd_control_socket: None,
        }
    }

    pub fn from_environment() -> Self {
        let mut engine = Self::new(
            std::env::var_os("DUNE_MASTERDNSVPN_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(default_binary_path),
        );
        engine.fd_control_socket = std::env::var("DUNE_MASTERDNSVPN_FD_CONTROL_SOCKET")
            .ok()
            .filter(|path| !path.trim().is_empty());
        engine
    }

    pub fn with_probe_url(mut self, url: impl Into<String>) -> Self {
        self.probe_url = url.into();
        self
    }

    /// Socket the upstream client sends outbound socket FDs to so the host
    /// platform can protect them (Android VpnService.protect). Must be an
    /// absolute path: the client runs with its temp directory as cwd.
    pub fn with_fd_control_socket(mut self, path: impl Into<String>) -> Self {
        self.fd_control_socket = Some(path.into());
        self
    }

    fn validate_fd_control(&self) -> Result<(), DuneError> {
        if let Some(path) = self.fd_control_socket.as_deref() {
            if path.trim().is_empty() || !Path::new(path).is_absolute() {
                return Err(DuneError::InvalidConfig(
                    "MasterDnsVPN FD control socket must be an absolute path".into(),
                ));
            }
        }
        #[cfg(target_os = "android")]
        if self.fd_control_socket.is_none() {
            // Without FD protection the upstream packets re-enter the app's
            // own TUN and loop; fail loudly instead of reporting a tunnel
            // that can never carry traffic.
            return Err(DuneError::UnsupportedPlatform(
                "MasterDnsVPN on Android requires an FD control socket for VpnService.protect",
            ));
        }
        Ok(())
    }

    fn validate_binary(&self) -> Result<(), DuneError> {
        if self.binary.as_os_str().is_empty() || !self.binary.is_file() {
            return Err(DuneError::Engine(format!(
                "MasterDnsVPN client was not found at {}. Set DUNE_MASTERDNSVPN_PATH or run scripts/build-masterdnsvpn.sh.",
                self.binary.display()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyEngine for MasterDnsVpnEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        _: &[RouteRule],
        _: bool,
        _: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        if server.engine != EngineKind::MasterDnsVpn || server.protocol != Protocol::MasterDnsVpn {
            return Err(DuneError::InvalidConfig(
                "server is not a MasterDnsVPN profile".into(),
            ));
        }
        self.validate_fd_control()?;
        self.validate_binary()?;
        let profile = MasterDnsProfile::from_uri(&server.payload)?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let port = listener.local_addr().map_err(engine_io)?.port();
        let directory = tempfile::Builder::new()
            .prefix("dune-masterdnsvpn-")
            .tempdir()
            .map_err(engine_io)?;
        let config = client_config(&profile, port, self.fd_control_socket.as_deref());
        let config_path = directory.path().join("client_config.toml");
        let resolvers_path = directory.path().join("client_resolvers.txt");
        write_private(&config_path, config.as_bytes())?;
        write_private(
            &resolvers_path,
            format!("{}\n", profile.resolver).as_bytes(),
        )?;
        let mut command = Command::new(&self.binary);
        command
            .arg("-config")
            .arg(&config_path)
            .arg("-resolvers")
            .arg(&resolvers_path)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", directory.path())
            .env("LANG", "C")
            .current_dir(directory.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // Keep the selected port reserved while all configuration is written.
        drop(listener);
        let child = command.spawn().map_err(|error| {
            DuneError::Engine(format!("cannot start MasterDnsVPN client: {error}"))
        })?;
        let mut session = MasterDnsVpnSession {
            child: Some(child),
            directory: Some(directory),
            socks_port: port,
            probe_url: self.probe_url.clone(),
        };
        for _ in 0..60 {
            sleep(Duration::from_millis(250)).await;
            if let Some(status) = session
                .child
                .as_mut()
                .expect("child present")
                .try_wait()
                .map_err(engine_io)?
            {
                let _ = session.stop().await;
                return Err(DuneError::Engine(format!(
                    "MasterDnsVPN client exited during startup ({status})"
                )));
            }
            if session.socks_ready().await {
                return Ok(Box::new(session));
            }
        }
        let _ = session.stop().await;
        Err(DuneError::Engine(
            "MasterDnsVPN SOCKS listener did not become ready".into(),
        ))
    }
}

pub struct MasterDnsVpnSession {
    child: Option<Child>,
    directory: Option<TempDir>,
    socks_port: u16,
    probe_url: String,
}

impl MasterDnsVpnSession {
    async fn socks_ready(&self) -> bool {
        tokio::time::timeout(Duration::from_millis(500), async {
            let mut stream = TcpStream::connect(("127.0.0.1", self.socks_port))
                .await
                .ok()?;
            stream.write_all(&[5, 1, 0]).await.ok()?;
            let mut response = [0_u8; 2];
            stream.read_exact(&mut response).await.ok()?;
            (response == [5, 0]).then_some(())
        })
        .await
        .ok()
        .flatten()
        .is_some()
    }
}

#[async_trait]
impl ProxySession for MasterDnsVpnSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        // ProxySession::traffic already has a distinct error channel. Use it:
        // upstream has no authenticated per-user byte-statistics API, so a zero
        // sample would falsely look like a real measurement of an idle tunnel.
        Err(DuneError::UnsupportedPlatform(
            "MasterDnsVPN does not provide authenticated traffic counters",
        ))
    }

    async fn probe(&self) -> Result<u32, DuneError> {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.socks_port))
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let started = Instant::now();
        let status = client
            .get(&self.probe_url)
            .send()
            .await
            .map_err(|error| {
                DuneError::Engine(format!("MasterDnsVPN connectivity check failed: {error}"))
            })?
            .status();
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "MasterDnsVPN connectivity check returned HTTP {status}"
            )));
        }
        Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }

    async fn stop(&mut self) -> Result<(), DuneError> {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().map_err(engine_io)?.is_none() {
                child.kill().await.map_err(engine_io)?;
            }
            let _ = child.wait().await;
        }
        self.directory.take();
        Ok(())
    }

    fn socks_address(&self) -> String {
        format!("127.0.0.1:{}", self.socks_port)
    }

    fn http_address(&self) -> String {
        // The legacy trait uses String rather than Option<String>. Empty is the
        // explicit unavailable value: MasterDnsVPN starts no HTTP proxy, and
        // system-proxy integration must reject it instead of sending HTTP to a
        // SOCKS listener. SOCKS/TUN operation remains available.
        String::new()
    }
}

impl Drop for MasterDnsVpnSession {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

fn client_config(profile: &MasterDnsProfile, port: u16, fd_control: Option<&str>) -> String {
    let domains = profile
        .domains
        .iter()
        .map(|domain| format!("\"{domain}\""))
        .collect::<Vec<_>>()
        .join(",");
    let fd_control = fd_control
        .filter(|path| !path.trim().is_empty())
        .map(|path| format!("FD_CONTROL_UNIX_SOCKET = \"{}\"\n", escape_toml(path)))
        .unwrap_or_default();
    format!(
        "DOMAINS = [{domains}]\n\
DATA_ENCRYPTION_METHOD = 5\n\
ENCRYPTION_KEY = \"{}\"\n\
PROTOCOL_TYPE = \"SOCKS5\"\n\
LISTEN_IP = \"127.0.0.1\"\n\
LISTEN_PORT = {port}\n\
SOCKS5_AUTH = false\n\
LOCAL_DNS_ENABLED = false\n\
MICRO_BURST_TEST_ENABLED = false\n\
AUTO_SAVE_RANKED_RESOLVERS = false\n\
INTERACTIVE_STATS_ENABLED = false\n\
{fd_control}\
LOG_LEVEL = \"WARN\"\n",
        profile.key
    )
}

fn escape_toml(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), DuneError> {
    // Create owner-only atomically: chmod-after-write would briefly expose
    // the encryption key under the process umask.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(engine_io)?;
    std::io::Write::write_all(&mut file, bytes).map_err(engine_io)?;
    std::io::Write::flush(&mut file).map_err(engine_io)?;
    Ok(())
}

fn default_binary_path() -> PathBuf {
    let name = if cfg!(windows) {
        "masterdnsvpn-client.exe"
    } else {
        "masterdnsvpn-client"
    };
    std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.parent()
                .map(|parent| parent.join("sidecar").join(name))
        })
        .unwrap_or_else(|| Path::new("sidecar").join(name))
}

fn engine_io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde_json::json;

    fn offline_session() -> MasterDnsVpnSession {
        MasterDnsVpnSession {
            child: None,
            directory: None,
            socks_port: 18000,
            probe_url: String::new(),
        }
    }

    #[tokio::test]
    async fn unavailable_http_and_traffic_are_not_fake_measurements() {
        let session = offline_session();
        assert_eq!(session.http_address(), "");
        assert_ne!(session.http_address(), session.socks_address());
        assert!(matches!(
            session.traffic().await,
            Err(DuneError::UnsupportedPlatform(_))
        ));
    }

    #[tokio::test]
    async fn readiness_requires_a_socks5_noauth_response() {
        async fn check(response: [u8; 2]) -> bool {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let mut session = offline_session();
            session.socks_port = listener.local_addr().unwrap().port();
            let peer = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut negotiation = [0_u8; 3];
                stream.read_exact(&mut negotiation).await.unwrap();
                assert_eq!(negotiation, [5, 1, 0]);
                stream.write_all(&response).await.unwrap();
            });
            let ready = session.socks_ready().await;
            peer.await.unwrap();
            ready
        }
        assert!(!check([5, 1]).await);
        assert!(check([5, 0]).await);
    }

    #[test]
    fn fd_control_socket_must_be_absolute_and_empty_is_omitted() {
        let relative = MasterDnsVpnEngine::new("unused").with_fd_control_socket("fd.sock");
        assert!(matches!(
            relative.validate_fd_control(),
            Err(DuneError::InvalidConfig(_))
        ));
        let blank = MasterDnsVpnEngine::new("unused").with_fd_control_socket("  ");
        assert!(matches!(
            blank.validate_fd_control(),
            Err(DuneError::InvalidConfig(_))
        ));
        #[cfg(not(target_os = "android"))]
        {
            let unset = MasterDnsVpnEngine::new("unused");
            assert!(unset.validate_fd_control().is_ok());
        }

        let payload = json!({
            "schema":"dune.masterdnsvpn.v1","domains":["d.mezd.ir"],
            "resolvers":["203.0.113.10:23456"],
            "encryption":{"id":5,"key":"a".repeat(32)}
        });
        let uri = format!(
            "masterdnsvpn://{}",
            URL_SAFE_NO_PAD.encode(payload.to_string())
        );
        let profile = MasterDnsProfile::from_uri(&uri).unwrap();
        assert!(!client_config(&profile, 18000, Some("")).contains("FD_CONTROL_UNIX_SOCKET"));
    }

    #[cfg(unix)]
    #[test]
    fn private_config_files_are_owner_only_from_creation() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client_config.toml");
        write_private(&path, b"ENCRYPTION_KEY = \"secret\"").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // create_new semantics: a second write must not silently truncate.
        assert!(write_private(&path, b"overwrite").is_err());
    }

    #[test]
    fn generates_real_socks5_client_configuration() {
        let payload = json!({
            "schema":"dune.masterdnsvpn.v1","domains":["d.mezd.ir"],
            "resolvers":["203.0.113.10:23456"],
            "encryption":{"id":5,"key":"a".repeat(32)}
        });
        let uri = format!(
            "masterdnsvpn://{}",
            URL_SAFE_NO_PAD.encode(payload.to_string())
        );
        let profile = MasterDnsProfile::from_uri(&uri).unwrap();
        let config = client_config(&profile, 18000, Some("/run/dune/fd.sock"));
        assert!(config.contains("DATA_ENCRYPTION_METHOD = 5"));
        assert!(config.contains("LISTEN_PORT = 18000"));
        assert!(config.contains("FD_CONTROL_UNIX_SOCKET = \"/run/dune/fd.sock\""));
        assert!(config.contains("LOG_LEVEL = \"WARN\""));
    }
}
