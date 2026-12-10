use crate::{HelperRequest, HelperResponse, HELPER_PROTOCOL_VERSION, MAX_HELPER_FRAME};
use async_trait::async_trait;
use dune_core::{NetworkController, ProxyEndpoint};
use dune_domain::{DuneError, RoutingMode};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    process::Command,
    sync::Mutex as AsyncMutex,
    time::timeout,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const GSETTINGS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct ProxyBackup {
    mode: String,
    http_host: String,
    http_port: String,
    https_host: String,
    https_port: String,
    socks_host: String,
    socks_port: String,
    ignores: String,
}

#[derive(Clone)]
pub struct LinuxNetwork {
    backup: Arc<Mutex<Option<ProxyBackup>>>,
    backup_path: Arc<std::sync::RwLock<Option<PathBuf>>>,
    helper_socket: Arc<std::sync::RwLock<PathBuf>>,
    active_mode: Arc<Mutex<Option<RoutingMode>>>,
    operation: Arc<AsyncMutex<()>>,
}

impl Default for LinuxNetwork {
    fn default() -> Self {
        Self {
            backup: Arc::new(Mutex::new(None)),
            backup_path: Arc::new(std::sync::RwLock::new(None)),
            helper_socket: Arc::new(std::sync::RwLock::new(PathBuf::from(
                "/run/dune/helper.sock",
            ))),
            active_mode: Arc::new(Mutex::new(None)),
            operation: Arc::new(AsyncMutex::new(())),
        }
    }
}

impl LinuxNetwork {
    #[allow(dead_code)]
    pub fn with_helper_socket(self, path: PathBuf) -> Self {
        *self.helper_socket.write().unwrap() = path;
        self
    }

    #[cfg(test)]
    fn with_backup_path(self, path: PathBuf) -> Self {
        *self.backup_path.write().unwrap() = Some(path);
        self
    }

    async fn helper(&self, request: HelperRequest) -> Result<HelperResponse, DuneError> {
        request.validate().map_err(DuneError::Engine)?;
        let path = self.helper_socket.read().unwrap().clone();
        let stream = timeout(CONNECT_TIMEOUT, UnixStream::connect(&path))
            .await
            .map_err(|_| DuneError::Engine("timed out connecting to Dune privileged helper".into()))?
            .map_err(|e| DuneError::Engine(format!("Dune privileged helper is unavailable at {}: {e}. Install/start dune-linux-helper.", path.display())))?;
        helper_exchange(stream, request, WRITE_TIMEOUT, RESPONSE_TIMEOUT).await
    }

    async fn gsettings(args: &[&str]) -> Result<String, DuneError> {
        let output = timeout(
            GSETTINGS_TIMEOUT,
            Command::new("gsettings")
                .args(args)
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .map_err(|_| DuneError::Engine("gsettings operation timed out".into()))?
        .map_err(|e| {
            DuneError::UnsupportedPlatform(if e.kind() == ErrorKind::NotFound {
                "GNOME gsettings is not available; use TUN mode"
            } else {
                "cannot execute gsettings"
            })
        })?;
        if !output.status.success() {
            return Err(DuneError::Engine(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn backup_file(&self) -> Result<PathBuf, DuneError> {
        if let Some(path) = self.backup_path.read().unwrap().clone() {
            return Ok(path);
        }
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })
            .ok_or_else(|| {
                DuneError::Storage("cannot locate durable proxy backup directory".into())
            })?;
        Ok(base.join("dune/system-proxy-backup.json"))
    }

    fn load_backup(&self) -> Result<Option<ProxyBackup>, DuneError> {
        if let Some(backup) = self.backup.lock().clone() {
            return Ok(Some(backup));
        }
        let path = self.backup_file()?;
        match std::fs::read(&path) {
            Ok(bytes) => {
                let backup = serde_json::from_slice::<ProxyBackup>(&bytes).map_err(|error| {
                    DuneError::Storage(format!(
                        "cannot decode durable proxy backup {}: {error}",
                        path.display()
                    ))
                })?;
                *self.backup.lock() = Some(backup.clone());
                Ok(Some(backup))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(DuneError::Storage(format!(
                "cannot read durable proxy backup {}: {error}",
                path.display()
            ))),
        }
    }

    fn persist_backup(&self, backup: &ProxyBackup) -> Result<(), DuneError> {
        let path = self.backup_file()?;
        persist_backup(&path, backup)?;
        *self.backup.lock() = Some(backup.clone());
        Ok(())
    }

    fn clear_backup(&self) -> Result<(), DuneError> {
        let path = self.backup_file()?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DuneError::Storage(format!(
                    "cannot remove restored proxy backup {}: {error}",
                    path.display()
                )))
            }
        }
        *self.backup.lock() = None;
        Ok(())
    }

    async fn capture_backup() -> Result<ProxyBackup, DuneError> {
        Ok(ProxyBackup {
            mode: Self::gsettings(&["get", "org.gnome.system.proxy", "mode"]).await?,
            http_host: Self::gsettings(&["get", "org.gnome.system.proxy.http", "host"]).await?,
            http_port: Self::gsettings(&["get", "org.gnome.system.proxy.http", "port"]).await?,
            https_host: Self::gsettings(&["get", "org.gnome.system.proxy.https", "host"]).await?,
            https_port: Self::gsettings(&["get", "org.gnome.system.proxy.https", "port"]).await?,
            socks_host: Self::gsettings(&["get", "org.gnome.system.proxy.socks", "host"]).await?,
            socks_port: Self::gsettings(&["get", "org.gnome.system.proxy.socks", "port"]).await?,
            ignores: Self::gsettings(&["get", "org.gnome.system.proxy", "ignore-hosts"]).await?,
        })
    }

    async fn attach_system_proxy(
        &self,
        endpoint: &ProxyEndpoint,
        bypass_lan: bool,
    ) -> Result<(), DuneError> {
        let backup = match self.load_backup()? {
            Some(backup) => backup,
            None => {
                let backup = Self::capture_backup().await?;
                // Durability precedes the first mutation, so a new process can
                // recover after an application crash or power loss.
                self.persist_backup(&backup)?;
                backup
            }
        };
        let http = endpoint
            .http
            .parse::<std::net::SocketAddr>()
            .map_err(|_| DuneError::Engine("invalid HTTP endpoint".into()))?;
        let socks = endpoint
            .socks
            .parse::<std::net::SocketAddr>()
            .map_err(|_| DuneError::Engine("invalid SOCKS endpoint".into()))?;
        let http_host = http.ip().to_string();
        let http_port = http.port().to_string();
        let socks_host = socks.ip().to_string();
        let socks_port = socks.port().to_string();
        let ignores = if bypass_lan {
            "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '.local']"
        } else {
            "['localhost', '127.0.0.0/8', '::1']"
        };
        let result = async {
            for args in [
                vec![
                    "set",
                    "org.gnome.system.proxy.http",
                    "host",
                    http_host.as_str(),
                ],
                vec![
                    "set",
                    "org.gnome.system.proxy.http",
                    "port",
                    http_port.as_str(),
                ],
                vec![
                    "set",
                    "org.gnome.system.proxy.https",
                    "host",
                    http_host.as_str(),
                ],
                vec![
                    "set",
                    "org.gnome.system.proxy.https",
                    "port",
                    http_port.as_str(),
                ],
                vec![
                    "set",
                    "org.gnome.system.proxy.socks",
                    "host",
                    socks_host.as_str(),
                ],
                vec![
                    "set",
                    "org.gnome.system.proxy.socks",
                    "port",
                    socks_port.as_str(),
                ],
                vec!["set", "org.gnome.system.proxy", "ignore-hosts", ignores],
                vec!["set", "org.gnome.system.proxy", "mode", "'manual'"],
            ] {
                Self::gsettings(&args).await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            return match Self::restore_backup(&backup).await {
                Ok(()) => Err(error),
                Err(rollback) => Err(DuneError::Engine(format!(
                    "{error}; system proxy rollback also failed: {rollback}"
                ))),
            };
        }
        Ok(())
    }

    async fn restore_backup(backup: &ProxyBackup) -> Result<(), DuneError> {
        for args in [
            vec![
                "set",
                "org.gnome.system.proxy.http",
                "host",
                backup.http_host.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy.http",
                "port",
                backup.http_port.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy.https",
                "host",
                backup.https_host.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy.https",
                "port",
                backup.https_port.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy.socks",
                "host",
                backup.socks_host.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy.socks",
                "port",
                backup.socks_port.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy",
                "ignore-hosts",
                backup.ignores.as_str(),
            ],
            vec![
                "set",
                "org.gnome.system.proxy",
                "mode",
                backup.mode.as_str(),
            ],
        ] {
            Self::gsettings(&args).await?;
        }
        Ok(())
    }

    async fn detach_system_proxy(&self) -> Result<(), DuneError> {
        if let Some(backup) = self.load_backup()? {
            // Keep both memory and durable state until every value is restored.
            Self::restore_backup(&backup).await?;
            self.clear_backup()?;
        }
        Ok(())
    }

    async fn detach_tun(&self, intentional: bool) -> Result<(), DuneError> {
        let status = self
            .helper(HelperRequest::Status {
                version: HELPER_PROTOCOL_VERSION,
            })
            .await;
        match status {
            Ok(response) if response.ok => {}
            Ok(response) => {
                return Err(DuneError::Engine(
                    response
                        .message
                        .unwrap_or_else(|| "helper status failed".into()),
                ))
            }
            Err(error) if intentional => return Err(error),
            Err(_) => return Ok(()),
        }
        let response = self
            .helper(HelperRequest::Detach {
                version: HELPER_PROTOCOL_VERSION,
                intentional,
            })
            .await;
        match response {
            Ok(response) if response.ok => Ok(()),
            Ok(response) => Err(DuneError::Engine(response.message.unwrap_or_default())),
            Err(error) if intentional => Err(error),
            _ => Ok(()),
        }
    }
}

#[async_trait]
impl NetworkController for LinuxNetwork {
    async fn attach(
        &self,
        endpoint: &ProxyEndpoint,
        mode: RoutingMode,
        kill_switch: bool,
        bypass_lan: bool,
    ) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        let result = match mode {
            RoutingMode::SystemProxy => {
                if *self.active_mode.lock() == Some(RoutingMode::Tun) {
                    self.detach_tun(true).await?;
                }
                self.attach_system_proxy(endpoint, bypass_lan).await
            }
            RoutingMode::Tun => {
                // Recover a system proxy left by an earlier process before
                // enabling TUN. Status also distinguishes a live old router
                // from stale firewall state after a helper restart.
                self.detach_system_proxy().await?;
                let status = self
                    .helper(HelperRequest::Status {
                        version: HELPER_PROTOCOL_VERSION,
                    })
                    .await?;
                if !status.ok {
                    Err(DuneError::Engine(
                        status
                            .message
                            .unwrap_or_else(|| "helper status failed".into()),
                    ))
                } else {
                    let response = self
                        .helper(HelperRequest::Attach {
                            version: HELPER_PROTOCOL_VERSION,
                            socks: endpoint.socks.clone(),
                            server_address: endpoint.server_address.clone(),
                            server_port: endpoint.server_port,
                            kill_switch,
                            bypass_lan,
                            rules: endpoint.rules.clone(),
                            default_proxy: endpoint.default_proxy,
                        })
                        .await?;
                    if response.ok {
                        Ok(())
                    } else {
                        Err(DuneError::Engine(
                            response
                                .message
                                .unwrap_or_else(|| "helper attach failed".into()),
                        ))
                    }
                }
            }
        };
        if result.is_ok() {
            *self.active_mode.lock() = Some(mode);
        }
        result
    }

    async fn detach(&self, intentional: bool) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        let active_mode = *self.active_mode.lock();
        let result = match active_mode {
            Some(RoutingMode::SystemProxy) => self.detach_system_proxy().await,
            Some(RoutingMode::Tun) => self.detach_tun(intentional).await,
            None => {
                // A fresh process has no in-memory mode. Recover both durable
                // proxy state and any privileged helper/firewall state.
                self.detach_system_proxy().await?;
                match self
                    .helper(HelperRequest::Status {
                        version: HELPER_PROTOCOL_VERSION,
                    })
                    .await
                {
                    Ok(status) if status.ok => match self
                        .helper(HelperRequest::Detach {
                            version: HELPER_PROTOCOL_VERSION,
                            intentional,
                        })
                        .await
                    {
                        Ok(response) if response.ok => Ok(()),
                        Ok(response) => {
                            Err(DuneError::Engine(response.message.unwrap_or_default()))
                        }
                        Err(error) if intentional => Err(error),
                        Err(_) => Ok(()),
                    },
                    Ok(_) | Err(_) if !intentional => Ok(()),
                    Ok(status) => Err(DuneError::Engine(status.message.unwrap_or_default())),
                    Err(_) => Ok(()), // No active mode and no helper means nothing to detach.
                }
            }
        };
        if result.is_ok() {
            *self.active_mode.lock() = None;
        }
        result
    }
}

async fn helper_exchange(
    mut stream: UnixStream,
    request: HelperRequest,
    write_timeout: Duration,
    response_timeout: Duration,
) -> Result<HelperResponse, DuneError> {
    request.validate().map_err(DuneError::Engine)?;
    let payload = serde_json::to_vec(&request).map_err(|e| DuneError::Engine(e.to_string()))?;
    if payload.len() > MAX_HELPER_FRAME {
        return Err(DuneError::Engine("helper request is too large".into()));
    }
    timeout(write_timeout, async {
        stream.write_u32_le(payload.len() as u32).await?;
        stream.write_all(&payload).await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| DuneError::Engine("timed out writing helper request".into()))?
    .map_err(|e| DuneError::Engine(e.to_string()))?;
    let length = timeout(response_timeout, stream.read_u32_le())
        .await
        .map_err(|_| DuneError::Engine("timed out waiting for helper response".into()))?
        .map_err(|e| DuneError::Engine(e.to_string()))? as usize;
    if length > MAX_HELPER_FRAME {
        return Err(DuneError::Engine("oversized helper response".into()));
    }
    let mut response = vec![0; length];
    timeout(response_timeout, stream.read_exact(&mut response))
        .await
        .map_err(|_| DuneError::Engine("timed out reading helper response".into()))?
        .map_err(|e| DuneError::Engine(e.to_string()))?;
    serde_json::from_slice(&response).map_err(|e| DuneError::Engine(e.to_string()))
}

fn persist_backup(path: &Path, backup: &ProxyBackup) -> Result<(), DuneError> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| DuneError::Storage("proxy backup path has no parent".into()))?;
    std::fs::create_dir_all(parent).map_err(|error| DuneError::Storage(error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| DuneError::Storage(error.to_string()))?;
    }
    let bytes =
        serde_json::to_vec(backup).map_err(|error| DuneError::Storage(error.to_string()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| DuneError::Storage(error.to_string()))?
        .as_nanos();
    let temporary = path.with_extension(format!("json.tmp-{}-{nonce}", std::process::id()));
    let result = (|| -> Result<(), DuneError> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        std::fs::rename(&temporary, path).map_err(|error| DuneError::Storage(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| DuneError::Storage(error.to_string()))?;
            std::fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| DuneError::Storage(error.to_string()))?;
        }
        Ok(())
    })();
    if result.is_err() {
        std::fs::remove_file(temporary).ok();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn durable_backup_roundtrip_includes_https() {
        let directory = test_directory("backup");
        let path = directory.join("state/proxy.json");
        let backup = ProxyBackup {
            mode: "'manual'".into(),
            http_host: "'old-http'".into(),
            http_port: "80".into(),
            https_host: "'old-https'".into(),
            https_port: "443".into(),
            socks_host: "'old-socks'".into(),
            socks_port: "1080".into(),
            ignores: "['old-ignore']".into(),
        };
        persist_backup(&path, &backup).unwrap();
        let decoded: ProxyBackup = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(decoded, backup);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn helper_response_has_a_bounded_deadline() {
        let directory = test_directory("deadline");
        let path = directory.join("helper.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (_stream, _) = listener.accept().await.unwrap();
        let result = helper_exchange(
            client,
            HelperRequest::Status {
                version: HELPER_PROTOCOL_VERSION,
            },
            Duration::from_millis(100),
            Duration::from_millis(25),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("timed out"));
        drop(_stream);
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn fresh_process_detach_uses_status_then_cleans_helper() {
        let directory = test_directory("recovery");
        let path = directory.join("helper.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let mut operations = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let length = stream.read_u32_le().await.unwrap() as usize;
                let mut bytes = vec![0; length];
                stream.read_exact(&mut bytes).await.unwrap();
                let request: HelperRequest = serde_json::from_slice(&bytes).unwrap();
                operations.push(match request {
                    HelperRequest::Status { .. } => "status",
                    HelperRequest::Detach { .. } => "detach",
                    HelperRequest::Attach { .. } => "attach",
                });
                let response = serde_json::to_vec(&HelperResponse::ok(false)).unwrap();
                stream.write_u32_le(response.len() as u32).await.unwrap();
                stream.write_all(&response).await.unwrap();
            }
            operations
        });
        let network = LinuxNetwork::default()
            .with_helper_socket(path)
            .with_backup_path(directory.join("no-proxy-backup.json"));
        network.detach(true).await.unwrap();
        assert_eq!(server.await.unwrap(), vec!["status", "detach"]);
        std::fs::remove_dir_all(directory).ok();
    }

    static ENVIRONMENT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct EnvironmentRestore {
        path: Option<std::ffi::OsString>,
        log: Option<std::ffi::OsString>,
    }

    impl EnvironmentRestore {
        fn install(log: &Path) -> Self {
            let previous = Self {
                path: std::env::var_os("PATH"),
                log: std::env::var_os("DUNE_GSETTINGS_LOG"),
            };
            std::env::set_var(
                "PATH",
                format!(
                    "{}:{}",
                    log.parent().unwrap().display(),
                    previous
                        .path
                        .as_deref()
                        .unwrap_or_default()
                        .to_string_lossy()
                ),
            );
            std::env::set_var("DUNE_GSETTINGS_LOG", log);
            previous
        }
    }

    impl Drop for EnvironmentRestore {
        fn drop(&mut self) {
            match &self.path {
                Some(value) => std::env::set_var("PATH", value),
                None => std::env::remove_var("PATH"),
            }
            match &self.log {
                Some(value) => std::env::set_var("DUNE_GSETTINGS_LOG", value),
                None => std::env::remove_var("DUNE_GSETTINGS_LOG"),
            }
        }
    }

    #[tokio::test]
    async fn fresh_process_restores_https_from_durable_backup() {
        let _lock = ENVIRONMENT_LOCK.lock().await;
        let directory = test_directory("https-restore");
        let log = directory.join("gsettings.log");
        write_gsettings_mock(
            &directory,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$DUNE_GSETTINGS_LOG\"\n",
        );
        let _environment = EnvironmentRestore::install(&log);
        let backup_path = directory.join("state/proxy.json");
        let backup = sample_backup();
        persist_backup(&backup_path, &backup).unwrap();
        let network = LinuxNetwork::default().with_backup_path(backup_path.clone());
        network.detach_system_proxy().await.unwrap();
        let commands = std::fs::read_to_string(&log).unwrap();
        assert!(commands.contains("org.gnome.system.proxy.https host 'old-https'"));
        assert!(commands.contains("org.gnome.system.proxy.https port 443"));
        assert!(!backup_path.exists());
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn failed_restore_retains_durable_backup_for_retry() {
        let _lock = ENVIRONMENT_LOCK.lock().await;
        let directory = test_directory("restore-failure");
        let log = directory.join("gsettings.log");
        write_gsettings_mock(
            &directory,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$DUNE_GSETTINGS_LOG\"\ncase \"$*\" in *org.gnome.system.proxy.https*) echo simulated >&2; exit 1;; esac\n",
        );
        let _environment = EnvironmentRestore::install(&log);
        let backup_path = directory.join("state/proxy.json");
        persist_backup(&backup_path, &sample_backup()).unwrap();
        let network = LinuxNetwork::default().with_backup_path(backup_path.clone());
        assert!(network.detach_system_proxy().await.is_err());
        assert!(backup_path.exists());
        assert_eq!(network.load_backup().unwrap(), Some(sample_backup()));
        std::fs::remove_dir_all(directory).ok();
    }

    fn sample_backup() -> ProxyBackup {
        ProxyBackup {
            mode: "'manual'".into(),
            http_host: "'old-http'".into(),
            http_port: "80".into(),
            https_host: "'old-https'".into(),
            https_port: "443".into(),
            socks_host: "'old-socks'".into(),
            socks_port: "1080".into(),
            ignores: "['old-ignore']".into(),
        }
    }

    fn write_gsettings_mock(directory: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = directory.join("gsettings");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn test_directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "dune-platform-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}
