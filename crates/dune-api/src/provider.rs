use async_trait::async_trait;
use dune_domain::{DuneError, ServerConfig};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(crate) const UNCHANGED_SOURCE: &str = "public://not-modified";
pub(crate) const EMPTY_SOURCE: &str = "public://empty";

#[derive(Debug, Clone)]
pub struct PublicConfigSnapshot {
    pub servers: Vec<ServerConfig>,
    pub etag: Option<String>,
    pub source_url: String,
}

/// The outcome of an individual provider request. `NotModified` never carries
/// an authoritative empty server list, while `Empty` is a successful 204-style
/// response and must not be mistaken for a validator hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicConfigStatus {
    Fresh,
    NotModified,
    Empty,
}

impl PublicConfigSnapshot {
    pub fn status(&self) -> PublicConfigStatus {
        if !self.servers.is_empty() {
            PublicConfigStatus::Fresh
        } else if self.source_url == EMPTY_SOURCE {
            PublicConfigStatus::Empty
        } else {
            // Empty snapshots historically represented a cold 304. Keep that
            // wire-compatible for third-party implementations of the trait.
            PublicConfigStatus::NotModified
        }
    }

    pub fn not_modified(etag: Option<String>) -> Self {
        Self {
            servers: Vec::new(),
            etag,
            source_url: UNCHANGED_SOURCE.into(),
        }
    }

    pub fn empty() -> Self {
        Self {
            servers: Vec::new(),
            etag: None,
            source_url: EMPTY_SOURCE.into(),
        }
    }
}

#[async_trait]
pub trait PublicConfigProvider: Send + Sync {
    async fn fetch(&self, previous_etag: Option<&str>) -> Result<PublicConfigSnapshot, DuneError>;
}

/// Fetches both real providers concurrently and keeps their validated caches
/// independent. A failed or cold-unchanged provider cannot erase its peer's
/// fresh data, and a later failure does not discard an earlier success.
pub struct CompositePublicProvider {
    jumpjump: Arc<dyn PublicConfigProvider>,
    lantern: Arc<dyn PublicConfigProvider>,
    jumpjump_cache: parking_lot::RwLock<Option<PublicConfigSnapshot>>,
    lantern_cache: parking_lot::RwLock<Option<PublicConfigSnapshot>>,
}

impl CompositePublicProvider {
    pub fn new(
        jumpjump: Arc<dyn PublicConfigProvider>,
        lantern: Arc<dyn PublicConfigProvider>,
    ) -> Self {
        Self {
            jumpjump,
            lantern,
            jumpjump_cache: parking_lot::RwLock::new(None),
            lantern_cache: parking_lot::RwLock::new(None),
        }
    }
}

#[async_trait]
impl PublicConfigProvider for CompositePublicProvider {
    async fn fetch(&self, _: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        let jumpjump_etag = self
            .jumpjump_cache
            .read()
            .as_ref()
            .and_then(|snapshot| snapshot.etag.clone());
        let lantern_etag = self
            .lantern_cache
            .read()
            .as_ref()
            .and_then(|snapshot| snapshot.etag.clone());
        let (jumpjump_result, lantern_result) = tokio::join!(
            self.jumpjump.fetch(jumpjump_etag.as_deref()),
            self.lantern.fetch(lantern_etag.as_deref())
        );

        update_cache(&self.jumpjump_cache, jumpjump_result.as_ref().ok());
        update_cache(&self.lantern_cache, lantern_result.as_ref().ok());

        let mut by_id = BTreeMap::new();
        for cache in [&self.jumpjump_cache, &self.lantern_cache] {
            if let Some(snapshot) = cache.read().as_ref() {
                for server in &snapshot.servers {
                    if let Some(previous) = by_id.get(&server.id) {
                        let previous: &ServerConfig = previous;
                        if previous.payload != server.payload || previous.source != server.source {
                            return Err(DuneError::InvalidConfig(
                                "public providers returned conflicting server IDs".into(),
                            ));
                        }
                        continue;
                    }
                    by_id.insert(server.id, server.clone());
                }
            }
        }
        if !by_id.is_empty() {
            let etag = composite_etag(&self.jumpjump_cache, &self.lantern_cache);
            return Ok(PublicConfigSnapshot {
                servers: by_id.into_values().collect(),
                etag,
                source_url: "jumpjump+lantern://merged".into(),
            });
        }

        let failed = jumpjump_result.is_err() || lantern_result.is_err();
        if failed {
            // Do not include remote response bodies, URLs or credentials from
            // either error in a combined diagnostic.
            return Err(DuneError::Engine(
                "public provider refresh failed and no cached configuration is available".into(),
            ));
        }
        let statuses = [
            jumpjump_result.as_ref().map(|value| value.status()),
            lantern_result.as_ref().map(|value| value.status()),
        ];
        if statuses
            .iter()
            .flatten()
            .any(|status| *status == PublicConfigStatus::Empty)
        {
            return Ok(PublicConfigSnapshot::empty());
        }
        let etag = composite_etag(&self.jumpjump_cache, &self.lantern_cache);
        Ok(PublicConfigSnapshot::not_modified(etag))
    }
}

fn update_cache(
    cache: &parking_lot::RwLock<Option<PublicConfigSnapshot>>,
    result: Option<&PublicConfigSnapshot>,
) {
    match result.map(PublicConfigSnapshot::status) {
        Some(PublicConfigStatus::Fresh) => {
            *cache.write() = result.cloned();
        }
        Some(PublicConfigStatus::Empty) => {
            *cache.write() = None;
        }
        Some(PublicConfigStatus::NotModified) => {
            let mut cache = cache.write();
            if let Some(cached) = cache.as_mut() {
                if result.and_then(|snapshot| snapshot.etag.as_ref()).is_some() {
                    cached.etag = result.and_then(|snapshot| snapshot.etag.clone());
                }
            } else {
                // Retain validators even when the process has no cached body.
                *cache = result.cloned();
            }
        }
        None => {}
    }
}

fn composite_etag(
    jumpjump: &parking_lot::RwLock<Option<PublicConfigSnapshot>>,
    lantern: &parking_lot::RwLock<Option<PublicConfigSnapshot>>,
) -> Option<String> {
    let jumpjump = jumpjump.read();
    let lantern = lantern.read();
    if jumpjump.is_none() && lantern.is_none() {
        return None;
    }
    Some(format!(
        "{}|{}",
        jumpjump
            .as_ref()
            .and_then(|snapshot| snapshot.etag.as_deref())
            .unwrap_or_default(),
        lantern
            .as_ref()
            .and_then(|snapshot| snapshot.etag.as_deref())
            .unwrap_or_default()
    ))
}

pub(crate) fn default_identity_path(file_name: &str) -> Result<PathBuf, DuneError> {
    // Android's JNI entry point currently does not pass Context.filesDir. The
    // embedding layer can supply that directory through DUNE_DATA_DIR without
    // assuming user 0 or changing the JNI signature. A later Android-agent
    // change should pass it explicitly when the JNI API is revised.
    if let Some(directory) = std::env::var_os("DUNE_DATA_DIR").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(directory).join(file_name));
    }
    let data = directories::ProjectDirs::from("org", "Dune", "Dune").ok_or_else(|| {
        #[cfg(target_os = "android")]
        let message = "application data directory unavailable; set DUNE_DATA_DIR to Context.filesDir (the current JNI signature does not provide it)";
        #[cfg(not(target_os = "android"))]
        let message = "application data directory unavailable";
        DuneError::Storage(message.into())
    })?;
    Ok(data.data_local_dir().join(file_name))
}

pub(crate) fn valid_identity_field(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != 0x7f)
}

/// Writes an identity through a restrictive, unique temporary file in the same
/// directory. Unix replacement is atomic; the Windows fallback preserves and
/// rolls back the previous file if replacement fails.
pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), DuneError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent).map_err(storage_error)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| DuneError::Storage("identity path has no file name".into()))?;
    let mut last_exists = None;
    for _ in 0..8 {
        let mut temporary_name = file_name.to_os_string();
        temporary_name.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let temporary = path.with_file_name(temporary_name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = match options.open(&temporary) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_exists = Some(error);
                continue;
            }
            Err(error) => return Err(storage_error(error)),
        };
        let mut file = file;
        let mut guard = TemporaryFileGuard(Some(temporary.clone()));
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .map_err(storage_error)?;
        file.write_all(bytes).map_err(storage_error)?;
        file.sync_all().map_err(storage_error)?;
        drop(file);
        replace_file(&temporary, path)?;
        guard.0 = None;
        if let Some(parent) = parent {
            // Directory syncing is not available on every supported platform;
            // perform it where the standard library supports opening a folder.
            if let Ok(directory) = std::fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        return Ok(());
    }
    Err(DuneError::Storage(format!(
        "could not allocate a unique identity temporary file: {}",
        last_exists
            .map(|error| error.kind().to_string())
            .unwrap_or_else(|| "already exists".into())
    )))
}

#[cfg(not(windows))]
fn replace_file(temporary: &Path, destination: &Path) -> Result<(), DuneError> {
    std::fs::rename(temporary, destination).map_err(storage_error)
}

#[cfg(windows)]
fn replace_file(temporary: &Path, destination: &Path) -> Result<(), DuneError> {
    match std::fs::rename(temporary, destination) {
        Ok(()) => return Ok(()),
        Err(_) if !destination.exists() => {
            return std::fs::rename(temporary, destination).map_err(storage_error);
        }
        Err(_) => {}
    }
    let mut backup_name = destination
        .file_name()
        .ok_or_else(|| DuneError::Storage("identity path has no file name".into()))?
        .to_os_string();
    backup_name.push(format!(".{}.backup", uuid::Uuid::new_v4().simple()));
    let backup = destination.with_file_name(backup_name);
    std::fs::rename(destination, &backup).map_err(storage_error)?;
    match std::fs::rename(temporary, destination) {
        Ok(()) => {
            let _ = std::fs::remove_file(backup);
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::rename(&backup, destination);
            Err(storage_error(error))
        }
    }
}

struct TemporaryFileGuard(Option<PathBuf>);

impl Drop for TemporaryFileGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub(crate) fn storage_error(error: std::io::Error) -> DuneError {
    DuneError::Storage(format!(
        "identity storage operation failed: {}",
        error.kind()
    ))
}

#[cfg(feature = "dev-fixtures")]
pub mod fixtures {
    use super::*;
    use crate::{Account, AccountBackend, Session};
    use chrono::{Duration, TimeZone, Utc};
    use dune_config::{server_from_payload, CoreType};
    use dune_domain::{ServerSource, ServerVisibility, UsageTotals};
    use std::sync::Mutex;

    const FIXTURE_LOCATIONS: [(&str, &str, &str, &str); 8] = [
        ("DE", "Frankfurt", "فرانکفورت", "vless-de-01"),
        ("NL", "Amsterdam", "آمستردام", "vmess-nl-01"),
        ("TR", "Istanbul", "استانبول", "trojan-tr-01"),
        ("AE", "Dubai", "دبی", "vless-ae-01"),
        ("FI", "Helsinki", "هلسینکی", "trojan-fi-01"),
        ("GB", "London", "لندن", "vmess-gb-01"),
        ("US", "New York", "نیویورک", "vless-us-01"),
        ("JP", "Tokyo", "توکیو", "vless-jp-01"),
    ];

    fn fixture_servers() -> Vec<ServerConfig> {
        let payloads = [
            "vless://00000000-0000-0000-0000-000000000001@127.0.0.1:443?security=tls&sni=localhost#vless-de-01",
            "vmess://eyJ2IjoiMiIsInBzIjoidm1lc3MtbmwtMDEiLCJhZGQiOiIxMjcuMC4wLjEiLCJwb3J0IjoiNDQzIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDIiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6InRjcCIsInR5cGUiOiJub25lIiwiaG9zdCI6ImxvY2FsaG9zdCIsInBhdGgiOiIvIiwidGxzIjoidGxzIiwic25pIjoibG9jYWxob3N0In0=",
            "trojan://development@127.0.0.1:443?security=tls&sni=localhost#trojan-tr-01",
            "vless://00000000-0000-0000-0000-000000000004@127.0.0.1:443?security=tls&sni=localhost#vless-ae-01",
            "trojan://development@127.0.0.1:443?security=tls&sni=localhost#trojan-fi-01",
            "vmess://eyJ2IjoiMiIsInBzIjoidm1lc3MtZ2ItMDEiLCJhZGQiOiIxMjcuMC4wLjEiLCJwb3J0IjoiNDQzIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDYiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6InRjcCIsInR5cGUiOiJub25lIiwiaG9zdCI6ImxvY2FsaG9zdCIsInBhdGgiOiIvIiwidGxzIjoidGxzIiwic25pIjoibG9jYWxob3N0In0=",
            "vless://00000000-0000-0000-0000-000000000007@127.0.0.1:443?security=tls&sni=localhost#vless-us-01",
            "vless://00000000-0000-0000-0000-000000000008@127.0.0.1:443?security=tls&sni=localhost#vless-jp-01",
        ];
        let mut servers: Vec<_> = payloads
            .iter()
            .zip(FIXTURE_LOCATIONS)
            .enumerate()
            .filter_map(|(index, (payload, (country, city_en, city_fa, name)))| {
                server_from_payload(
                    payload,
                    if matches!(index, 2 | 3 | 6 | 7) {
                        ServerVisibility::Private
                    } else {
                        ServerVisibility::Public
                    },
                    ServerSource::LocalFixture,
                )
                .ok()
                .map(|mut server| {
                    server.name = name.into();
                    server.country_code = country.into();
                    server.city_en = city_en.into();
                    server.city_fa = city_fa.into();
                    server
                })
            })
            .collect();
        // Keep the two JumpJump bundles first so on-device QA can select them
        // without scrolling on slow emulator displays.
        servers.insert(0, jumpjump_fixture(CoreType::Xray));
        servers.insert(0, jumpjump_fixture(CoreType::Singbox));
        servers
    }

    fn jumpjump_fixture(core_type: CoreType) -> ServerConfig {
        let (tcp, udp) = match core_type {
            CoreType::Singbox => (
                serde_json::json!({"tag":"tcp","type":"direct"}),
                serde_json::json!({"tag":"udp","type":"direct"}),
            ),
            CoreType::Xray => (
                serde_json::json!({"tag":"tcp","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}),
                serde_json::json!({"tag":"udp","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}),
            ),
        };
        let core = match core_type {
            CoreType::Singbox => serde_json::json!({
                "log":{"level":"warn"},
                "inbounds":[],
                "outbounds":[tcp,udp],
                "route":{"rules":[],"final":"tcp"}
            }),
            CoreType::Xray => serde_json::json!({
                "log":{"loglevel":"warning"},
                "inbounds":[],
                "outbounds":[tcp,udp],
                "routing":{"rules":[]}
            }),
        };
        let channel = serde_json::json!({
            "nodeId":"jumpjump-fixture",
            "serverAddress":"127.0.0.1",
            "serverName":format!("JumpJump {core_type}"),
            "tcpOutboundTag":"tcp",
            "udpOutboundTag":"udp"
        });
        let bundle = serde_json::json!({
            "schema":"dune.jumpjump.v1",
            "name":format!("JumpJump {core_type}"),
            "nodeId":"jumpjump-fixture",
            "coreType":core_type,
            "coreConfig":core.to_string(),
            "coreRuntimeEnvVars":{
                "XVPN_PROXY_NODE_CHANNELS":serde_json::json!([channel]).to_string(),
                "XVPN_INBOUNDS_SOCKS_PORT":"1080"
            },
            "channel":channel,
            "socksPort":1080,
            "metadata":{"address":"test-only","port":1,"protocol":"direct","channelIndex":0}
        });
        server_from_payload(
            &bundle.to_string(),
            ServerVisibility::Public,
            ServerSource::LocalFixture,
        )
        .expect("valid JumpJump fixture")
    }

    #[derive(Debug, Default)]
    pub struct FixtureProvider;

    #[async_trait]
    impl PublicConfigProvider for FixtureProvider {
        async fn fetch(&self, _: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
            Ok(PublicConfigSnapshot {
                servers: fixture_servers()
                    .into_iter()
                    .filter(|server| server.visibility == ServerVisibility::Public)
                    .collect(),
                etag: Some("fixture-v2".into()),
                source_url: "fixture://local".into(),
            })
        }
    }

    /// Deterministic account data used only by the explicitly enabled visual-QA build.
    /// Production continues to use UnconfiguredBackend until the private API is supplied.
    #[derive(Debug, Default)]
    pub struct FixtureBackend {
        authenticated: Mutex<bool>,
    }

    impl FixtureBackend {
        fn account() -> Account {
            Account {
                id: "visual-fixture".into(),
                display_name: "demo@example.com".into(),
                plan_name: "Pro".into(),
                member_since: Some(Utc.with_ymd_and_hms(2025, 3, 1, 0, 0, 0).unwrap()),
                expires_at: Some(Utc::now() + Duration::days(43)),
                quota_bytes: Some(107_374_182_400),
                cycle_usage: Some(UsageTotals {
                    downloaded: 38_547_331_482,
                    uploaded: 6_174_015_488,
                }),
            }
        }

        fn require_auth(&self) -> Result<(), DuneError> {
            if *self
                .authenticated
                .lock()
                .expect("fixture authentication lock")
            {
                Ok(())
            } else {
                Err(DuneError::BackendUnavailable("fixture authentication"))
            }
        }
    }

    #[async_trait]
    impl AccountBackend for FixtureBackend {
        async fn sign_in(&self, _: &str, _: &str) -> Result<Account, DuneError> {
            *self
                .authenticated
                .lock()
                .expect("fixture authentication lock") = true;
            Ok(Self::account())
        }

        async fn sign_out(&self) -> Result<(), DuneError> {
            *self
                .authenticated
                .lock()
                .expect("fixture authentication lock") = false;
            Ok(())
        }

        async fn account(&self) -> Result<Account, DuneError> {
            self.require_auth()?;
            Ok(Self::account())
        }

        async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
            self.require_auth()?;
            Ok(fixture_servers()
                .into_iter()
                .filter(|server| server.visibility == ServerVisibility::Private)
                .collect())
        }

        async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
            self.private_configs().await
        }

        async fn sessions(&self) -> Result<Vec<Session>, DuneError> {
            self.require_auth()?;
            Ok(vec![
                Session {
                    id: "windows".into(),
                    device_name: "Windows laptop".into(),
                    current: true,
                    last_active: Utc::now(),
                },
                Session {
                    id: "android".into(),
                    device_name: "Android phone".into(),
                    current: false,
                    last_active: Utc::now() - Duration::hours(2),
                },
                Session {
                    id: "linux".into(),
                    device_name: "Linux desktop".into(),
                    current: false,
                    last_active: Utc::now() - Duration::hours(72),
                },
            ])
        }

        async fn revoke_session(&self, _: &str) -> Result<(), DuneError> {
            self.require_auth()
        }

        async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
            self.require_auth()
        }

        async fn change_password(&self, _: &str, _: &str) -> Result<(), DuneError> {
            self.require_auth()
        }

        async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
            self.require_auth()
        }

        async fn subscription_url(&self) -> Result<String, DuneError> {
            self.require_auth()?;
            Ok("https://sub.example.com/s/x7Kq29".into())
        }

        async fn reset_subscription_url(&self) -> Result<String, DuneError> {
            self.subscription_url().await
        }
    }

    #[test]
    fn both_jumpjump_fixtures_are_valid_bundles() {
        for core_type in [CoreType::Singbox, CoreType::Xray] {
            let server = jumpjump_fixture(core_type);
            dune_config::JumpJumpBundle::from_server(&server).unwrap();
            assert_eq!(server.engine, dune_domain::EngineKind::JumpJump);
            assert_eq!(server.protocol, dune_domain::Protocol::JumpJump);
        }
    }
}

#[cfg(test)]
mod atomic_tests {
    use super::*;

    #[test]
    fn identity_writes_replace_without_leaving_temp_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.json");
        atomic_write_private(&path, b"first").unwrap();
        atomic_write_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let entries = std::fs::read_dir(directory.path())
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "identity.json");
    }
}

#[cfg(test)]
pub(crate) mod test_http {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc, Mutex,
        },
        thread::JoinHandle,
        time::Duration,
    };

    pub(crate) struct Response {
        pub(crate) status: u16,
        pub(crate) headers: Vec<(String, String)>,
        pub(crate) body: Vec<u8>,
        pub(crate) content_length: bool,
    }

    impl Response {
        pub(crate) fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.into(),
                content_length: true,
            }
        }

        pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
            self.headers.push((name.into(), value.into()));
            self
        }

        pub(crate) fn without_content_length(mut self) -> Self {
            self.content_length = false;
            self
        }
    }

    pub(crate) struct Server {
        address: std::net::SocketAddr,
        requests: Arc<Mutex<Vec<String>>>,
        hits: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl Server {
        pub(crate) fn spawn(responses: Vec<Response>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let hits = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let thread = {
                let requests = requests.clone();
                let hits = hits.clone();
                let stop = stop.clone();
                std::thread::spawn(move || {
                    for response in responses {
                        let stream = loop {
                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            match listener.accept() {
                                Ok((stream, _)) => break stream,
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(2));
                                }
                                Err(_) => return,
                            }
                        };
                        hits.fetch_add(1, Ordering::Relaxed);
                        let _ = handle_connection(stream, response, &requests);
                    }
                })
            };
            Self {
                address,
                requests,
                hits,
                stop,
                thread: Some(thread),
            }
        }

        pub(crate) fn url(&self, path: &str) -> url::Url {
            url::Url::parse(&format!("http://{}{}", self.address, path)).unwrap()
        }

        pub(crate) fn hits(&self) -> usize {
            self.hits.load(Ordering::Relaxed)
        }

        pub(crate) fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = std::net::TcpStream::connect(self.address);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn handle_connection(
        mut stream: std::net::TcpStream,
        response: Response,
        requests: &Mutex<Vec<String>>,
    ) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end;
        loop {
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                return Ok(());
            }
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = position + 4;
                break;
            }
            if request.len() > 64 * 1024 {
                return Ok(());
            }
        }
        let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while request.len().saturating_sub(header_end) < content_length {
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        requests.lock().unwrap().push(headers.to_ascii_lowercase());
        let reason = match response.status {
            200 => "OK",
            204 => "No Content",
            302 => "Found",
            304 => "Not Modified",
            400 => "Bad Request",
            _ => "Test",
        };
        write!(
            stream,
            "HTTP/1.1 {} {}\r\nConnection: close\r\n",
            response.status, reason
        )?;
        if response.content_length {
            write!(stream, "Content-Length: {}\r\n", response.body.len())?;
        }
        for (name, value) in response.headers {
            write!(stream, "{name}: {value}\r\n")?;
        }
        stream.write_all(b"\r\n")?;
        stream.write_all(&response.body)?;
        stream.flush()
    }
}

#[cfg(test)]
mod composite_tests {
    use super::*;
    use dune_config::server_from_payload;
    use dune_domain::{ServerSource, ServerVisibility};
    use std::{collections::VecDeque, sync::Mutex};

    struct SequenceProvider {
        responses: Mutex<VecDeque<Result<PublicConfigSnapshot, DuneError>>>,
    }

    impl SequenceProvider {
        fn new(
            responses: impl IntoIterator<Item = Result<PublicConfigSnapshot, DuneError>>,
        ) -> Self {
            Self {
                responses: Mutex::new(responses.into_iter().collect()),
            }
        }
    }

    #[async_trait]
    impl PublicConfigProvider for SequenceProvider {
        async fn fetch(&self, _: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(DuneError::Engine("no scripted response".into())))
        }
    }

    fn snapshot(name: &str) -> PublicConfigSnapshot {
        PublicConfigSnapshot {
            servers: vec![server_from_payload(
                &format!("socks://192.0.2.1:1080#{name}"),
                ServerVisibility::Public,
                ServerSource::LocalFixture,
            )
            .unwrap()],
            etag: Some(name.into()),
            source_url: format!("test://{name}"),
        }
    }

    fn failure() -> Result<PublicConfigSnapshot, DuneError> {
        Err(DuneError::Engine("scripted provider failure".into()))
    }

    #[tokio::test]
    async fn cold_unchanged_never_suppresses_a_fresh_provider() {
        let composite = CompositePublicProvider::new(
            Arc::new(SequenceProvider::new([Ok(
                PublicConfigSnapshot::not_modified(Some("jump-cold".into())),
            )])),
            Arc::new(SequenceProvider::new([Ok(snapshot("lantern-fresh"))])),
        );
        let merged = composite.fetch(None).await.unwrap();
        assert_eq!(merged.status(), PublicConfigStatus::Fresh);
        assert_eq!(merged.servers.len(), 1);
        assert_eq!(merged.servers[0].name, "lantern-fresh");
    }

    #[tokio::test]
    async fn failures_preserve_fresh_and_cached_providers_independently() {
        let jump = Arc::new(SequenceProvider::new([
            Ok(snapshot("jump")),
            failure(),
            failure(),
            Ok(PublicConfigSnapshot::not_modified(None)),
        ]));
        let lantern = Arc::new(SequenceProvider::new([
            failure(),
            Ok(snapshot("lantern")),
            failure(),
            Ok(PublicConfigSnapshot::not_modified(None)),
        ]));
        let composite = CompositePublicProvider::new(jump, lantern);
        let first = composite.fetch(None).await.unwrap();
        assert_eq!(first.servers.len(), 1);
        let second = composite.fetch(None).await.unwrap();
        assert_eq!(second.servers.len(), 2);
        let third = composite.fetch(None).await.unwrap();
        assert_eq!(third.servers.len(), 2);
        let fourth = composite.fetch(None).await.unwrap();
        assert_eq!(fourth.servers.len(), 2);
    }

    #[tokio::test]
    async fn authoritative_empty_clears_only_its_own_cache() {
        let jump = Arc::new(SequenceProvider::new([
            Ok(snapshot("jump")),
            Ok(PublicConfigSnapshot::empty()),
        ]));
        let lantern = Arc::new(SequenceProvider::new([
            Ok(snapshot("lantern")),
            Ok(PublicConfigSnapshot::not_modified(None)),
        ]));
        let composite = CompositePublicProvider::new(jump, lantern);
        assert_eq!(composite.fetch(None).await.unwrap().servers.len(), 2);
        let refreshed = composite.fetch(None).await.unwrap();
        assert_eq!(refreshed.servers.len(), 1);
        assert_eq!(refreshed.servers[0].name, "lantern");
    }

    #[tokio::test]
    async fn cold_unchanged_retains_each_providers_own_validator() {
        struct RecordingProvider {
            responses: SequenceProvider,
            previous: Arc<Mutex<Vec<Option<String>>>>,
        }
        #[async_trait]
        impl PublicConfigProvider for RecordingProvider {
            async fn fetch(
                &self,
                previous_etag: Option<&str>,
            ) -> Result<PublicConfigSnapshot, DuneError> {
                self.previous
                    .lock()
                    .unwrap()
                    .push(previous_etag.map(str::to_owned));
                self.responses.fetch(previous_etag).await
            }
        }
        let jump_previous = Arc::new(Mutex::new(Vec::new()));
        let lantern_previous = Arc::new(Mutex::new(Vec::new()));
        let jump = Arc::new(RecordingProvider {
            responses: SequenceProvider::new([
                Ok(PublicConfigSnapshot::not_modified(Some("jump-v1".into()))),
                Ok(PublicConfigSnapshot::not_modified(Some("jump-v1".into()))),
            ]),
            previous: jump_previous.clone(),
        });
        let lantern = Arc::new(RecordingProvider {
            responses: SequenceProvider::new([
                Ok(PublicConfigSnapshot::not_modified(Some(
                    "lantern-v1".into(),
                ))),
                Ok(PublicConfigSnapshot::not_modified(Some(
                    "lantern-v1".into(),
                ))),
            ]),
            previous: lantern_previous.clone(),
        });
        let composite = CompositePublicProvider::new(jump, lantern);
        assert_eq!(
            composite.fetch(None).await.unwrap().status(),
            PublicConfigStatus::NotModified
        );
        composite.fetch(None).await.unwrap();
        assert_eq!(
            jump_previous.lock().unwrap().as_slice(),
            &[None, Some("jump-v1".into())]
        );
        assert_eq!(
            lantern_previous.lock().unwrap().as_slice(),
            &[None, Some("lantern-v1".into())]
        );
    }

    #[tokio::test]
    async fn no_cached_data_does_not_hide_a_failure_behind_unchanged() {
        let composite = CompositePublicProvider::new(
            Arc::new(SequenceProvider::new([failure()])),
            Arc::new(SequenceProvider::new([Ok(
                PublicConfigSnapshot::not_modified(None),
            )])),
        );
        assert!(composite.fetch(None).await.is_err());
    }

    #[tokio::test]
    async fn providers_are_polled_concurrently() {
        struct BarrierProvider {
            barrier: Arc<tokio::sync::Barrier>,
            name: &'static str,
        }
        #[async_trait]
        impl PublicConfigProvider for BarrierProvider {
            async fn fetch(&self, _: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
                self.barrier.wait().await;
                Ok(snapshot(self.name))
            }
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let composite = CompositePublicProvider::new(
            Arc::new(BarrierProvider {
                barrier: barrier.clone(),
                name: "jump",
            }),
            Arc::new(BarrierProvider {
                barrier,
                name: "lantern",
            }),
        );
        assert_eq!(composite.fetch(None).await.unwrap().servers.len(), 2);
    }

    #[tokio::test]
    async fn conflicting_server_ids_are_rejected() {
        let first = snapshot("same");
        let mut second = snapshot("same");
        second.servers[0].id = first.servers[0].id;
        second.servers[0].payload = "socks://192.0.2.2:1080#different".into();
        let composite = CompositePublicProvider::new(
            Arc::new(SequenceProvider::new([Ok(first)])),
            Arc::new(SequenceProvider::new([Ok(second)])),
        );
        assert!(composite.fetch(None).await.is_err());
    }
}
