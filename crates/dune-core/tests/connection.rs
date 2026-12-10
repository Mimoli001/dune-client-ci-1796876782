use async_trait::async_trait;
use dune_api::{
    Account, AccountBackend, PublicConfigProvider, PublicConfigSnapshot, Session as AccountSession,
    UnconfiguredBackend,
};
use dune_config::server_from_payload;
use dune_core::{CoreEvent, DuneCore, NetworkController, ProxyEndpoint, ProxyEngine, ProxySession};
use dune_domain::*;
use dune_store::Store;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use uuid::Uuid;

struct Provider {
    server: ServerConfig,
}
#[async_trait]
impl PublicConfigProvider for Provider {
    async fn fetch(&self, _: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        Ok(PublicConfigSnapshot {
            servers: vec![self.server.clone()],
            etag: None,
            source_url: "test://local".into(),
        })
    }
}

struct Engine;
struct Session {
    ticks: Arc<AtomicU64>,
    fail_stop: bool,
}
#[async_trait]
impl ProxyEngine for Engine {
    async fn start(
        &self,
        _: &ServerConfig,
        _: &[RouteRule],
        _: bool,
        _: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        Ok(Box::new(Session {
            ticks: Arc::new(AtomicU64::new(0)),
            fail_stop: false,
        }))
    }
}

struct StopFailEngine;
#[async_trait]
impl ProxyEngine for StopFailEngine {
    async fn start(
        &self,
        _: &ServerConfig,
        _: &[RouteRule],
        _: bool,
        _: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        Ok(Box::new(Session {
            ticks: Arc::new(AtomicU64::new(0)),
            fail_stop: true,
        }))
    }
}

#[async_trait]
impl ProxySession for Session {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        let tick = self.ticks.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(TrafficSample {
            download_bytes: tick * 1000,
            upload_bytes: tick * 100,
            ..TrafficSample::default()
        })
    }
    async fn probe(&self) -> Result<u32, DuneError> {
        Ok(23)
    }
    async fn stop(&mut self) -> Result<(), DuneError> {
        if self.fail_stop {
            Err(DuneError::Engine("stop failed".into()))
        } else {
            Ok(())
        }
    }
    fn socks_address(&self) -> String {
        "127.0.0.1:1080".into()
    }
    fn http_address(&self) -> String {
        "127.0.0.1:1081".into()
    }
}

#[derive(Default)]
struct EtagProvider {
    seen: std::sync::Mutex<Vec<Option<String>>>,
}
#[async_trait]
impl PublicConfigProvider for EtagProvider {
    async fn fetch(&self, previous: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        self.seen.lock().unwrap().push(previous.map(str::to_owned));
        Ok(PublicConfigSnapshot {
            // An empty unchanged response models 304 after a provider restart.
            servers: if previous.is_some() {
                Vec::new()
            } else {
                vec![server()]
            },
            etag: Some("\"public-v1\"".into()),
            source_url: "test://local".into(),
        })
    }
}

struct SequenceProvider {
    snapshots: std::sync::Mutex<std::collections::VecDeque<PublicConfigSnapshot>>,
}

#[async_trait]
impl PublicConfigProvider for SequenceProvider {
    async fn fetch(&self, _: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        Ok(self
            .snapshots
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| PublicConfigSnapshot::not_modified(None)))
    }
}

#[derive(Default)]
struct Network;
#[async_trait]
impl NetworkController for Network {
    async fn attach(
        &self,
        _: &ProxyEndpoint,
        _: RoutingMode,
        _: bool,
        _: bool,
    ) -> Result<(), DuneError> {
        Ok(())
    }
    async fn detach(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
}

fn server() -> ServerConfig {
    server_from_payload(
        "socks://192.0.2.1:1080#Test",
        ServerVisibility::Public,
        ServerSource::LocalFixture,
    )
    .unwrap()
}

#[tokio::test]
async fn connection_uses_real_state_machine_and_persists_usage() {
    let store = Store::in_memory().unwrap();
    store.replace_servers(&[server()]).unwrap();
    let core = DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.start();
    core.connect().await.unwrap();
    assert_eq!(core.snapshot().state, ConnectionState::Connected);
    assert_eq!(core.snapshot().active_server_id, Some(server().id));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    core.disconnect().await.unwrap();
    assert_eq!(core.snapshot().state, ConnectionState::Disconnected);
    assert!(
        core.usage(7)
            .unwrap()
            .iter()
            .map(|v| v.totals.total())
            .sum::<u64>()
            >= 1100
    );
    assert_eq!(core.recent_logs().unwrap().len(), 1);
}

#[tokio::test]
async fn route_checker_and_storage_share_matcher() {
    let store = Store::in_memory().unwrap();
    let core = DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.add_rule(
        "https://WWW.Example.com/path".into(),
        RuleKind::Domain,
        RouteAction::Direct,
    )
    .unwrap();
    let decision = core.check_route(RouteTarget::Domain("api.example.com".into()));
    assert_eq!(decision.action, RouteAction::Direct);
    assert!(decision.matched_rule.is_some());
}

#[test]
fn concurrent_settings_updates_are_serialized_without_losing_rules() {
    let core = DuneCore::new(
        Store::in_memory().unwrap(),
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    let barrier = Arc::new(std::sync::Barrier::new(17));
    let workers = (0..16)
        .map(|index| {
            let core = core.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                core.add_rule(
                    format!("domain-{index}.example.com"),
                    RuleKind::Domain,
                    RouteAction::Direct,
                )
                .unwrap();
            })
        })
        .collect::<Vec<_>>();
    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(core.settings().rules.len(), 16);
}

#[tokio::test]
async fn connect_without_a_server_returns_a_failed_snapshot() {
    let core = DuneCore::new(
        Store::in_memory().unwrap(),
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    assert!(matches!(
        core.connect().await,
        Err(DuneError::NoServerAvailable)
    ));
    let snapshot = core.snapshot();
    assert_eq!(snapshot.state, ConnectionState::Failed);
    assert!(snapshot.failure.is_some());
}

#[tokio::test]
async fn disconnect_finishes_state_and_history_when_stop_fails() {
    let store = Store::in_memory().unwrap();
    store.replace_servers(&[server()]).unwrap();
    let core = DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(StopFailEngine),
        Arc::new(Network),
    );
    core.connect().await.unwrap();
    assert!(core.disconnect().await.is_err());
    assert_eq!(core.snapshot().state, ConnectionState::Disconnected);
    let logs = core.recent_logs().unwrap();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].ended_at.is_some());
}

#[tokio::test]
async fn public_refresh_reuses_and_persists_etag() {
    let store = Store::in_memory().unwrap();
    let provider = Arc::new(EtagProvider::default());
    let core = DuneCore::new(
        store.clone(),
        provider.clone(),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.refresh_public().await.unwrap();
    core.refresh_public().await.unwrap();
    assert_eq!(core.servers().len(), 1);
    drop(core);

    let core = DuneCore::new(
        store,
        provider.clone(),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.refresh_public().await.unwrap();
    assert_eq!(core.servers().len(), 1);
    assert_eq!(
        *provider.seen.lock().unwrap(),
        vec![
            None,
            Some("\"public-v1\"".into()),
            Some("\"public-v1\"".into())
        ]
    );
}

struct PrivateBackend {
    server: ServerConfig,
}

#[async_trait]
impl AccountBackend for PrivateBackend {
    async fn sign_in(&self, _: &str, _: &str) -> Result<Account, DuneError> {
        self.account().await
    }
    async fn sign_out(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn account(&self) -> Result<Account, DuneError> {
        Ok(Account {
            id: "alice".into(),
            display_name: "alice".into(),
            plan_name: "Mezd".into(),
            member_since: None,
            expires_at: None,
            quota_bytes: None,
            cycle_usage: None,
        })
    }
    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        Ok(vec![self.server.clone()])
    }
    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
        self.private_configs().await
    }
    async fn sessions(&self) -> Result<Vec<AccountSession>, DuneError> {
        Ok(Vec::new())
    }
    async fn revoke_session(&self, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn change_password(&self, _: &str, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
    async fn subscription_url(&self) -> Result<String, DuneError> {
        Ok("https://panel.example/s/token".into())
    }
    async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        self.subscription_url().await
    }
}

#[tokio::test]
async fn authenticated_private_selection_connects_and_sign_out_removes_private_configs() {
    let private = server_from_payload(
        "socks://192.0.2.2:1080#Private",
        ServerVisibility::Private,
        ServerSource::PrivateBackend,
    )
    .unwrap();
    let store = Store::in_memory().unwrap();
    store
        .replace_servers(std::slice::from_ref(&private))
        .unwrap();
    let core = DuneCore::new(
        store.clone(),
        Arc::new(Provider { server: server() }),
        Arc::new(PrivateBackend {
            server: private.clone(),
        }),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    core.select_server(private.id).unwrap();
    core.connect().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(private.id));
    core.disconnect().await.unwrap();
    core.sign_out().await.unwrap();
    assert!(core
        .servers()
        .iter()
        .all(|server| server.visibility == ServerVisibility::Public));
    assert!(store
        .servers()
        .unwrap()
        .iter()
        .all(|server| server.visibility == ServerVisibility::Public));

    store
        .replace_servers(std::slice::from_ref(&private))
        .unwrap();
    let core = DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(PrivateBackend {
            server: private.clone(),
        }),
        Arc::new(Engine),
        Arc::new(Network),
    );
    assert!(core.select_server(private.id).is_err());
}

struct RefreshBackend {
    account: std::sync::Mutex<Account>,
}

#[async_trait]
impl AccountBackend for RefreshBackend {
    async fn sign_in(&self, _: &str, _: &str) -> Result<Account, DuneError> {
        self.account().await
    }
    async fn sign_out(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn account(&self) -> Result<Account, DuneError> {
        Ok(self.account.lock().unwrap().clone())
    }
    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        Ok(Vec::new())
    }
    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
        self.private_configs().await
    }
    async fn sessions(&self) -> Result<Vec<AccountSession>, DuneError> {
        Ok(Vec::new())
    }
    async fn revoke_session(&self, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn change_password(&self, _: &str, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
    async fn subscription_url(&self) -> Result<String, DuneError> {
        Ok("https://panel.example/s/token".into())
    }
    async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        self.subscription_url().await
    }
}

#[tokio::test]
async fn refresh_account_updates_metadata_and_fails_closed_on_identity_change() {
    let initial = Account {
        id: "alice".into(),
        display_name: "alice".into(),
        plan_name: "Mezd".into(),
        member_since: None,
        expires_at: None,
        quota_bytes: None,
        cycle_usage: None,
    };
    let backend = Arc::new(RefreshBackend {
        account: std::sync::Mutex::new(initial),
    });
    let core = DuneCore::new(
        Store::in_memory().unwrap(),
        Arc::new(Provider { server: server() }),
        backend.clone(),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.sign_in("alice", "password").await.unwrap();
    let mut updated = backend.account.lock().unwrap().clone();
    updated.quota_bytes = Some(999);
    *backend.account.lock().unwrap() = updated;
    let mut events = core.subscribe();
    let refreshed = core.refresh_account().await.unwrap();
    assert_eq!(refreshed.quota_bytes, Some(999));
    assert_eq!(core.account().unwrap().quota_bytes, Some(999));
    assert!(matches!(
        events.try_recv(),
        Ok(CoreEvent::AccountChanged(account)) if account.quota_bytes == Some(999)
    ));

    backend.account.lock().unwrap().id = "bob".into();
    let error = core.refresh_account().await.unwrap_err();
    assert!(matches!(error, DuneError::AuthenticationExpired));
    assert!(!core.is_authenticated());
}

struct ConfigurableBackend {
    account_id: String,
    private: ServerConfig,
    fail_sign_in: AtomicBool,
    fail_sign_out: AtomicBool,
    expire_sessions: AtomicBool,
}

impl ConfigurableBackend {
    fn new(account_id: &str, private: ServerConfig) -> Self {
        Self {
            account_id: account_id.into(),
            private,
            fail_sign_in: AtomicBool::new(false),
            fail_sign_out: AtomicBool::new(false),
            expire_sessions: AtomicBool::new(false),
        }
    }

    fn account_value(&self) -> Account {
        Account {
            id: self.account_id.clone(),
            display_name: self.account_id.clone(),
            plan_name: "Mezd".into(),
            member_since: None,
            expires_at: None,
            quota_bytes: None,
            cycle_usage: None,
        }
    }
}

#[async_trait]
impl AccountBackend for ConfigurableBackend {
    async fn sign_in(&self, _: &str, _: &str) -> Result<Account, DuneError> {
        if self.fail_sign_in.load(Ordering::SeqCst) {
            Err(DuneError::Engine("sign-in failed".into()))
        } else {
            Ok(self.account_value())
        }
    }
    async fn sign_out(&self) -> Result<(), DuneError> {
        if self.fail_sign_out.load(Ordering::SeqCst) {
            Err(DuneError::Engine("logout failed".into()))
        } else {
            Ok(())
        }
    }
    async fn account(&self) -> Result<Account, DuneError> {
        Ok(self.account_value())
    }
    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        Ok(vec![self.private.clone()])
    }
    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
        self.private_configs().await
    }
    async fn sessions(&self) -> Result<Vec<AccountSession>, DuneError> {
        if self.expire_sessions.load(Ordering::SeqCst) {
            Err(DuneError::AuthenticationExpired)
        } else {
            Ok(Vec::new())
        }
    }
    async fn revoke_session(&self, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn change_password(&self, _: &str, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
    async fn subscription_url(&self) -> Result<String, DuneError> {
        Ok("https://panel.example/s/token".into())
    }
    async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        self.subscription_url().await
    }
}

fn private_server(address: &str) -> ServerConfig {
    server_from_payload(
        &format!("socks://{address}:1080#Private"),
        ServerVisibility::Private,
        ServerSource::PrivateBackend,
    )
    .unwrap()
}

fn core_with_backend(store: Store, backend: Arc<ConfigurableBackend>) -> Arc<DuneCore> {
    DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        backend,
        Arc::new(Engine),
        Arc::new(Network),
    )
}

#[tokio::test]
async fn authoritative_empty_clears_only_public_catalog_and_not_modified_needs_cache() {
    let private = private_server("192.0.2.19");
    let provider = Arc::new(SequenceProvider {
        snapshots: std::sync::Mutex::new(
            [
                PublicConfigSnapshot {
                    servers: vec![server()],
                    etag: Some("fresh-v1".into()),
                    source_url: "test://fresh".into(),
                },
                PublicConfigSnapshot::empty(),
                PublicConfigSnapshot::not_modified(None),
            ]
            .into_iter()
            .collect(),
        ),
    });
    let backend = Arc::new(ConfigurableBackend::new("alice", private.clone()));
    let store = Store::in_memory().unwrap();
    let core = DuneCore::new(
        store.clone(),
        provider,
        backend,
        Arc::new(Engine),
        Arc::new(Network),
    );
    assert_eq!(core.refresh_public().await.unwrap(), 1);
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();

    // A successful, authoritative empty response clears public state and its
    // validator, but must never erase the signed-in user's private catalog.
    assert_eq!(core.refresh_public().await.unwrap(), 0);
    assert_eq!(core.servers().len(), 1);
    assert_eq!(core.servers()[0].private_owner(), Some("alice"));
    assert_eq!(store.servers().unwrap().len(), 1);
    assert_eq!(store.public_config_etag().unwrap(), None);

    // Unlike Empty, NotModified requires an existing public cache. The error
    // leaves the private catalog intact and does not resurrect deleted data.
    assert!(core.refresh_public().await.is_err());
    assert_eq!(core.servers().len(), 1);
    assert_eq!(core.servers()[0].private_owner(), Some("alice"));
}

#[tokio::test]
async fn automatic_selection_uses_healthy_private_config_for_current_owner() {
    let private = private_server("192.0.2.20");
    let store = Store::in_memory().unwrap();
    store.replace_servers(&[server(), private.clone()]).unwrap();
    let backend = Arc::new(ConfigurableBackend::new("alice", private.clone()));
    let core = core_with_backend(store, backend);
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    core.test_private().await.unwrap();
    core.select_automatic().unwrap();
    core.connect().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(private.id));
    core.disconnect().await.unwrap();
}

#[tokio::test]
async fn mismatched_private_owner_is_rejected_without_persisting_credentials() {
    let mut private = private_server("192.0.2.21");
    private.metadata.insert("mezd_user_id".into(), "bob".into());
    let backend = Arc::new(ConfigurableBackend::new("alice", private));
    let store = Store::in_memory().unwrap();
    let core = core_with_backend(store.clone(), backend);
    core.sign_in("alice", "password").await.unwrap();
    assert!(core.sync_private_configs().await.is_err());
    assert!(core.servers().is_empty());
    assert!(store.servers().unwrap().is_empty());
}

#[tokio::test]
async fn failed_sign_out_still_removes_account_private_configs_and_selection() {
    let private = private_server("192.0.2.22");
    let backend = Arc::new(ConfigurableBackend::new("alice", private.clone()));
    backend.fail_sign_out.store(true, Ordering::SeqCst);
    let store = Store::in_memory().unwrap();
    let core = core_with_backend(store.clone(), backend);
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    core.select_server(private.id).unwrap();
    assert!(core.sign_out().await.is_err());
    assert!(!core.is_authenticated());
    assert!(core.servers().is_empty());
    assert!(store.servers().unwrap().is_empty());
    assert_eq!(core.settings().selection_mode, SelectionMode::Automatic);
    assert_eq!(core.settings().selected_server, None);
}

#[tokio::test]
async fn failed_account_replacement_cannot_leave_previous_account_active() {
    let private = private_server("192.0.2.23");
    let backend = Arc::new(ConfigurableBackend::new("alice", private));
    let store = Store::in_memory().unwrap();
    let core = core_with_backend(store.clone(), backend.clone());
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    backend.fail_sign_in.store(true, Ordering::SeqCst);
    assert!(core.sign_in("bob", "bad-password").await.is_err());
    assert!(!core.is_authenticated());
    assert!(core.servers().is_empty());
    assert!(store.servers().unwrap().is_empty());
}

#[tokio::test]
async fn backend_401_propagates_and_disconnects_private_state() {
    let private = private_server("192.0.2.24");
    let backend = Arc::new(ConfigurableBackend::new("alice", private.clone()));
    backend.expire_sessions.store(true, Ordering::SeqCst);
    let store = Store::in_memory().unwrap();
    let core = core_with_backend(store.clone(), backend);
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    core.select_server(private.id).unwrap();
    core.connect().await.unwrap();
    assert!(matches!(
        core.sessions().await,
        Err(DuneError::AuthenticationExpired)
    ));
    assert_eq!(core.snapshot().state, ConnectionState::Disconnected);
    assert!(!core.is_authenticated());
    assert!(core.servers().is_empty());
    assert!(store.servers().unwrap().is_empty());
}

#[tokio::test]
async fn startup_restores_account_and_only_then_loads_private_configs() {
    let private = private_server("192.0.2.25");
    let store = Store::in_memory().unwrap();
    store
        .replace_servers(std::slice::from_ref(&private))
        .unwrap();
    let backend = Arc::new(ConfigurableBackend::new("alice", private.clone()));
    let core = core_with_backend(store, backend);
    assert!(
        core.servers().is_empty(),
        "unowned startup cache must be purged"
    );
    core.start();
    for _ in 0..100 {
        if core.is_authenticated() && !core.servers().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(core.is_authenticated());
    let servers = core.servers();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].private_owner(), Some("alice"));
    core.shutdown().await;
}

#[derive(Default)]
struct RotationState {
    stopped: std::sync::Mutex<Vec<Uuid>>,
    counters: std::sync::Mutex<std::collections::HashMap<Uuid, TrafficSample>>,
    fail_probe: std::sync::Mutex<Option<Uuid>>,
}

struct RotationEngine {
    state: Arc<RotationState>,
}

struct RotationSession {
    id: Uuid,
    state: Arc<RotationState>,
}

#[async_trait]
impl ProxyEngine for RotationEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        _: &[RouteRule],
        _: bool,
        _: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        Ok(Box::new(RotationSession {
            id: server.id,
            state: self.state.clone(),
        }))
    }
}

#[async_trait]
impl ProxySession for RotationSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        Ok(self
            .state
            .counters
            .lock()
            .unwrap()
            .get(&self.id)
            .copied()
            .unwrap_or_default())
    }
    async fn probe(&self) -> Result<u32, DuneError> {
        if *self.state.fail_probe.lock().unwrap() == Some(self.id) {
            Err(DuneError::Engine("probe failed".into()))
        } else {
            Ok(10)
        }
    }
    async fn stop(&mut self) -> Result<(), DuneError> {
        self.state.stopped.lock().unwrap().push(self.id);
        Ok(())
    }
    fn socks_address(&self) -> String {
        "127.0.0.1:1080".into()
    }
    fn http_address(&self) -> String {
        "127.0.0.1:1081".into()
    }
}

#[derive(Default)]
struct RotationNetwork {
    attachments: std::sync::Mutex<Vec<String>>,
    detaches: AtomicU64,
    fail_address: std::sync::Mutex<Option<String>>,
    fail_once: AtomicBool,
}

#[async_trait]
impl NetworkController for RotationNetwork {
    async fn attach(
        &self,
        endpoint: &ProxyEndpoint,
        _: RoutingMode,
        _: bool,
        _: bool,
    ) -> Result<(), DuneError> {
        self.attachments
            .lock()
            .unwrap()
            .push(endpoint.server_address.clone());
        if self.fail_address.lock().unwrap().as_deref() == Some(endpoint.server_address.as_str())
            && self.fail_once.swap(false, Ordering::SeqCst)
        {
            Err(DuneError::Engine("attach failed".into()))
        } else {
            Ok(())
        }
    }
    async fn detach(&self, _: bool) -> Result<(), DuneError> {
        self.detaches.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn numbered_server(last_octet: u8) -> ServerConfig {
    server_from_payload(
        &format!("socks://192.0.2.{last_octet}:1080#Server {last_octet}"),
        ServerVisibility::Public,
        ServerSource::LocalFixture,
    )
    .unwrap()
}

fn rotation_core(
    first: ServerConfig,
    second: ServerConfig,
    state: Arc<RotationState>,
    network: Arc<RotationNetwork>,
) -> Arc<DuneCore> {
    let store = Store::in_memory().unwrap();
    store.replace_servers(&[first, second]).unwrap();
    DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(RotationEngine { state }),
        network,
    )
}

#[tokio::test]
async fn failed_initial_probe_and_attach_stop_candidate_and_clean_network() {
    let first = numbered_server(30);
    let second = numbered_server(31);

    let state = Arc::new(RotationState::default());
    *state.fail_probe.lock().unwrap() = Some(first.id);
    let network = Arc::new(RotationNetwork::default());
    let core = rotation_core(
        first.clone(),
        second.clone(),
        state.clone(),
        network.clone(),
    );
    assert!(core.connect().await.is_err());
    assert!(state.stopped.lock().unwrap().contains(&first.id));
    assert_eq!(core.snapshot().state, ConnectionState::Failed);

    let state = Arc::new(RotationState::default());
    let network = Arc::new(RotationNetwork::default());
    *network.fail_address.lock().unwrap() = Some("192.0.2.30".into());
    network.fail_once.store(true, Ordering::SeqCst);
    let core = rotation_core(first.clone(), second, state.clone(), network.clone());
    assert!(core.connect().await.is_err());
    assert!(state.stopped.lock().unwrap().contains(&first.id));
    assert_eq!(network.detaches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failed_rotation_probe_keeps_old_session_and_stops_candidate() {
    let first = numbered_server(32);
    let second = numbered_server(33);
    let state = Arc::new(RotationState::default());
    let network = Arc::new(RotationNetwork::default());
    let core = rotation_core(first.clone(), second.clone(), state.clone(), network);
    core.select_server(first.id).unwrap();
    core.connect().await.unwrap();
    *state.fail_probe.lock().unwrap() = Some(second.id);
    assert!(core.rotate_now().await.is_err());
    assert_eq!(core.snapshot().state, ConnectionState::Connected);
    assert_eq!(core.snapshot().active_server_id, Some(first.id));
    assert!(state.stopped.lock().unwrap().contains(&second.id));
    assert!(!state.stopped.lock().unwrap().contains(&first.id));
    core.disconnect().await.unwrap();
    assert_eq!(core.recent_logs().unwrap().len(), 1);
    assert_eq!(core.recent_logs().unwrap()[0].server_id, Some(first.id));
}

#[tokio::test]
async fn failed_rotation_attach_reattaches_old_endpoint() {
    let first = numbered_server(34);
    let second = numbered_server(35);
    let state = Arc::new(RotationState::default());
    let network = Arc::new(RotationNetwork::default());
    *network.fail_address.lock().unwrap() = Some("192.0.2.35".into());
    network.fail_once.store(true, Ordering::SeqCst);
    let core = rotation_core(
        first.clone(),
        second.clone(),
        state.clone(),
        network.clone(),
    );
    core.select_server(first.id).unwrap();
    core.connect().await.unwrap();
    assert!(core.rotate_now().await.is_err());
    assert_eq!(core.snapshot().state, ConnectionState::Connected);
    assert_eq!(core.snapshot().active_server_id, Some(first.id));
    assert!(state.stopped.lock().unwrap().contains(&second.id));
    assert!(!state.stopped.lock().unwrap().contains(&first.id));
    assert_eq!(
        *network.attachments.lock().unwrap(),
        vec!["192.0.2.34", "192.0.2.35", "192.0.2.34"]
    );
    core.disconnect().await.unwrap();
}

#[tokio::test]
async fn rotation_final_polls_and_attributes_usage_to_each_server() {
    let first = numbered_server(36);
    let second = numbered_server(37);
    let state = Arc::new(RotationState::default());
    state.counters.lock().unwrap().insert(
        first.id,
        TrafficSample {
            download_bytes: 1000,
            upload_bytes: 100,
            ..TrafficSample::default()
        },
    );
    state.counters.lock().unwrap().insert(
        second.id,
        TrafficSample {
            download_bytes: 2000,
            upload_bytes: 200,
            ..TrafficSample::default()
        },
    );
    let network = Arc::new(RotationNetwork::default());
    let core = rotation_core(first.clone(), second.clone(), state, network);
    core.select_server(first.id).unwrap();
    core.connect().await.unwrap();
    core.rotate_now().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(second.id));
    let logs = core.recent_logs().unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].server_id, Some(first.id));
    assert_eq!(logs[0].totals.total(), 1100);
    core.disconnect().await.unwrap();
    let logs = core.recent_logs().unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(
        logs.iter()
            .find(|log| log.server_id == Some(second.id))
            .unwrap()
            .totals
            .total(),
        2200
    );
    assert_eq!(
        core.usage(1)
            .unwrap()
            .iter()
            .map(|day| day.totals.total())
            .sum::<u64>(),
        3300
    );
}

#[tokio::test]
async fn counter_reset_is_a_new_baseline_not_duplicate_usage() {
    let first = numbered_server(38);
    let second = numbered_server(39);
    let state = Arc::new(RotationState::default());
    state.counters.lock().unwrap().insert(
        first.id,
        TrafficSample {
            download_bytes: 5000,
            upload_bytes: 500,
            ..TrafficSample::default()
        },
    );
    let network = Arc::new(RotationNetwork::default());
    let core = rotation_core(first.clone(), second.clone(), state.clone(), network);
    core.select_server(first.id).unwrap();
    core.connect().await.unwrap();
    core.start();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let usage_before = core.usage(1).unwrap()[0].totals.total();
    assert_eq!(usage_before, 5500);
    state.counters.lock().unwrap().insert(
        first.id,
        TrafficSample {
            download_bytes: 10,
            upload_bytes: 1,
            ..TrafficSample::default()
        },
    );
    core.rotate_now().await.unwrap();
    core.disconnect().await.unwrap();
    core.shutdown().await;
    assert_eq!(core.usage(1).unwrap()[0].totals.total(), usage_before);
    let second_log = core
        .recent_logs()
        .unwrap()
        .into_iter()
        .find(|log| log.server_id == Some(second.id))
        .unwrap();
    assert_eq!(second_log.totals.total(), 0);
}

struct BlockingEngine {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl ProxyEngine for BlockingEngine {
    async fn start(
        &self,
        _: &ServerConfig,
        _: &[RouteRule],
        _: bool,
        _: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        self.started.notify_one();
        self.release.notified().await;
        Ok(Box::new(Session {
            ticks: Arc::new(AtomicU64::new(0)),
            fail_stop: false,
        }))
    }
}

#[tokio::test]
async fn sign_out_waits_for_inflight_connect_and_finishes_disconnected() {
    let store = Store::in_memory().unwrap();
    store.replace_servers(&[server()]).unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let core = DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(BlockingEngine {
            started: started.clone(),
            release: release.clone(),
        }),
        Arc::new(Network),
    );
    let connecting = {
        let core = core.clone();
        tokio::spawn(async move { core.connect().await })
    };
    started.notified().await;
    let signing_out = {
        let core = core.clone();
        tokio::spawn(async move { core.sign_out().await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!signing_out.is_finished());
    release.notify_one();
    connecting.await.unwrap().unwrap();
    signing_out.await.unwrap().unwrap();
    assert_eq!(core.snapshot().state, ConnectionState::Disconnected);
    assert!(!core.is_authenticated());
}

struct CatalogBackend {
    servers: Vec<ServerConfig>,
}

#[async_trait]
impl AccountBackend for CatalogBackend {
    async fn sign_in(&self, _: &str, _: &str) -> Result<Account, DuneError> {
        self.account().await
    }
    async fn sign_out(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn account(&self) -> Result<Account, DuneError> {
        Ok(Account {
            id: "alice".into(),
            display_name: "alice".into(),
            plan_name: "Mezd".into(),
            member_since: None,
            expires_at: None,
            quota_bytes: None,
            cycle_usage: None,
        })
    }
    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        Ok(self.servers.clone())
    }
    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
        self.private_configs().await
    }
    async fn sessions(&self) -> Result<Vec<AccountSession>, DuneError> {
        Ok(Vec::new())
    }
    async fn revoke_session(&self, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        Ok(())
    }
    async fn change_password(&self, _: &str, _: &str) -> Result<(), DuneError> {
        Ok(())
    }
    async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
    async fn subscription_url(&self) -> Result<String, DuneError> {
        Ok("https://panel.example/s/token".into())
    }
    async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        self.subscription_url().await
    }
}

struct FakeSession {
    latency: u32,
    traffic_unsupported: bool,
}

#[async_trait]
impl ProxySession for FakeSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        if self.traffic_unsupported {
            Err(DuneError::UnsupportedPlatform(
                "MasterDnsVPN does not provide authenticated traffic counters",
            ))
        } else {
            Ok(TrafficSample::default())
        }
    }
    async fn probe(&self) -> Result<u32, DuneError> {
        Ok(self.latency)
    }
    async fn stop(&mut self) -> Result<(), DuneError> {
        Ok(())
    }
    fn socks_address(&self) -> String {
        "127.0.0.1:1080".into()
    }
    fn http_address(&self) -> String {
        "127.0.0.1:1081".into()
    }
}

struct FakeEngine {
    latency: u32,
    traffic_unsupported: bool,
}

#[async_trait]
impl ProxyEngine for FakeEngine {
    async fn start(
        &self,
        _: &ServerConfig,
        _: &[RouteRule],
        _: bool,
        _: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        Ok(Box::new(FakeSession {
            latency: self.latency,
            traffic_unsupported: self.traffic_unsupported,
        }))
    }
}

fn masterdns_private() -> ServerConfig {
    ServerConfig {
        id: Uuid::new_v4(),
        name: "alice MasterDnsVPN".into(),
        country_code: "US".into(),
        city_en: "New York".into(),
        city_fa: "نیویورک".into(),
        protocol: Protocol::MasterDnsVpn,
        engine: EngineKind::MasterDnsVpn,
        visibility: ServerVisibility::Private,
        source: ServerSource::PrivateBackend,
        payload: "masterdnsvpn://test".into(),
        metadata: std::collections::BTreeMap::from([("mezd_user_id".into(), "alice".into())]),
    }
}

fn emergency_core(
    xray_private: ServerConfig,
    masterdns: ServerConfig,
    masterdns_engine: FakeEngine,
) -> Arc<DuneCore> {
    let store = Store::in_memory().unwrap();
    store
        .replace_servers(&[server(), xray_private.clone(), masterdns.clone()])
        .unwrap();
    let core = DuneCore::new(
        store,
        Arc::new(Provider { server: server() }),
        Arc::new(CatalogBackend {
            servers: vec![xray_private, masterdns],
        }),
        Arc::new(FakeEngine {
            latency: 23,
            traffic_unsupported: false,
        }),
        Arc::new(Network),
    );
    core.register_engine(EngineKind::MasterDnsVpn, Arc::new(masterdns_engine));
    core
}

#[tokio::test]
async fn automatic_never_picks_masterdns_but_manual_or_preferred_does() {
    let xray_private = private_server("192.0.2.40");
    let masterdns = masterdns_private();
    let core = emergency_core(
        xray_private.clone(),
        masterdns.clone(),
        FakeEngine {
            latency: 1,
            traffic_unsupported: false,
        },
    );
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    // MasterDnsVPN probes fastest, yet automatic selection must skip it.
    core.test_private().await.unwrap();
    core.select_automatic().unwrap();
    core.connect().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(xray_private.id));
    core.disconnect().await.unwrap();

    // Explicit manual selection is the emergency path and must work.
    core.select_server(masterdns.id).unwrap();
    core.connect().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(masterdns.id));
    core.disconnect().await.unwrap();

    // Explicitly preferring the emergency protocol also opts in.
    core.update_settings(|settings| {
        settings.preferred_protocol = Protocol::MasterDnsVpn;
    })
    .unwrap();
    core.select_automatic().unwrap();
    core.connect().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(masterdns.id));
    core.disconnect().await.unwrap();
}

#[tokio::test]
async fn rotation_never_rotates_into_masterdns() {
    let xray_private = private_server("192.0.2.41");
    let masterdns = masterdns_private();
    let core = emergency_core(
        xray_private.clone(),
        masterdns.clone(),
        FakeEngine {
            latency: 1,
            traffic_unsupported: false,
        },
    );
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    core.test_private().await.unwrap();
    core.select_server(xray_private.id).unwrap();
    core.connect().await.unwrap();
    core.rotate_now().await.unwrap();
    assert_eq!(core.snapshot().active_server_id, Some(server().id));
    core.disconnect().await.unwrap();
}

#[tokio::test]
async fn unsupported_traffic_counters_warn_once_and_record_no_usage() {
    let masterdns = masterdns_private();
    let core = emergency_core(
        private_server("192.0.2.42"),
        masterdns.clone(),
        FakeEngine {
            latency: 1,
            traffic_unsupported: true,
        },
    );
    core.sign_in("alice", "password").await.unwrap();
    core.sync_private_configs().await.unwrap();
    core.select_server(masterdns.id).unwrap();
    let mut events = core.subscribe();
    core.connect().await.unwrap();
    core.start();
    tokio::time::sleep(Duration::from_millis(2400)).await;
    core.disconnect().await.unwrap();
    core.shutdown().await;
    let mut warnings = 0;
    while let Ok(event) = events.try_recv() {
        if matches!(event, CoreEvent::Warning(message) if message.contains("does not provide")) {
            warnings += 1;
        }
    }
    assert_eq!(warnings, 1);
    assert_eq!(
        core.usage(1)
            .unwrap()
            .iter()
            .map(|day| day.totals.total())
            .sum::<u64>(),
        0
    );
}

#[test]
fn settings_write_drops_manual_selection_of_unknown_server() {
    let core = DuneCore::new(
        Store::in_memory().unwrap(),
        Arc::new(Provider { server: server() }),
        Arc::new(UnconfiguredBackend),
        Arc::new(Engine),
        Arc::new(Network),
    );
    core.update_settings(|settings| {
        settings.selection_mode = SelectionMode::Manual;
        settings.selected_server = Some(Uuid::new_v4());
    })
    .unwrap();
    assert_eq!(core.settings().selection_mode, SelectionMode::Automatic);
    assert_eq!(core.settings().selected_server, None);
}
