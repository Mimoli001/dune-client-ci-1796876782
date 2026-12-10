use crate::{CoreEvent, NetworkController, ProxyEndpoint};
use chrono::Utc;
use dune_api::{AccountBackend, PublicConfigProvider, PublicConfigStatus};
use dune_domain::*;
use dune_routing::SmartRouter;
use dune_store::Store;
use dune_xray::{ProxyEngine, ProxySession};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, Mutex as AsyncMutex},
    task::JoinHandle,
};
use uuid::Uuid;

pub struct DuneCore {
    store: Store,
    provider: Arc<dyn PublicConfigProvider>,
    backend: Arc<dyn AccountBackend>,
    engines: RwLock<HashMap<EngineKind, Arc<dyn ProxyEngine>>>,
    network: Arc<dyn NetworkController>,
    settings: RwLock<Settings>,
    settings_update: Mutex<()>,
    account: RwLock<Option<dune_api::Account>>,
    servers: RwLock<Vec<ServerConfig>>,
    public_config_etag: RwLock<Option<String>>,
    health: RwLock<HashMap<Uuid, ServerHealth>>,
    snapshot: RwLock<ConnectionSnapshot>,
    events: broadcast::Sender<CoreEvent>,
    operation: AsyncMutex<()>,
    session: AsyncMutex<Option<Box<dyn ProxySession>>>,
    traffic_poll: AsyncMutex<()>,
    previous_counters: Mutex<TrafficSample>,
    traffic_unsupported_notified: AtomicBool,
    active_log: Mutex<Option<ConnectionLog>>,
    background: Mutex<Option<JoinHandle<()>>>,
    running: AtomicBool,
}

impl DuneCore {
    pub fn new(
        store: Store,
        provider: Arc<dyn PublicConfigProvider>,
        backend: Arc<dyn AccountBackend>,
        xray: Arc<dyn ProxyEngine>,
        network: Arc<dyn NetworkController>,
    ) -> Arc<Self> {
        let mut settings = store.load_settings().unwrap_or_else(|error| {
            tracing::warn!(%error, "failed to load settings; using safe defaults");
            Settings::default()
        });
        // Cached private configurations are not usable until a backend session
        // has proved which account owns them. Startup restore fetches them
        // again; retaining another account's credentials is never worthwhile.
        let servers = store
            .servers()
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "failed to load server cache");
                Vec::new()
            })
            .into_iter()
            .filter(|server| server.visibility == ServerVisibility::Public)
            .collect::<Vec<_>>();
        if let Err(error) = store.replace_servers(&servers) {
            tracing::warn!(%error, "failed to remove cached private configurations");
        }
        if settings
            .selected_server
            .is_some_and(|id| !servers.iter().any(|server| server.id == id))
        {
            settings.selection_mode = SelectionMode::Automatic;
            settings.selected_server = None;
        }
        let public_config_etag = store.public_config_etag().unwrap_or_else(|error| {
            tracing::warn!(%error, "failed to load public catalog validator");
            None
        });
        let (events, _) = broadcast::channel(512);
        let mut engines = HashMap::new();
        engines.insert(EngineKind::Xray, xray);
        Arc::new(Self {
            store,
            provider,
            backend,
            engines: RwLock::new(engines),
            network,
            settings: RwLock::new(settings),
            settings_update: Mutex::new(()),
            account: RwLock::new(None),
            servers: RwLock::new(servers),
            public_config_etag: RwLock::new(public_config_etag),
            health: RwLock::new(HashMap::new()),
            snapshot: RwLock::new(ConnectionSnapshot::default()),
            events,
            operation: AsyncMutex::new(()),
            session: AsyncMutex::new(None),
            traffic_poll: AsyncMutex::new(()),
            previous_counters: Mutex::new(TrafficSample::default()),
            traffic_unsupported_notified: AtomicBool::new(false),
            active_log: Mutex::new(None),
            background: Mutex::new(None),
            running: AtomicBool::new(false),
        })
    }

    pub fn register_engine(&self, kind: EngineKind, engine: Arc<dyn ProxyEngine>) {
        self.engines.write().insert(kind, engine);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }
    pub fn settings(&self) -> Settings {
        self.settings.read().clone()
    }
    pub fn servers(&self) -> Vec<ServerConfig> {
        self.servers.read().clone()
    }
    pub fn snapshot(&self) -> ConnectionSnapshot {
        self.snapshot.read().clone()
    }
    pub fn health(&self) -> HashMap<Uuid, ServerHealth> {
        self.health.read().clone()
    }
    pub fn account(&self) -> Option<dune_api::Account> {
        self.account.read().clone()
    }
    pub fn is_authenticated(&self) -> bool {
        self.account.read().is_some()
    }

    pub async fn sign_in(
        &self,
        username: &str,
        password: &str,
    ) -> Result<dune_api::Account, DuneError> {
        if username.trim().is_empty() || password.is_empty() {
            return Err(DuneError::InvalidConfig(
                "username and password are required".into(),
            ));
        }
        let _operation = self.operation.lock().await;
        let disconnect = self.disconnect_locked().await;
        let cleanup = self.local_logout_locked();
        disconnect.or(cleanup)?;
        let account = self.backend.sign_in(username.trim(), password).await?;
        // Publish the account only after the settings transition persisted;
        // a storage failure must not leave a signed-in account behind a
        // sign-in the caller was told failed.
        self.update_settings(|settings| settings.guest = false)?;
        *self.account.write() = Some(account.clone());
        Ok(account)
    }

    pub fn continue_as_guest(&self) -> Result<(), DuneError> {
        self.update_settings(|settings| settings.guest = true)
    }

    pub async fn sign_out(&self) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        let disconnect = self.disconnect_locked().await;
        let remote = self.backend.sign_out().await;
        // Local credentials and another account's configurations are removed
        // even if teardown, the network, or the remote revocation fails.
        let cleanup = self.local_logout_locked();
        disconnect.and(remote).and(cleanup)
    }

    pub fn usage(&self, days: u32) -> Result<Vec<DailyUsage>, DuneError> {
        let end = Utc::now().date_naive();
        let start = end - chrono::Duration::days(i64::from(days.saturating_sub(1)));
        let stored = self
            .store
            .usage_since(start)
            .map_err(|e| DuneError::Storage(e.to_string()))?;
        let mut by_day = stored
            .into_iter()
            .map(|v| (v.day, v.totals))
            .collect::<std::collections::BTreeMap<_, _>>();
        Ok((0..days)
            .map(|offset| {
                let day = start + chrono::Duration::days(i64::from(offset));
                DailyUsage {
                    day,
                    totals: by_day.remove(&day).unwrap_or_default(),
                }
            })
            .collect())
    }

    pub fn recent_logs(&self) -> Result<Vec<ConnectionLog>, DuneError> {
        self.store
            .recent_logs(6)
            .map_err(|e| DuneError::Storage(e.to_string()))
    }

    pub async fn sessions(&self) -> Result<Vec<dune_api::Session>, DuneError> {
        let _operation = self.operation.lock().await;
        match self.backend.sessions().await {
            Ok(sessions) => Ok(sessions),
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    pub async fn revoke_session(&self, id: &str) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        match self.backend.revoke_session(id).await {
            Ok(()) => Ok(()),
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    pub async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        match self.backend.revoke_other_sessions().await {
            Ok(()) => Ok(()),
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    pub async fn set_two_factor(&self, enabled: bool) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        match self.backend.set_two_factor(enabled).await {
            Ok(()) => Ok(()),
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    pub async fn change_password(&self, current: &str, new: &str) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        let disconnect = self.disconnect_locked().await;
        let remote = self.backend.change_password(current, new).await;
        let cleanup = self.local_logout_locked();
        disconnect.and(remote).and(cleanup)
    }
    pub async fn subscription_url(&self) -> Result<String, DuneError> {
        let _operation = self.operation.lock().await;
        match self.backend.subscription_url().await {
            Ok(url) => Ok(url),
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    pub async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        let _operation = self.operation.lock().await;
        match self.backend.reset_subscription_url().await {
            Ok(url) => Ok(url),
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    /// Re-read quota, expiry, and account metadata from the authenticated
    /// backend. A response for a different account identity is treated as a
    /// stale-session race and fails closed with a local logout.
    pub async fn refresh_account(&self) -> Result<dune_api::Account, DuneError> {
        let _operation = self.operation.lock().await;
        let current = self
            .account
            .read()
            .clone()
            .ok_or(DuneError::BackendUnavailable("account"))?;
        match self.backend.account().await {
            Ok(account) if account.id == current.id => {
                *self.account.write() = Some(account.clone());
                let _ = self.events.send(CoreEvent::AccountChanged(account.clone()));
                Ok(account)
            }
            Ok(_) => {
                let _ = self.disconnect_locked().await;
                let _ = self.local_logout_locked();
                Err(DuneError::AuthenticationExpired)
            }
            Err(error) => Err(self.backend_failure_locked(error).await),
        }
    }
    pub async fn sync_private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        let _operation = self.operation.lock().await;
        self.sync_private_configs_locked().await
    }

    pub fn start(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let core = Arc::clone(self);
        *self.background.lock() = Some(tokio::spawn(async move { core.monitor_loop().await }));
    }

    pub async fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(task) = self.background.lock().take() {
            task.abort();
        }
        let _ = self.disconnect().await;
    }

    pub fn update_settings(&self, update: impl FnOnce(&mut Settings)) -> Result<(), DuneError> {
        let _update = self.settings_update.lock();
        let mut candidate = self.settings();
        update(&mut candidate);
        candidate.sanitize();
        self.sanitize_selection(&mut candidate);
        self.store
            .save_settings(&candidate)
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        *self.settings.write() = candidate.clone();
        let _ = self.events.send(CoreEvent::SettingsChanged(candidate));
        Ok(())
    }

    pub async fn refresh_public(&self) -> Result<usize, DuneError> {
        let _operation = self.operation.lock().await;
        let previous_etag = self.public_config_etag.read().clone();
        let snapshot = self.provider.fetch(previous_etag.as_deref()).await?;
        let status = snapshot.status();
        let etag = if status == PublicConfigStatus::NotModified && snapshot.etag.is_none() {
            previous_etag
        } else {
            snapshot.etag.clone()
        };
        let existing = self.servers();
        let private: Vec<_> = existing
            .iter()
            .filter(|server| {
                server.visibility == ServerVisibility::Private && self.server_allowed(server)
            })
            .cloned()
            .collect();
        let mut servers = match status {
            PublicConfigStatus::Fresh => snapshot.servers,
            PublicConfigStatus::NotModified => existing
                .into_iter()
                .filter(|server| server.visibility == ServerVisibility::Public)
                .collect::<Vec<_>>(),
            PublicConfigStatus::Empty => Vec::new(),
        };
        if status == PublicConfigStatus::NotModified && servers.is_empty() {
            return Err(DuneError::Engine(
                "public configs were unchanged but no local cache is available".into(),
            ));
        }
        servers.extend(private);
        self.store
            .replace_public_catalog(&servers, etag.as_deref())
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        *self.public_config_etag.write() = etag;
        let count = servers
            .iter()
            .filter(|s| s.visibility == ServerVisibility::Public)
            .count();
        *self.servers.write() = servers;
        let _ = self.events.send(CoreEvent::ServersChanged);
        Ok(count)
    }

    pub fn select_server(&self, id: Uuid) -> Result<(), DuneError> {
        let server = self
            .servers()
            .into_iter()
            .find(|s| s.id == id)
            .ok_or(DuneError::NoServerAvailable)?;
        if !self.server_allowed(&server) {
            return Err(DuneError::BackendUnavailable("private server selection"));
        }
        self.update_settings(|s| {
            s.selection_mode = SelectionMode::Manual;
            s.selected_server = Some(id);
        })
    }

    pub fn select_automatic(&self) -> Result<(), DuneError> {
        self.update_settings(|s| s.selection_mode = SelectionMode::Automatic)
    }

    pub fn add_rule(
        &self,
        value: String,
        kind: RuleKind,
        action: RouteAction,
    ) -> Result<(), DuneError> {
        let value = dune_routing::normalize_rule_value(&value, kind)?;
        self.update_settings(|settings| {
            if let Some(rule) = settings
                .rules
                .iter_mut()
                .find(|r| r.kind == kind && r.value.eq_ignore_ascii_case(&value))
            {
                rule.action = action;
                rule.enabled = true;
            } else {
                settings.rules.push(RouteRule::new(value, kind, action));
            }
        })
    }

    pub fn remove_rule(&self, id: Uuid) -> Result<(), DuneError> {
        self.update_settings(|s| s.rules.retain(|r| r.id != id))
    }

    pub fn set_rule_action(&self, id: Uuid, action: RouteAction) -> Result<(), DuneError> {
        self.update_settings(|s| {
            if let Some(rule) = s.rules.iter_mut().find(|r| r.id == id) {
                rule.action = action;
            }
        })
    }

    pub fn apply_preset(&self, index: usize) -> Result<usize, DuneError> {
        let preset = dune_routing::PRESETS
            .get(index)
            .ok_or_else(|| DuneError::InvalidConfig("unknown preset".into()))?;
        let mut added = 0;
        self.update_settings(|s| added = dune_routing::apply_preset(&mut s.rules, preset))?;
        Ok(added)
    }

    pub fn check_route(&self, target: RouteTarget) -> RouteDecision {
        let settings = self.settings();
        SmartRouter::new(
            settings.rules,
            if settings.default_action_proxy {
                RouteAction::Proxy
            } else {
                RouteAction::Direct
            },
        )
        .decide(&target)
    }

    pub async fn connect(self: &Arc<Self>) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        if self.snapshot().state.is_online() || self.snapshot().state.is_busy() {
            return Ok(());
        }
        self.set_state(ConnectionState::Preparing);
        let server = match self.choose_server(None) {
            Ok(server) => server,
            Err(error) => {
                self.fail(None, error.to_string());
                return Err(error);
            }
        };
        self.set_state(ConnectionState::Connecting);
        let engine = match self.engine_for(&server) {
            Ok(engine) => engine,
            Err(error) => {
                self.fail(Some(&server), error.to_string());
                return Err(error);
            }
        };
        let settings = self.settings();
        let mut session = match engine
            .start(
                &server,
                &settings.rules,
                settings.default_action_proxy,
                settings.bypass_lan,
            )
            .await
        {
            Ok(session) => session,
            Err(error) => {
                self.fail(Some(&server), error.to_string());
                return Err(error);
            }
        };
        let latency = match session.probe().await {
            Ok(latency) => latency,
            Err(error) => {
                let _ = session.stop().await;
                self.health.write().insert(
                    server.id,
                    ServerHealth {
                        reachable: false,
                        ..ServerHealth::default()
                    },
                );
                self.fail(Some(&server), error.to_string());
                return Err(error);
            }
        };
        self.health.write().insert(
            server.id,
            ServerHealth {
                latency_ms: Some(latency),
                reachable: true,
                load_percent: None,
            },
        );
        let endpoint = endpoint_for(&server, session.as_ref(), &settings);
        if let Err(error) = self
            .network
            .attach(
                &endpoint,
                settings.routing_mode,
                settings.kill_switch,
                settings.bypass_lan,
            )
            .await
        {
            let _ = session.stop().await;
            let _ = self.network.detach(true).await;
            self.fail(Some(&server), error.to_string());
            return Err(error);
        }
        *self.session.lock().await = Some(session);
        *self.previous_counters.lock() = TrafficSample::default();
        self.traffic_unsupported_notified
            .store(false, Ordering::SeqCst);
        let now = Utc::now();
        self.start_log(&server, now);
        {
            let mut snapshot = self.snapshot.write();
            snapshot.state = ConnectionState::Connected;
            snapshot.active_server_id = Some(server.id);
            snapshot.connected_since = Some(now);
            snapshot.next_rotation_seconds = (settings.selection_mode == SelectionMode::Automatic)
                .then_some(settings.rotation_minutes * 60);
            snapshot.failure = None;
        }
        self.emit_snapshot();
        Ok(())
    }

    pub async fn disconnect(&self) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        self.disconnect_locked().await
    }

    pub async fn toggle(self: &Arc<Self>) -> Result<(), DuneError> {
        if self.snapshot().state.is_online() {
            self.disconnect().await
        } else {
            self.connect().await
        }
    }

    async fn rotate(self: &Arc<Self>) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        self.rotate_locked().await
    }

    /// Runs the same checked transition used by automatic rotation. This is
    /// also useful for an explicit user-requested rotation.
    pub async fn rotate_now(self: &Arc<Self>) -> Result<(), DuneError> {
        self.rotate().await
    }

    async fn rotate_locked(&self) -> Result<(), DuneError> {
        if !self.snapshot().state.is_online() {
            return Ok(());
        }
        let current = self.snapshot().active_server_id;
        let server = self.choose_server(current)?;
        let current_server = current.and_then(|id| {
            self.servers
                .read()
                .iter()
                .find(|server| server.id == id && self.server_allowed(server))
                .cloned()
        });
        let Some(current_server) = current_server else {
            return Err(DuneError::NoServerAvailable);
        };
        let settings = self.settings();
        self.poll_traffic().await;
        if self.session.lock().await.is_none() {
            let error = DuneError::Engine("active proxy session is missing during rotation".into());
            self.fail(Some(&current_server), error.to_string());
            self.finish_log(false).await;
            return Err(error);
        }
        self.set_state(ConnectionState::SwitchingServer);
        #[cfg(not(target_os = "android"))]
        {
            self.rotate_desktop(current_server, server, settings).await
        }
        #[cfg(target_os = "android")]
        {
            self.rotate_android(current_server, server, settings).await
        }
    }

    async fn start_candidate(
        &self,
        server: &ServerConfig,
        settings: &Settings,
    ) -> Result<(Box<dyn ProxySession>, u32), DuneError> {
        let mut session = self
            .engine_for(server)?
            .start(
                server,
                &settings.rules,
                settings.default_action_proxy,
                settings.bypass_lan,
            )
            .await?;
        match session.probe().await {
            Ok(latency) => {
                self.health.write().insert(
                    server.id,
                    ServerHealth {
                        latency_ms: Some(latency),
                        reachable: true,
                        load_percent: None,
                    },
                );
                Ok((session, latency))
            }
            Err(error) => {
                let _ = session.stop().await;
                self.health.write().insert(
                    server.id,
                    ServerHealth {
                        reachable: false,
                        ..ServerHealth::default()
                    },
                );
                Err(error)
            }
        }
    }

    fn restore_rotation_snapshot(&self, server_id: Uuid, settings: &Settings) {
        let mut snapshot = self.snapshot.write();
        snapshot.state = ConnectionState::Connected;
        snapshot.active_server_id = Some(server_id);
        snapshot.next_rotation_seconds = Some(settings.rotation_minutes * 60);
        snapshot.failure = None;
        drop(snapshot);
        self.emit_snapshot();
    }

    async fn complete_rotation(&self, server: ServerConfig, next: Box<dyn ProxySession>) {
        let previous = self.session.lock().await.replace(next);
        if let Some(mut previous) = previous {
            if let Err(error) = previous.stop().await {
                tracing::warn!(%error, "previous proxy session did not stop cleanly");
            }
        }
        *self.previous_counters.lock() = TrafficSample::default();
        self.traffic_unsupported_notified
            .store(false, Ordering::SeqCst);
        self.finish_log(true).await;
        let now = Utc::now();
        self.start_log(&server, now);
        let mut snapshot = self.snapshot.write();
        snapshot.state = ConnectionState::Connected;
        snapshot.active_server_id = Some(server.id);
        snapshot.connected_since = Some(now);
        snapshot.next_rotation_seconds = Some(self.settings().rotation_minutes * 60);
        snapshot.failure = None;
        drop(snapshot);
        self.emit_snapshot();
    }

    #[cfg(not(target_os = "android"))]
    async fn rotate_desktop(
        &self,
        current: ServerConfig,
        next: ServerConfig,
        settings: Settings,
    ) -> Result<(), DuneError> {
        let old_endpoint = {
            let session = self.session.lock().await;
            let Some(session) = session.as_ref() else {
                return Err(DuneError::Engine(
                    "active proxy session is missing during rotation".into(),
                ));
            };
            endpoint_for(&current, session.as_ref(), &settings)
        };
        let (mut next_session, _) = match self.start_candidate(&next, &settings).await {
            Ok(candidate) => candidate,
            Err(error) => {
                self.restore_rotation_snapshot(current.id, &settings);
                return Err(error);
            }
        };
        if let Err(error) = self
            .network
            .attach(
                &endpoint_for(&next, next_session.as_ref(), &settings),
                settings.routing_mode,
                settings.kill_switch,
                settings.bypass_lan,
            )
            .await
        {
            let _ = next_session.stop().await;
            match self
                .network
                .attach(
                    &old_endpoint,
                    settings.routing_mode,
                    settings.kill_switch,
                    settings.bypass_lan,
                )
                .await
            {
                Ok(()) => self.restore_rotation_snapshot(current.id, &settings),
                Err(rollback) => {
                    tracing::error!(%rollback, "failed to restore the previous network path");
                    let _ = self.network.detach(true).await;
                    if let Some(mut previous) = self.session.lock().await.take() {
                        let _ = previous.stop().await;
                    }
                    self.finish_log(false).await;
                    self.fail(Some(&next), error.to_string());
                }
            }
            return Err(error);
        }
        self.complete_rotation(next, next_session).await;
        Ok(())
    }

    #[cfg(target_os = "android")]
    async fn rotate_android(
        &self,
        current: ServerConfig,
        next: ServerConfig,
        settings: Settings,
    ) -> Result<(), DuneError> {
        let Some(mut previous) = self.session.lock().await.take() else {
            return Err(DuneError::Engine(
                "active proxy session is missing during rotation".into(),
            ));
        };
        if let Err(error) = previous.stop().await {
            let endpoint = endpoint_for(&current, previous.as_ref(), &settings);
            match self
                .network
                .attach(
                    &endpoint,
                    settings.routing_mode,
                    settings.kill_switch,
                    settings.bypass_lan,
                )
                .await
            {
                Ok(()) => {
                    *self.session.lock().await = Some(previous);
                    self.restore_rotation_snapshot(current.id, &settings);
                }
                Err(rollback) => {
                    let _ = previous.stop().await;
                    let _ = self.network.detach(true).await;
                    self.finish_log(false).await;
                    self.fail(Some(&current), rollback.to_string());
                }
            }
            return Err(error);
        }
        drop(previous);
        let candidate = self.start_candidate(&next, &settings).await;
        let (mut next_session, _) = match candidate {
            Ok(candidate) => candidate,
            Err(error) => {
                self.rollback_android(&current, &settings).await;
                return Err(error);
            }
        };
        if let Err(error) = self
            .network
            .attach(
                &endpoint_for(&next, next_session.as_ref(), &settings),
                settings.routing_mode,
                settings.kill_switch,
                settings.bypass_lan,
            )
            .await
        {
            let _ = next_session.stop().await;
            self.rollback_android(&current, &settings).await;
            return Err(error);
        }
        self.complete_rotation(next, next_session).await;
        Ok(())
    }

    #[cfg(target_os = "android")]
    async fn rollback_android(&self, current: &ServerConfig, settings: &Settings) {
        match self.start_candidate(current, settings).await {
            Ok((session, _)) => {
                let endpoint = endpoint_for(current, session.as_ref(), settings);
                match self
                    .network
                    .attach(
                        &endpoint,
                        settings.routing_mode,
                        settings.kill_switch,
                        settings.bypass_lan,
                    )
                    .await
                {
                    Ok(()) => {
                        *self.session.lock().await = Some(session);
                        *self.previous_counters.lock() = TrafficSample::default();
                        self.traffic_unsupported_notified
                            .store(false, Ordering::SeqCst);
                        self.restore_rotation_snapshot(current.id, settings);
                    }
                    Err(error) => {
                        let mut session = session;
                        let _ = session.stop().await;
                        self.fail(Some(current), error.to_string());
                        self.finish_log(false).await;
                    }
                }
            }
            Err(error) => {
                let _ = self.network.detach(true).await;
                self.fail(Some(current), error.to_string());
                self.finish_log(false).await;
            }
        }
    }

    pub async fn test_all(&self) -> Result<(), DuneError> {
        self.test_visibility(ServerVisibility::Public).await
    }

    pub async fn test_private(&self) -> Result<(), DuneError> {
        if !self.is_authenticated() {
            return Err(DuneError::BackendUnavailable("private location testing"));
        }
        self.test_visibility(ServerVisibility::Private).await
    }

    async fn test_visibility(&self, visibility: ServerVisibility) -> Result<(), DuneError> {
        // Android has one process-wide VpnService and one consent/start latch.
        // Serialize with connection operations and never replace an active tunnel
        // merely to measure other locations.
        #[cfg(target_os = "android")]
        let _operation = self.operation.lock().await;
        #[cfg(target_os = "android")]
        if self.snapshot().state != ConnectionState::Disconnected
            && self.snapshot().state != ConnectionState::Failed
        {
            return Err(DuneError::Engine(
                "disconnect before testing Android locations".into(),
            ));
        }
        let servers = self
            .servers()
            .into_iter()
            .filter(|server| server.visibility == visibility && self.server_allowed(server))
            .collect::<Vec<_>>();
        let mut jobs = tokio::task::JoinSet::new();
        let concurrency = if cfg!(target_os = "android") { 1 } else { 3 };
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
        for server in servers {
            let Some(engine) = self.engines.read().get(&server.engine).cloned() else {
                continue;
            };
            let semaphore = Arc::clone(&semaphore);
            jobs.spawn(async move {
                let id = server.id;
                let result = async {
                    let _permit = semaphore
                        .acquire_owned()
                        .await
                        .map_err(|_| DuneError::Cancelled)?;
                    let mut session = engine.start(&server, &[], true, true).await?;
                    let result = session.probe().await;
                    let _ = session.stop().await;
                    result
                }
                .await;
                (id, result)
            });
        }
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok((id, Ok(latency))) => {
                    self.health.write().insert(
                        id,
                        ServerHealth {
                            latency_ms: Some(latency),
                            reachable: true,
                            load_percent: None,
                        },
                    );
                }
                Ok((id, Err(_))) => {
                    self.health.write().insert(
                        id,
                        ServerHealth {
                            latency_ms: None,
                            reachable: false,
                            load_percent: None,
                        },
                    );
                }
                Err(_) => { /* a cancelled test leaves its previous health untouched */ }
            }
        }
        let _ = self.events.send(CoreEvent::ServersChanged);
        Ok(())
    }

    fn engine_for(&self, server: &ServerConfig) -> Result<Arc<dyn ProxyEngine>, DuneError> {
        self.engines
            .read()
            .get(&server.engine)
            .cloned()
            .ok_or_else(|| {
                DuneError::Engine(format!("no {:?} engine is registered", server.engine))
            })
    }

    fn choose_server(&self, excluded: Option<Uuid>) -> Result<ServerConfig, DuneError> {
        let settings = self.settings();
        let health = self.health();
        let candidates = self.servers();
        if settings.selection_mode == SelectionMode::Manual && excluded.is_none() {
            return settings
                .selected_server
                .and_then(|id| {
                    candidates
                        .iter()
                        .find(|s| s.id == id && self.server_allowed(s))
                        .cloned()
                })
                .ok_or(DuneError::NoServerAvailable);
        }
        // Automatic selection (initial connect and rotation alike) never
        // picks the emergency-only MasterDnsVPN engine. It remains
        // reachable only by an explicit manual selection or by explicitly
        // setting the preferred protocol to it.
        let emergency_explicit = settings.preferred_protocol == Protocol::MasterDnsVpn;
        candidates
            .into_iter()
            .filter(|server| {
                self.server_allowed(server)
                    && Some(server.id) != excluded
                    && (emergency_explicit
                        || (server.engine != EngineKind::MasterDnsVpn
                            && server.protocol != Protocol::MasterDnsVpn))
                    && (settings.preferred_protocol == Protocol::Auto
                        || server.protocol == settings.preferred_protocol)
                    && health.get(&server.id).is_none_or(|health| health.reachable)
            })
            .min_by_key(|server| health.get(&server.id).copied().unwrap_or_default().score())
            .ok_or(DuneError::NoServerAvailable)
    }

    /// A manual selection may only point at a server that is still in the
    /// catalog and owned by the signed-in account. Enforced on every
    /// settings write so a logout/account switch racing `select_server`
    /// can never persist another account's private server as selected.
    fn sanitize_selection(&self, settings: &mut Settings) {
        if settings.selection_mode != SelectionMode::Manual {
            return;
        }
        let Some(selected) = settings.selected_server else {
            return;
        };
        let allowed = self
            .servers
            .read()
            .iter()
            .find(|server| server.id == selected)
            .is_some_and(|server| self.server_allowed(server));
        if !allowed {
            settings.selection_mode = SelectionMode::Automatic;
            settings.selected_server = None;
        }
    }

    fn server_allowed(&self, server: &ServerConfig) -> bool {
        match server.visibility {
            ServerVisibility::Public => true,
            ServerVisibility::Private => self
                .account
                .read()
                .as_ref()
                .is_some_and(|account| server.private_owner() == Some(account.id.as_str())),
        }
    }

    fn local_logout_locked(&self) -> Result<(), DuneError> {
        *self.account.write() = None;
        let public = self
            .servers
            .read()
            .iter()
            .filter(|server| server.visibility == ServerVisibility::Public)
            .cloned()
            .collect::<Vec<_>>();
        // Memory is cleared first so a storage failure cannot leave private
        // credentials selectable in the running process.
        *self.servers.write() = public.clone();
        self.health
            .write()
            .retain(|id, _| public.iter().any(|server| server.id == *id));
        let persisted = self
            .store
            .replace_servers(&public)
            .map_err(|error| DuneError::Storage(error.to_string()));
        let settings = self.update_settings(|settings| {
            settings.guest = false;
            settings.selection_mode = SelectionMode::Automatic;
            settings.selected_server = None;
        });
        let _ = self.events.send(CoreEvent::ServersChanged);
        persisted.and(settings)
    }

    async fn backend_failure_locked(&self, error: DuneError) -> DuneError {
        if matches!(error, DuneError::AuthenticationExpired) {
            let _ = self.disconnect_locked().await;
            let _ = self.local_logout_locked();
        }
        error
    }

    async fn sync_private_configs_locked(&self) -> Result<Vec<ServerConfig>, DuneError> {
        let account = self
            .account
            .read()
            .clone()
            .ok_or(DuneError::BackendUnavailable("private configurations"))?;
        let fetched = match self.backend.sync_subscription().await {
            Ok(private) => private,
            Err(error) => return Err(self.backend_failure_locked(error).await),
        };
        let mut private = Vec::with_capacity(fetched.len());
        for mut server in fetched {
            if server.visibility != ServerVisibility::Private {
                return Err(DuneError::InvalidConfig(
                    "private backend returned a public configuration".into(),
                ));
            }
            // The dedicated MasterDnsVPN engine must never be routed to
            // Xray (or vice versa); reject the catalog instead of
            // persisting a credential under the wrong engine.
            if (server.engine == EngineKind::MasterDnsVpn)
                != (server.protocol == Protocol::MasterDnsVpn)
            {
                return Err(DuneError::InvalidConfig(
                    "private backend returned a mismatched MasterDnsVPN engine/protocol".into(),
                ));
            }
            match server.private_owner() {
                Some(owner) if owner != account.id => {
                    return Err(DuneError::InvalidConfig(
                        "private backend returned another account's configuration".into(),
                    ))
                }
                Some(_) => {}
                None => {
                    // Other AccountBackend implementations do not necessarily
                    // use Mezd metadata. Bind their authenticated response to
                    // this account before it becomes visible or persistent.
                    server
                        .metadata
                        .insert("mezd_user_id".into(), account.id.clone());
                }
            }
            private.push(server);
        }
        let mut ids = HashSet::new();
        if private.iter().any(|server| !ids.insert(server.id)) {
            return Err(DuneError::InvalidConfig(
                "private backend returned duplicate configurations".into(),
            ));
        }
        let mut servers = self
            .servers
            .read()
            .iter()
            .filter(|server| server.visibility == ServerVisibility::Public)
            .cloned()
            .collect::<Vec<_>>();
        if servers.iter().any(|server| ids.contains(&server.id)) {
            return Err(DuneError::InvalidConfig(
                "private and public configuration IDs collide".into(),
            ));
        }
        servers.extend(private.iter().cloned());
        self.store
            .replace_servers(&servers)
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        *self.servers.write() = servers;
        let _ = self.events.send(CoreEvent::ServersChanged);
        Ok(private)
    }

    async fn restore_account(&self) {
        let _operation = self.operation.lock().await;
        if self.account.read().is_some() || self.settings().guest {
            return;
        }
        match self.backend.account().await {
            Ok(account) => {
                *self.account.write() = Some(account);
                if let Err(error) = self.sync_private_configs_locked().await {
                    if matches!(error, DuneError::AuthenticationExpired) {
                        return;
                    }
                    tracing::warn!(%error, "failed to restore private configurations");
                }
                let _ = self.events.send(CoreEvent::ServersChanged);
            }
            Err(DuneError::AuthenticationExpired) => {
                let _ = self.local_logout_locked();
            }
            Err(error) => {
                tracing::warn!(%error, "failed to restore the authenticated account");
            }
        }
    }

    async fn disconnect_locked(&self) -> Result<(), DuneError> {
        if self.session.lock().await.is_some() {
            self.poll_traffic().await;
        }
        self.set_state(ConnectionState::Disconnecting);
        let network_result = self.network.detach(true).await;
        let stop_result = if let Some(mut session) = self.session.lock().await.take() {
            session.stop().await
        } else {
            Ok(())
        };
        // Always finish the local session and return to a usable state, even if
        // a platform helper or sidecar reports an error during teardown.
        self.finish_log(true).await;
        *self.previous_counters.lock() = TrafficSample::default();
        self.traffic_unsupported_notified
            .store(false, Ordering::SeqCst);
        *self.snapshot.write() = ConnectionSnapshot::default();
        self.emit_snapshot();
        network_result.and(stop_result)
    }

    fn start_log(&self, server: &ServerConfig, started_at: chrono::DateTime<Utc>) {
        *self.active_log.lock() = Some(ConnectionLog {
            id: Uuid::new_v4(),
            server_id: Some(server.id),
            server_name: server.name.clone(),
            started_at,
            ended_at: None,
            successful: true,
            totals: UsageTotals::default(),
        });
    }

    fn set_state(&self, state: ConnectionState) {
        self.snapshot.write().state = state;
        self.emit_snapshot();
    }

    fn fail(&self, server: Option<&ServerConfig>, message: String) {
        tracing::error!(server = server.map(|server| server.name.as_str()), %message, "connection failed");
        #[cfg(target_os = "android")]
        eprintln!(
            "Dune connection failed for {:?}: {message}",
            server.map(|server| &server.name)
        );
        let mut snapshot = self.snapshot.write();
        snapshot.state = ConnectionState::Failed;
        snapshot.failure = Some(ConnectionFailure {
            message,
            server_id: server.map(|s| s.id),
            at: Utc::now(),
        });
        snapshot.active_server_id = None;
        snapshot.connected_since = None;
        snapshot.next_rotation_seconds = None;
        drop(snapshot);
        self.emit_snapshot();
    }

    fn emit_snapshot(&self) {
        let _ = self.events.send(CoreEvent::Snapshot(self.snapshot()));
    }

    async fn monitor_loop(self: Arc<Self>) {
        self.restore_account().await;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while self.running.load(Ordering::SeqCst) {
            interval.tick().await;
            if self.snapshot().state.is_online() {
                self.poll_traffic().await;
                let rotate = {
                    let mut snapshot = self.snapshot.write();
                    if let Some(seconds) = snapshot.next_rotation_seconds.as_mut() {
                        *seconds = seconds.saturating_sub(1);
                        *seconds == 0
                    } else {
                        false
                    }
                };
                self.emit_snapshot();
                if rotate {
                    if let Err(error) = self.rotate().await {
                        tracing::warn!(%error, "automatic server rotation failed");
                        let mut snapshot = self.snapshot.write();
                        if snapshot.state.is_online() {
                            snapshot.next_rotation_seconds =
                                Some(self.settings().rotation_minutes * 60);
                        }
                    }
                }
            }
        }
    }

    async fn poll_traffic(&self) {
        let _poll = self.traffic_poll.lock().await;
        let result = {
            let session = self.session.lock().await;
            match session.as_ref() {
                Some(session) => session.traffic().await,
                None => return,
            }
        };
        match result {
            Ok(counters) => {
                let (download, upload) = {
                    let previous = self.previous_counters.lock();
                    // Sidecars reset cumulative counters on restart. A decrease
                    // is a new baseline, never negative or duplicated usage.
                    (
                        counters
                            .download_bytes
                            .saturating_sub(previous.download_bytes),
                        counters.upload_bytes.saturating_sub(previous.upload_bytes),
                    )
                };
                let sample = TrafficSample {
                    download_bytes_per_second: download,
                    upload_bytes_per_second: upload,
                    ..counters
                };
                if let Err(error) = self
                    .store
                    .add_usage(Utc::now().date_naive(), download, upload)
                {
                    // Keep the old baseline so the next poll retries the whole
                    // unpersisted delta instead of silently losing it.
                    tracing::warn!(%error, "failed to persist traffic sample");
                    let _ = self.events.send(CoreEvent::Warning(error.to_string()));
                    return;
                }
                *self.previous_counters.lock() = counters;
                if let Some(log) = self.active_log.lock().as_mut() {
                    log.totals.downloaded = log.totals.downloaded.saturating_add(download);
                    log.totals.uploaded = log.totals.uploaded.saturating_add(upload);
                }
                let _ = self.events.send(CoreEvent::Traffic(sample));
            }
            Err(error) => {
                tracing::warn!(%error, "statistics stream failed");
                // Engines without authenticated counters (MasterDnsVPN)
                // report this on every poll; warn the user once per
                // session instead of flooding the event stream every
                // second. No usage is recorded either way.
                let unsupported = matches!(error, DuneError::UnsupportedPlatform(_));
                if !unsupported
                    || !self
                        .traffic_unsupported_notified
                        .swap(true, Ordering::SeqCst)
                {
                    let _ = self.events.send(CoreEvent::Warning(error.to_string()));
                }
            }
        }
    }

    async fn finish_log(&self, successful: bool) {
        if let Some(mut log) = self.active_log.lock().take() {
            log.ended_at = Some(Utc::now());
            log.successful = successful;
            if let Err(error) = self.store.append_log(&log) {
                tracing::warn!(%error, "failed to store connection log");
            }
        }
    }
}

fn endpoint_for(
    server: &ServerConfig,
    session: &dyn ProxySession,
    settings: &Settings,
) -> ProxyEndpoint {
    ProxyEndpoint {
        socks: session.socks_address(),
        http: session.http_address(),
        server_address: server.metadata.get("address").cloned().unwrap_or_default(),
        server_port: server
            .metadata
            .get("port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        rules: settings.rules.clone(),
        default_proxy: settings.default_action_proxy,
    }
}
