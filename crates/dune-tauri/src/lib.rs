#[cfg(any(target_os = "android", target_os = "ios"))]
compile_error!("dune-tauri is desktop-only; use the native mobile applications instead");
#[cfg(all(feature = "dev-fixtures", not(debug_assertions)))]
compile_error!("development fixtures cannot be included in a production build");

use dune_api::{Account, AccountBackend, PublicConfigProvider, Session};
#[cfg(not(feature = "dev-fixtures"))]
use dune_api::{
    CompositePublicProvider, JumpJumpPublicProvider, LanternPublicProvider, MezdBackend,
};
use dune_core::{CoreEvent, DuneCore};
use dune_domain::{
    ConnectionSnapshot, ConnectionState, DailyUsage, DuneError, EngineKind, Language, Protocol,
    RouteAction, RouteDecision, RouteRule, RouteTarget, RoutingMode, SelectionMode, ServerConfig,
    ServerHealth, ServerSource, ServerVisibility, Settings, Theme, TrafficSample, UsageTotals,
};
use dune_store::Store;
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, RwLock,
};
use tauri::{Emitter, State};
use tokio::{runtime::Runtime, sync::Mutex as AsyncMutex};

const STATE_EVENT: &str = "dune:state";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeState {
    revision: u64,
    authenticated: bool,
    guest: bool,
    account: Option<AccountView>,
    servers: Vec<ServerView>,
    settings: SettingsView,
    connection: ConnectionView,
    usage: Vec<DailyUsageView>,
    logs: Vec<ConnectionLogView>,
    sessions: Vec<SessionView>,
    subscription_url: Option<String>,
    remote_error: Option<String>,
    sync_error: Option<String>,
    local_error: Option<String>,
    capabilities: CapabilitiesView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeEvent {
    revision: u64,
    state: NativeState,
    traffic: Option<TrafficView>,
    warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CapabilitiesView {
    subscription_reset: bool,
    two_factor: bool,
    start_on_login: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountView {
    id: String,
    display_name: String,
    plan_name: String,
    member_since: Option<String>,
    expires_at: Option<String>,
    quota_bytes: Option<u64>,
    cycle_total_bytes: Option<u64>,
    cycle_usage: Option<UsageTotals>,
}

impl From<Account> for AccountView {
    fn from(account: Account) -> Self {
        let directional = account.directional_cycle_usage();
        Self {
            id: account.id,
            display_name: account.display_name,
            plan_name: account.plan_name,
            member_since: account.member_since.map(|value| value.to_rfc3339()),
            expires_at: account.expires_at.map(|value| value.to_rfc3339()),
            quota_bytes: account.quota_bytes,
            cycle_total_bytes: account.cycle_usage.map(|usage| usage.total()),
            cycle_usage: directional,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerView {
    id: i32,
    uuid: String,
    cc: String,
    c: [String; 2],
    p: Option<u32>,
    l: Option<u8>,
    pv: u8,
    reachable: bool,
    health_known: bool,
    protocol: String,
    provider: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SettingsView {
    language: Language,
    theme: Theme,
    selection_mode: SelectionMode,
    selected_server: Option<uuid::Uuid>,
    rotation_minutes: u64,
    preferred_protocol: Protocol,
    routing_mode: RoutingMode,
    kill_switch: bool,
    bypass_lan: bool,
    start_on_login: bool,
    default_action_proxy: bool,
    rules: Vec<RouteRule>,
}

impl From<Settings> for SettingsView {
    fn from(settings: Settings) -> Self {
        Self {
            language: settings.language,
            theme: settings.theme,
            selection_mode: settings.selection_mode,
            selected_server: settings.selected_server,
            rotation_minutes: settings.rotation_minutes,
            preferred_protocol: settings.preferred_protocol,
            routing_mode: settings.routing_mode,
            kill_switch: settings.kill_switch,
            bypass_lan: settings.bypass_lan,
            start_on_login: settings.start_on_login,
            default_action_proxy: settings.default_action_proxy,
            rules: settings.rules,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionView {
    state: ConnectionState,
    active_server_id: Option<uuid::Uuid>,
    connected_since: Option<String>,
    next_rotation_seconds: Option<u64>,
    failure: Option<ConnectionFailureView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionFailureView {
    message: String,
    server_id: Option<uuid::Uuid>,
    at: String,
}

impl From<ConnectionSnapshot> for ConnectionView {
    fn from(snapshot: ConnectionSnapshot) -> Self {
        Self {
            state: snapshot.state,
            active_server_id: snapshot.active_server_id,
            connected_since: snapshot.connected_since.map(|value| value.to_rfc3339()),
            next_rotation_seconds: snapshot.next_rotation_seconds,
            failure: snapshot.failure.map(|failure| ConnectionFailureView {
                message: failure.message,
                server_id: failure.server_id,
                at: failure.at.to_rfc3339(),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TrafficView {
    download_bytes: u64,
    upload_bytes: u64,
    download_bytes_per_second: u64,
    upload_bytes_per_second: u64,
}

impl From<TrafficSample> for TrafficView {
    fn from(sample: TrafficSample) -> Self {
        Self {
            download_bytes: sample.download_bytes,
            upload_bytes: sample.upload_bytes,
            download_bytes_per_second: sample.download_bytes_per_second,
            upload_bytes_per_second: sample.upload_bytes_per_second,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DailyUsageView {
    day: String,
    downloaded: u64,
    uploaded: u64,
}

impl From<DailyUsage> for DailyUsageView {
    fn from(usage: DailyUsage) -> Self {
        Self {
            day: usage.day.to_string(),
            downloaded: usage.totals.downloaded,
            uploaded: usage.totals.uploaded,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionLogView {
    id: uuid::Uuid,
    server_id: Option<uuid::Uuid>,
    server_name: String,
    started_at: String,
    ended_at: Option<String>,
    successful: bool,
    downloaded: u64,
    uploaded: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionView {
    id: String,
    device_name: String,
    current: bool,
    last_active: String,
}

impl From<Session> for SessionView {
    fn from(session: Session) -> Self {
        Self {
            id: session.id,
            device_name: session.device_name,
            current: session.current,
            last_active: session.last_active.to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RouteDecisionView {
    action: RouteAction,
    matched_rule: Option<uuid::Uuid>,
}

impl From<RouteDecision> for RouteDecisionView {
    fn from(decision: RouteDecision) -> Self {
        Self {
            action: decision.action,
            matched_rule: decision.matched_rule,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct RemoteCache {
    account_id: Option<String>,
    sessions: Vec<Session>,
    subscription_url: Option<String>,
    remote_error: Option<String>,
    sync_error: Option<String>,
}

struct NativeController {
    core: Arc<DuneCore>,
    revision: AtomicU64,
    remote: RwLock<RemoteCache>,
    operation: AsyncMutex<()>,
}

impl NativeController {
    fn new(core: Arc<DuneCore>) -> Arc<Self> {
        Arc::new(Self {
            core,
            revision: AtomicU64::new(0),
            remote: RwLock::new(RemoteCache::default()),
            operation: AsyncMutex::new(()),
        })
    }

    fn snapshot(&self) -> NativeState {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        self.state_at(revision)
    }

    fn state_at(&self, revision: u64) -> NativeState {
        let account = self.core.account();
        let remote = self.remote.read().expect("remote cache lock").clone();
        let remote = if remote.account_id == account.as_ref().map(|account| account.id.clone()) {
            remote
        } else {
            RemoteCache::default()
        };
        let mut local_errors = Vec::new();
        let usage = match self.core.usage(30) {
            Ok(usage) => usage.into_iter().map(DailyUsageView::from).collect(),
            Err(error) => {
                local_errors.push(format!("Usage: {error}"));
                Vec::new()
            }
        };
        let logs = match self.core.recent_logs() {
            Ok(logs) => logs
                .into_iter()
                .map(|log| ConnectionLogView {
                    id: log.id,
                    server_id: log.server_id,
                    server_name: log.server_name,
                    started_at: log.started_at.to_rfc3339(),
                    ended_at: log.ended_at.map(|value| value.to_rfc3339()),
                    successful: log.successful,
                    downloaded: log.totals.downloaded,
                    uploaded: log.totals.uploaded,
                })
                .collect(),
            Err(error) => {
                local_errors.push(format!("Connection history: {error}"));
                Vec::new()
            }
        };
        NativeState {
            revision,
            authenticated: account.is_some(),
            guest: self.core.settings().guest,
            account: account.map(AccountView::from),
            servers: server_views(&self.core),
            settings: self.core.settings().into(),
            connection: self.core.snapshot().into(),
            usage,
            logs,
            sessions: remote.sessions.into_iter().map(SessionView::from).collect(),
            subscription_url: remote.subscription_url,
            remote_error: remote.remote_error,
            sync_error: remote.sync_error,
            local_error: (!local_errors.is_empty()).then(|| local_errors.join("; ")),
            capabilities: CapabilitiesView {
                subscription_reset: false,
                two_factor: false,
                start_on_login: cfg!(any(target_os = "linux", target_os = "windows")),
            },
        }
    }

    fn clear_remote(&self) {
        *self.remote.write().expect("remote cache lock") = RemoteCache::default();
    }

    fn set_sync_errors(&self, errors: Vec<String>) {
        self.remote.write().expect("remote cache lock").sync_error = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };
    }

    async fn refresh_remote(&self) {
        let Some(account) = self.core.account() else {
            self.clear_remote();
            return;
        };
        let (sessions, subscription) =
            tokio::join!(self.core.sessions(), self.core.subscription_url());
        let mut errors = Vec::new();
        let sessions = match sessions {
            Ok(sessions) => sessions,
            Err(error) => {
                errors.push(format!("Sessions: {error}"));
                Vec::new()
            }
        };
        let subscription_url = match subscription {
            Ok(url) => Some(url),
            Err(error) => {
                errors.push(format!("Subscription: {error}"));
                None
            }
        };
        let mut remote = self.remote.write().expect("remote cache lock");
        remote.account_id = Some(account.id);
        remote.sessions = sessions;
        remote.subscription_url = subscription_url;
        remote.remote_error = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };
    }
}

fn stable_id(id: uuid::Uuid) -> i32 {
    let bytes = id.as_bytes();
    let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7fff_ffff;
    if value == 0 {
        1
    } else {
        value as i32
    }
}

fn server_view(server: ServerConfig, status: ServerHealth, health_known: bool) -> ServerView {
    let provider = match server.source {
        ServerSource::JumpJump => "JumpJump",
        ServerSource::Lantern => "Lantern",
        ServerSource::PrivateBackend => "Mezd",
        ServerSource::Imported => "Imported",
        ServerSource::LocalFixture => "Development fixture",
    }
    .to_owned();
    let protocol = if server.source == ServerSource::JumpJump {
        server
            .metadata
            .get("protocol")
            .map(|protocol| protocol.to_ascii_uppercase())
            .unwrap_or_else(|| "VPN".into())
    } else {
        server.protocol.display_name().into()
    };
    ServerView {
        id: stable_id(server.id),
        uuid: server.id.to_string(),
        cc: server.country_code,
        c: [server.city_en, server.city_fa],
        p: status.latency_ms,
        l: status.load_percent,
        pv: u8::from(server.visibility == ServerVisibility::Private),
        reachable: status.reachable,
        health_known,
        protocol,
        provider,
    }
}

fn server_views(core: &DuneCore) -> Vec<ServerView> {
    let health = core.health();
    core.servers()
        .into_iter()
        .map(|server| {
            let status = health.get(&server.id).copied();
            server_view(server, status.unwrap_or_default(), status.is_some())
        })
        .collect()
}

fn create_core() -> Arc<DuneCore> {
    let store = Store::open_default().unwrap_or_else(|error| {
        tracing::warn!(%error, "using in-memory store");
        Store::in_memory().expect("memory store")
    });
    #[cfg(not(feature = "dev-fixtures"))]
    let provider = Arc::new(CompositePublicProvider::new(
        Arc::new(JumpJumpPublicProvider::production().expect("JumpJump provider")),
        Arc::new(LanternPublicProvider::production().expect("Lantern provider")),
    )) as Arc<dyn PublicConfigProvider>;
    #[cfg(feature = "dev-fixtures")]
    let provider = Arc::new(dune_api::fixtures::FixtureProvider) as Arc<dyn PublicConfigProvider>;
    #[cfg(not(feature = "dev-fixtures"))]
    let backend =
        Arc::new(MezdBackend::production().expect("Mezd backend")) as Arc<dyn AccountBackend>;
    #[cfg(feature = "dev-fixtures")]
    let backend =
        Arc::new(dune_api::fixtures::FixtureBackend::default()) as Arc<dyn AccountBackend>;

    let core = DuneCore::new(
        store,
        provider,
        backend,
        Arc::new(dune_xray::XrayEngine::from_environment()),
        dune_platform::native_network_controller(),
    );
    core.register_engine(
        EngineKind::SingBox,
        Arc::new(dune_singbox::SingBoxEngine::from_environment()),
    );
    core.register_engine(
        EngineKind::JumpJump,
        Arc::new(dune_jumpjump::JumpJumpEngine::from_environment()),
    );
    core.register_engine(
        EngineKind::MasterDnsVpn,
        Arc::new(dune_masterdnsvpn::MasterDnsVpnEngine::from_environment()),
    );
    core
}

#[tauri::command]
async fn bootstrap_state(
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    if controller.core.is_authenticated() {
        match controller.core.refresh_account().await {
            Ok(_) => {}
            Err(DuneError::AuthenticationExpired) => {
                return Err("session expired; sign in again".into())
            }
            Err(error) => {
                controller.set_sync_errors(vec![format!("Account refresh failed: {error}")])
            }
        }
        controller.refresh_remote().await;
    }
    Ok(controller.snapshot())
}

#[tauri::command]
async fn sign_in(
    username: String,
    password: String,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .sign_in(&username, &password)
        .await
        .map_err(|error| error.to_string())?;
    controller.clear_remote();
    let mut errors = Vec::new();
    if let Err(error) = controller.core.sync_private_configs().await {
        errors.push(format!("Private configs: {error}"));
    }
    if let Err(error) = controller.core.refresh_public().await {
        errors.push(format!("Public configs: {error}"));
    }
    controller.set_sync_errors(errors);
    controller.refresh_remote().await;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn continue_guest(
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .continue_as_guest()
        .map_err(|error| error.to_string())?;
    controller.clear_remote();
    let sync_error = controller
        .core
        .refresh_public()
        .await
        .err()
        .map(|error| format!("Public configs: {error}"));
    controller
        .remote
        .write()
        .expect("remote cache lock")
        .sync_error = sync_error;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn sign_out(controller: State<'_, Arc<NativeController>>) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .sign_out()
        .await
        .map_err(|error| error.to_string())?;
    controller.clear_remote();
    Ok(controller.snapshot())
}

#[tauri::command]
async fn toggle_connection(
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    let result = controller.core.toggle().await;
    let state = controller.snapshot();
    result.map_err(|error| error.to_string())?;
    Ok(state)
}

#[tauri::command]
async fn refresh_locations(
    private: bool,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    if private {
        controller.core.sync_private_configs().await
    } else {
        controller.core.refresh_public().await.map(|_| Vec::new())
    }
    .map_err(|error| error.to_string())?;
    controller.set_sync_errors(Vec::new());
    Ok(controller.snapshot())
}

#[tauri::command]
async fn test_locations(
    private: bool,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    if private {
        controller.core.test_private().await
    } else {
        controller.core.test_all().await
    }
    .map_err(|error| error.to_string())?;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn select_server(
    uuid: String,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    let uuid = uuid::Uuid::parse_str(&uuid).map_err(|_| "invalid server ID".to_owned())?;
    controller
        .core
        .select_server(uuid)
        .map_err(|error| error.to_string())?;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn select_automatic(
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .select_automatic()
        .map_err(|error| error.to_string())?;
    Ok(controller.snapshot())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsPatch {
    language: Option<Language>,
    theme: Option<Theme>,
    rotation_minutes: Option<u64>,
    preferred_protocol: Option<Protocol>,
    routing_mode: Option<RoutingMode>,
    kill_switch: Option<bool>,
    bypass_lan: Option<bool>,
    start_on_login: Option<bool>,
    default_action_proxy: Option<bool>,
}

#[tauri::command]
async fn update_settings(
    patch: SettingsPatch,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    let previous_start_on_login = controller.core.settings().start_on_login;
    if let Some(enabled) = patch.start_on_login {
        dune_platform::set_start_on_login(enabled).map_err(|error| error.to_string())?;
    }
    let result = controller.core.update_settings(|settings| {
        if let Some(value) = patch.language {
            settings.language = value;
        }
        if let Some(value) = patch.theme {
            settings.theme = value;
        }
        if let Some(value) = patch.rotation_minutes {
            settings.rotation_minutes = value;
        }
        if let Some(value) = patch.preferred_protocol {
            settings.preferred_protocol = value;
        }
        if let Some(value) = patch.routing_mode {
            settings.routing_mode = value;
        }
        if let Some(value) = patch.kill_switch {
            settings.kill_switch = value;
        }
        if let Some(value) = patch.bypass_lan {
            settings.bypass_lan = value;
        }
        if let Some(value) = patch.start_on_login {
            settings.start_on_login = value;
        }
        if let Some(value) = patch.default_action_proxy {
            settings.default_action_proxy = value;
        }
    });
    if let Err(error) = result {
        if patch.start_on_login.is_some() {
            let _ = dune_platform::set_start_on_login(previous_start_on_login);
        }
        return Err(error.to_string());
    }
    Ok(controller.snapshot())
}

#[tauri::command]
async fn add_routing_rule(
    value: String,
    kind: dune_domain::RuleKind,
    action: RouteAction,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .add_rule(value, kind, action)
        .map_err(|error| error.to_string())?;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn remove_routing_rule(
    id: String,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    let id = uuid::Uuid::parse_str(&id).map_err(|_| "invalid routing rule ID".to_owned())?;
    controller
        .core
        .remove_rule(id)
        .map_err(|error| error.to_string())?;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn set_routing_rule_action(
    id: String,
    action: RouteAction,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    let id = uuid::Uuid::parse_str(&id).map_err(|_| "invalid routing rule ID".to_owned())?;
    controller
        .core
        .set_rule_action(id, action)
        .map_err(|error| error.to_string())?;
    Ok(controller.snapshot())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PresetResult {
    state: NativeState,
    added: usize,
}

#[tauri::command]
async fn apply_routing_preset(
    index: usize,
    controller: State<'_, Arc<NativeController>>,
) -> Result<PresetResult, String> {
    let _operation = controller.operation.lock().await;
    let added = controller
        .core
        .apply_preset(index)
        .map_err(|error| error.to_string())?;
    Ok(PresetResult {
        state: controller.snapshot(),
        added,
    })
}

#[tauri::command]
async fn check_route(
    target: String,
    kind: dune_domain::RuleKind,
    controller: State<'_, Arc<NativeController>>,
) -> Result<RouteDecisionView, String> {
    let _operation = controller.operation.lock().await;
    if target.trim().is_empty() {
        return Err("a routing target is required".into());
    }
    let target = match kind {
        dune_domain::RuleKind::Domain => RouteTarget::Domain(target),
        dune_domain::RuleKind::Application => RouteTarget::Application(target),
        dune_domain::RuleKind::IpCidr => RouteTarget::Ip(target),
    };
    Ok(controller.core.check_route(target).into())
}

#[tauri::command]
async fn account_usage(
    days: u32,
    controller: State<'_, Arc<NativeController>>,
) -> Result<Vec<DailyUsageView>, String> {
    let _operation = controller.operation.lock().await;
    if !(1..=366).contains(&days) {
        return Err("usage range must be between 1 and 366 days".into());
    }
    controller
        .core
        .usage(days)
        .map(|usage| usage.into_iter().map(DailyUsageView::from).collect())
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn account_details(
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    if !controller.core.is_authenticated() {
        return Err("account details require authentication".into());
    }
    match controller.core.refresh_account().await {
        Ok(_) => {}
        Err(DuneError::AuthenticationExpired) => {
            return Err("session expired; sign in again".into())
        }
        Err(error) => controller.set_sync_errors(vec![format!("Account refresh failed: {error}")]),
    }
    controller.refresh_remote().await;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn revoke_session(
    id: String,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .revoke_session(&id)
        .await
        .map_err(|error| error.to_string())?;
    controller.refresh_remote().await;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn revoke_other_sessions(
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .revoke_other_sessions()
        .await
        .map_err(|error| error.to_string())?;
    controller.refresh_remote().await;
    Ok(controller.snapshot())
}

#[tauri::command]
async fn subscription_url(controller: State<'_, Arc<NativeController>>) -> Result<String, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .subscription_url()
        .await
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn change_password(
    current: String,
    new_password: String,
    controller: State<'_, Arc<NativeController>>,
) -> Result<NativeState, String> {
    let _operation = controller.operation.lock().await;
    controller
        .core
        .change_password(&current, &new_password)
        .await
        .map_err(|error| error.to_string())?;
    controller.clear_remote();
    Ok(controller.snapshot())
}

pub fn run() {
    let runtime = Arc::new(Runtime::new().expect("Tokio runtime"));
    let core = create_core();
    {
        let _runtime_guard = runtime.enter();
        core.start();
    }
    let controller = NativeController::new(core);
    let event_controller = Arc::clone(&controller);
    let event_runtime = Arc::clone(&runtime);
    let shutdown_core = Arc::clone(&controller.core);
    let shutdown_runtime = Arc::clone(&runtime);

    tauri::Builder::default()
        .manage(runtime)
        .manage(controller)
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut events = event_controller.core.subscribe();
            event_runtime.spawn(async move {
                loop {
                    match events.recv().await {
                        Ok(event) => {
                            if matches!(event, CoreEvent::AccountChanged(_)) {
                                event_controller.refresh_remote().await;
                            }
                            let (traffic, warning) = match event {
                                CoreEvent::Traffic(sample) => (Some(sample.into()), None),
                                CoreEvent::Warning(warning) => (None, Some(warning)),
                                _ => (None, None),
                            };
                            let state = event_controller.snapshot();
                            let revision = state.revision;
                            let _ = handle.emit(
                                STATE_EVENT,
                                NativeEvent {
                                    revision,
                                    state,
                                    traffic,
                                    warning,
                                },
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let state = event_controller.snapshot();
                            let revision = state.revision;
                            let _ = handle.emit(
                                STATE_EVENT,
                                NativeEvent {
                                    revision,
                                    state,
                                    traffic: None,
                                    warning: Some(
                                        "Native state events were lagging; state was reloaded."
                                            .into(),
                                    ),
                                },
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap_state,
            sign_in,
            continue_guest,
            sign_out,
            toggle_connection,
            refresh_locations,
            test_locations,
            select_server,
            select_automatic,
            update_settings,
            add_routing_rule,
            remove_routing_rule,
            set_routing_rule_action,
            apply_routing_preset,
            check_route,
            account_usage,
            account_details,
            revoke_session,
            revoke_other_sessions,
            subscription_url,
            change_password
        ])
        .run(tauri::generate_context!())
        .expect("error while running Dune");

    shutdown_runtime.block_on(shutdown_core.shutdown());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn stable_ids_are_non_zero_and_repeatable() {
        let id = uuid::Uuid::nil();
        assert_eq!(stable_id(id), 1);
        assert_eq!(stable_id(id), stable_id(id));
    }

    #[test]
    fn unknown_health_stays_nullable() {
        let server = ServerConfig {
            id: uuid::Uuid::new_v4(),
            name: "Test".into(),
            country_code: "DE".into(),
            city_en: "Frankfurt".into(),
            city_fa: "فرانکفورت".into(),
            protocol: Protocol::Vless,
            engine: EngineKind::Xray,
            visibility: ServerVisibility::Private,
            source: ServerSource::PrivateBackend,
            payload: "redacted".into(),
            metadata: BTreeMap::new(),
        };
        let view = server_view(server, ServerHealth::default(), false);
        assert_eq!(view.p, None);
        assert!(!view.health_known);
        assert_eq!(view.l, None);
        assert_eq!(view.provider, "Mezd");
    }

    #[test]
    fn mezd_total_only_usage_is_not_split_into_fake_directions() {
        let account = Account {
            id: "account-id".into(),
            display_name: "alice".into(),
            plan_name: "Mezd".into(),
            member_since: None,
            expires_at: None,
            quota_bytes: Some(1_000),
            cycle_usage: Some(UsageTotals::total_only(400)),
        };
        let view = AccountView::from(account);
        assert_eq!(view.cycle_total_bytes, Some(400));
        assert!(view.cycle_usage.is_none());
    }
}
