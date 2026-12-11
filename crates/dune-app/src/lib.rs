mod present;

slint::include_modules!();

use dune_api::{AccountBackend, PublicConfigProvider, PublicConfigSnapshot, PublicConfigStatus};
#[cfg(not(feature = "dev-fixtures"))]
use dune_api::{
    CompositePublicProvider, JumpJumpPublicProvider, LanternPublicProvider, MezdBackend,
};
use dune_core::{CoreEvent, DuneCore};
use dune_domain::{DuneError, EngineKind, RouteAction, RouteTarget, RuleKind};
use dune_store::Store;
use parking_lot::Mutex;
use present::*;
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel, Weak};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

#[derive(Default)]
pub struct IdMaps {
    pub servers: HashMap<i32, Uuid>,
    pub rules: HashMap<i32, Uuid>,
    pub sessions: Vec<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProviderStage {
    #[default]
    Pending,
    Loaded(usize),
    Unchanged,
    Empty,
    Failed,
    NotAttempted,
}

#[derive(Clone, Debug)]
pub struct ProviderProgress {
    pub name_en: &'static str,
    pub name_fa: &'static str,
    pub stage: ProviderStage,
}

#[derive(Default)]
pub struct SyncTracker {
    pub providers: Vec<ProviderProgress>,
    pub active: bool,
}

impl SyncTracker {
    fn register(&mut self, name_en: &'static str, name_fa: &'static str) {
        self.providers.push(ProviderProgress {
            name_en,
            name_fa,
            stage: ProviderStage::NotAttempted,
        });
    }

    pub fn begin_private(&mut self) {
        for provider in &mut self.providers {
            provider.stage = ProviderStage::NotAttempted;
        }
        self.providers
            .retain(|provider| provider.name_en != "Private configs");
        self.providers.insert(
            0,
            ProviderProgress {
                name_en: "Private configs",
                name_fa: "کانفیگ‌های اختصاصی",
                stage: ProviderStage::Pending,
            },
        );
        self.active = true;
    }

    pub fn begin_public(&mut self) {
        for provider in &mut self.providers {
            if provider.name_en != "Private configs" {
                provider.stage = ProviderStage::Pending;
            }
        }
        self.active = true;
    }

    pub fn update(&mut self, name_en: &str, stage: ProviderStage) {
        if let Some(provider) = self
            .providers
            .iter_mut()
            .find(|provider| provider.name_en == name_en)
        {
            provider.stage = stage;
        }
    }

    pub fn finish(&mut self, completed: bool) {
        if !completed {
            for provider in &mut self.providers {
                if provider.stage == ProviderStage::Pending {
                    provider.stage = ProviderStage::NotAttempted;
                }
            }
        }
        self.active = false;
    }
}

#[derive(Clone, Copy)]
enum SettingsIssue {
    Unsaved,
    TemporaryStorage,
    ReadFailed,
}

#[derive(Default, Clone)]
pub struct SharedState {
    pub ids: Arc<Mutex<IdMaps>>,
    pub samples: Arc<Mutex<VecDeque<(f64, f64)>>>,
    pub sync: Arc<Mutex<SyncTracker>>,
    settings_issue: Arc<Mutex<Option<SettingsIssue>>>,
}

impl SharedState {
    pub fn temporary_storage(&self) {
        *self.settings_issue.lock() = Some(SettingsIssue::TemporaryStorage);
    }

    pub fn settings_saved(&self) {
        let mut issue = self.settings_issue.lock();
        if matches!(*issue, Some(SettingsIssue::Unsaved)) {
            *issue = None;
        }
    }

    pub fn settings_unsaved(&self) {
        let mut issue = self.settings_issue.lock();
        if !matches!(*issue, Some(SettingsIssue::TemporaryStorage)) {
            *issue = Some(SettingsIssue::Unsaved);
        }
    }

    pub fn storage_read_failed(&self) {
        let mut issue = self.settings_issue.lock();
        if issue.is_none() {
            *issue = Some(SettingsIssue::ReadFailed);
        }
    }

    pub fn storage_read_ok(&self) {
        let mut issue = self.settings_issue.lock();
        if matches!(*issue, Some(SettingsIssue::ReadFailed)) {
            *issue = None;
        }
    }

    pub fn settings_error(&self, persian: bool) -> String {
        match *self.settings_issue.lock() {
            Some(SettingsIssue::TemporaryStorage) => text(
                persian,
                "Persistent storage is unavailable. Changes are temporary and will be lost when Dune closes.",
                "ذخیره‌سازی دائمی در دسترس نیست. تغییرات موقت هستند و با بستن Dune از بین می‌روند.",
            ),
            Some(SettingsIssue::Unsaved) => text(
                persian,
                "Settings not saved. The last change could not be written to storage; retry it before closing Dune.",
                "تنظیمات ذخیره نشد. آخرین تغییر در حافظه نوشته نشد؛ پیش از بستن Dune دوباره تلاش کنید.",
            ),
            Some(SettingsIssue::ReadFailed) => text(
                persian,
                "Stored data could not be read. Some values may be unavailable; check storage before relying on them.",
                "دادهٔ ذخیره‌شده خوانده نشد. برخی مقادیر ممکن است در دسترس نباشند؛ پیش از تکیه بر آن‌ها، حافظه را بررسی کنید.",
            ),
            None => String::new(),
        }
    }
}

struct TrackedPublicProvider {
    inner: Arc<dyn PublicConfigProvider>,
    name_en: &'static str,
    shared: SharedState,
}

impl TrackedPublicProvider {
    fn new(
        inner: Arc<dyn PublicConfigProvider>,
        name_en: &'static str,
        name_fa: &'static str,
        shared: &SharedState,
    ) -> Self {
        shared.sync.lock().register(name_en, name_fa);
        Self {
            inner,
            name_en,
            shared: shared.clone(),
        }
    }
}

#[async_trait::async_trait]
impl PublicConfigProvider for TrackedPublicProvider {
    async fn fetch(&self, previous_etag: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        self.shared
            .sync
            .lock()
            .update(self.name_en, ProviderStage::Pending);
        let result = self.inner.fetch(previous_etag).await;
        let stage = match &result {
            Ok(snapshot) => match snapshot.status() {
                PublicConfigStatus::Fresh => ProviderStage::Loaded(snapshot.servers.len()),
                PublicConfigStatus::NotModified => ProviderStage::Unchanged,
                PublicConfigStatus::Empty => ProviderStage::Empty,
            },
            Err(_) => ProviderStage::Failed,
        };
        self.shared.sync.lock().update(self.name_en, stage);
        result
    }
}

/// Fallback used when a production provider cannot be constructed (for
/// example its data directory is unavailable). The UI must still open and
/// report the public refresh failure instead of aborting at startup.
struct UnavailablePublicProvider(&'static str);

#[async_trait::async_trait]
impl PublicConfigProvider for UnavailablePublicProvider {
    async fn fetch(&self, _previous_etag: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        Err(DuneError::BackendUnavailable(self.0))
    }
}

pub fn stable_id(id: Uuid) -> i32 {
    let bytes = id.as_bytes();
    let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7fff_ffff;
    if value == 0 {
        1
    } else {
        value as i32
    }
}

#[cfg(target_os = "android")]
static ANDROID_CORE: std::sync::OnceLock<Arc<DuneCore>> = std::sync::OnceLock::new();
#[cfg(target_os = "android")]
static ANDROID_RUNTIME: std::sync::OnceLock<tokio::runtime::Handle> = std::sync::OnceLock::new();
#[cfg(target_os = "android")]
static ANDROID_JVM: std::sync::OnceLock<jni::JavaVM> = std::sync::OnceLock::new();
#[cfg(target_os = "android")]
static ANDROID_ACTIVITY: std::sync::OnceLock<jni::objects::GlobalRef> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_org_dune_client_vpn_DuneVpnService_nativeExternalStop(
    _environment: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) {
    let (Some(core), Some(runtime)) = (ANDROID_CORE.get(), ANDROID_RUNTIME.get()) else {
        return;
    };
    if matches!(
        core.snapshot().state,
        dune_domain::ConnectionState::Disconnected | dune_domain::ConnectionState::Disconnecting
    ) {
        return;
    }
    let core = Arc::clone(core);
    runtime.spawn(async move {
        if let Err(error) = core.disconnect().await {
            tracing::warn!(%error, "Android-requested VPN disconnect failed");
        }
    });
}

#[cfg(target_os = "android")]
fn initialize_android_environment(
    vm: *mut std::ffi::c_void,
    activity: *mut std::ffi::c_void,
) -> Result<(), String> {
    use jni::objects::{JObject, JString};

    let jvm = unsafe { jni::JavaVM::from_raw(vm.cast()) }.map_err(|error| error.to_string())?;
    let mut env = jvm
        .attach_current_thread()
        .map_err(|error| error.to_string())?;
    let activity_object = unsafe { JObject::from_raw(activity.cast()) };
    let global_activity = env
        .new_global_ref(&activity_object)
        .map_err(|error| error.to_string())?;

    // JNI handoff: NativeActivity's live Context supplies the app-specific,
    // multi-user/work-profile-safe files directory. This value is set once,
    // before providers or their identity files are constructed; no provider
    // response can influence the storage location.
    let files = env
        .call_method(activity_object, "getFilesDir", "()Ljava/io/File;", &[])
        .map_err(|error| error.to_string())?
        .l()
        .map_err(|error| error.to_string())?;
    let path = env
        .call_method(files, "getAbsolutePath", "()Ljava/lang/String;", &[])
        .map_err(|error| error.to_string())?
        .l()
        .map_err(|error| error.to_string())?;
    let path = env
        .get_string(&JString::from(path))
        .map_err(|error| error.to_string())?
        .to_str()
        .map_err(|error| error.to_string())?
        .to_owned();
    if path.is_empty() || !path.starts_with('/') {
        return Err("Android returned an invalid app-specific files directory".into());
    }
    std::env::set_var("DUNE_DATA_DIR", path);

    drop(env);
    let _ = ANDROID_JVM.set(jvm);
    let _ = ANDROID_ACTIVITY.set(global_activity);
    Ok(())
}

#[cfg(target_os = "android")]
pub fn android_ui_preferences() -> (bool, bool) {
    let (Some(jvm), Some(activity)) = (ANDROID_JVM.get(), ANDROID_ACTIVITY.get()) else {
        return (false, true);
    };
    let Ok(mut env) = jvm.attach_current_thread() else {
        return (false, true);
    };
    let activity = activity.as_obj();
    let mut preference = |method: &str| {
        env.call_method(&activity, method, "()Z", &[])
            .and_then(|value| value.z())
            .unwrap_or(false)
    };
    let dark = preference("isSystemDarkMode");
    let reduced = preference("isReduceMotionEnabled");
    (dark, reduced)
}

/// Bottom system navigation-bar inset in dp (0 when unavailable).
/// Queried by name through JNI, like the UI preferences above.
#[cfg(target_os = "android")]
pub fn system_nav_inset_bottom_dp() -> i32 {
    let (Some(jvm), Some(activity)) = (ANDROID_JVM.get(), ANDROID_ACTIVITY.get()) else {
        return 0;
    };
    let Ok(mut env) = jvm.attach_current_thread() else {
        return 0;
    };
    env.call_method(&activity.as_obj(), "systemNavInsetBottomDp", "()I", &[])
        .and_then(|value| value.i())
        .unwrap_or(0)
        .max(0)
}

#[cfg(target_os = "android")]
#[no_mangle]
pub fn android_main(app: slint::android::AndroidApp) {
    // NativeActivity uses dlopen rather than System.loadLibrary, so initialize
    // the engines explicitly instead of relying on JNI_OnLoad being invoked.
    // Startup must never abort the process: every initialization failure is
    // logged and degraded (providers/backends already fall back internally),
    // and a panic in run() is caught at this FFI boundary.
    let _ = tracing_subscriber::fmt::try_init();
    if let Err(error) = initialize_android_environment(app.vm_as_ptr(), app.activity_as_ptr()) {
        eprintln!("Dune: Android storage initialization failed: {error}");
    }
    if let Err(error) =
        unsafe { dune_android::initialize_jvm(app.vm_as_ptr(), app.activity_as_ptr()) }
    {
        eprintln!("Dune: Android JNI runtime initialization failed: {error}");
    }
    if let Err(error) = slint::android::init(app) {
        eprintln!("Dune: Slint Android backend initialization failed: {error}");
        return;
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error, "Dune Android UI stopped"),
        Err(panic) => {
            let message = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown panic");
            eprintln!("Dune: Android UI panicked: {message}");
        }
    }
}

#[cfg(feature = "dev-fixtures")]
fn seed_visual_fixtures(store: &Store) {
    const GIB: f64 = 1_073_741_824.0;
    if let Ok(mut settings) = store.load_settings() {
        if settings.rules.is_empty() {
            settings.rules = [
                (
                    "Telegram",
                    RuleKind::Application,
                    RouteAction::Proxy,
                    0xd00e_1001,
                ),
                (
                    "bank-example.com",
                    RuleKind::Domain,
                    RouteAction::Direct,
                    0xd00e_1002,
                ),
                (
                    "Steam",
                    RuleKind::Application,
                    RouteAction::Direct,
                    0xd00e_1003,
                ),
            ]
            .into_iter()
            .map(|(value, kind, action, id)| dune_domain::RouteRule {
                id: Uuid::from_u128(id),
                value: value.into(),
                kind,
                action,
                enabled: true,
            })
            .collect();
            let _ = store.save_settings(&settings);
        }
    }
    let today = chrono::Utc::now().date_naive();
    let start = today - chrono::Duration::days(220);
    if store.usage_since(start).is_ok_and(|usage| usage.is_empty()) {
        for index in 0..30 {
            let downloaded = 0.9
                + ((index as f64 * 1.7).sin() + 1.0) * 1.1
                + if index % 7 == 5 { 1.6 } else { 0.0 };
            let _ = store.add_usage(
                today - chrono::Duration::days(29 - index),
                (downloaded * GIB) as u64,
                (downloaded * 0.16 * GIB) as u64,
            );
        }
        for (index, total) in [47.5, 60.9, 52.3, 88.1, 64.8, 71.2].into_iter().enumerate() {
            let months_ago = 6 - index as i64;
            let day = today - chrono::Duration::days(months_ago * 30 + 15);
            let _ = store.add_usage(
                day,
                (total * 0.84 * GIB) as u64,
                (total * 0.16 * GIB) as u64,
            );
        }
    }
    if store.recent_logs(1).is_ok_and(|logs| logs.is_empty()) {
        for (index, name, minutes, gigabytes, successful) in [
            (0, "Frankfurt", 42, 3.1, true),
            (1, "Istanbul", 125, 5.8, true),
            (2, "Tokyo", 0, 0.0, false),
        ] {
            let started_at = chrono::Utc::now() - chrono::Duration::hours(1 + index * 2);
            let _ = store.append_log(&dune_domain::ConnectionLog {
                id: Uuid::from_u128(0xd00e_0000_0000_0000_0000_0000_0000_0000 + index as u128),
                server_id: None,
                server_name: name.into(),
                started_at,
                ended_at: Some(started_at + chrono::Duration::minutes(minutes)),
                successful,
                totals: dune_domain::UsageTotals {
                    downloaded: (gigabytes * GIB) as u64,
                    uploaded: 0,
                },
            });
        }
    }
}

pub fn run() -> Result<(), slint::PlatformError> {
    // Bundle the UI fonts locally: the interface names "Vazirmatn" as
    // the RTL default family and "Schibsted Grotesk" for LTR
    // (ui/main.slint). Without registration, Persian text silently
    // falls back to system fonts — and renders as tofu boxes on
    // devices/emulators without Arabic-script coverage. Static
    // Vazirmatn weights (official v33.003 release) are registered so
    // font-weight 600/700 map to real faces instead of synthetics.
    for font in [
        include_bytes!("../assets/fonts/Vazirmatn-Regular.ttf").as_slice(),
        include_bytes!("../assets/fonts/Vazirmatn-Medium.ttf").as_slice(),
        include_bytes!("../assets/fonts/Vazirmatn-SemiBold.ttf").as_slice(),
        include_bytes!("../assets/fonts/Vazirmatn-Bold.ttf").as_slice(),
        include_bytes!("../assets/fonts/SchibstedGrotesk.ttf").as_slice(),
    ] {
        if let Err(error) = slint::register_font_from_memory(font) {
            tracing::warn!(%error, "failed to register bundled UI font");
        }
    }
    let runtime = Arc::new(tokio::runtime::Runtime::new().expect("Tokio runtime"));
    let shared = SharedState::default();
    let store = Store::open_default().unwrap_or_else(|error| {
        tracing::warn!(%error,"using in-memory store");
        shared.temporary_storage();
        Store::in_memory().expect("memory store")
    });
    #[cfg(feature = "dev-fixtures")]
    seed_visual_fixtures(&store);
    #[cfg(not(feature = "dev-fixtures"))]
    let provider = {
        let jumpjump_inner: Arc<dyn PublicConfigProvider> =
            match JumpJumpPublicProvider::production() {
                Ok(provider) => Arc::new(provider),
                Err(error) => {
                    tracing::warn!(%error, "JumpJump provider unavailable at startup");
                    Arc::new(UnavailablePublicProvider("JumpJump"))
                }
            };
        let jumpjump = Arc::new(TrackedPublicProvider::new(
            jumpjump_inner,
            "JumpJump",
            "JumpJump",
            &shared,
        ));
        let lantern_inner: Arc<dyn PublicConfigProvider> = match LanternPublicProvider::production()
        {
            Ok(provider) => Arc::new(provider),
            Err(error) => {
                tracing::warn!(%error, "Lantern provider unavailable at startup");
                Arc::new(UnavailablePublicProvider("Lantern"))
            }
        };
        let lantern = Arc::new(TrackedPublicProvider::new(
            lantern_inner,
            "Lantern",
            "Lantern",
            &shared,
        ));
        Arc::new(CompositePublicProvider::new(jumpjump, lantern)) as Arc<dyn PublicConfigProvider>
    };
    #[cfg(feature = "dev-fixtures")]
    let provider = Arc::new(TrackedPublicProvider::new(
        Arc::new(dune_api::fixtures::FixtureProvider),
        "Public provider",
        "ارائه‌دهندهٔ عمومی",
        &shared,
    )) as Arc<dyn PublicConfigProvider>;
    #[cfg(not(feature = "dev-fixtures"))]
    let backend: Arc<dyn AccountBackend> = match MezdBackend::production() {
        Ok(backend) => Arc::new(backend),
        Err(error) => {
            tracing::warn!(%error, "Mezd backend unavailable at startup");
            Arc::new(dune_api::UnconfiguredBackend)
        }
    };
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
    #[cfg(target_os = "android")]
    {
        let _ = ANDROID_CORE.set(Arc::clone(&core));
        let _ = ANDROID_RUNTIME.set(runtime.handle().clone());
    }
    #[cfg(target_os = "android")]
    if let Err(error) = core.update_settings(|settings| {
        settings.routing_mode = dune_domain::RoutingMode::Tun;
    }) {
        tracing::warn!(%error, "unable to persist Android routing mode");
        shared.settings_unsaved();
    }
    #[cfg(not(target_os = "android"))]
    core.register_engine(
        EngineKind::SingBox,
        Arc::new(dune_singbox::SingBoxEngine::from_environment()),
    );
    #[cfg(target_os = "android")]
    core.register_engine(
        EngineKind::SingBox,
        Arc::new(dune_android::AndroidSingBoxEngine),
    );
    #[cfg(not(target_os = "android"))]
    core.register_engine(
        EngineKind::JumpJump,
        Arc::new(dune_jumpjump::JumpJumpEngine::from_environment()),
    );
    #[cfg(target_os = "android")]
    core.register_engine(
        EngineKind::JumpJump,
        Arc::new(dune_android::AndroidJumpJumpEngine::from_environment()),
    );
    #[cfg(not(target_os = "android"))]
    core.register_engine(
        EngineKind::MasterDnsVpn,
        Arc::new(dune_masterdnsvpn::MasterDnsVpnEngine::from_environment()),
    );
    #[cfg(target_os = "android")]
    let mut fd_protect_server: Option<dune_android::FdProtectServer> = None;
    #[cfg(target_os = "android")]
    {
        // Android MasterDnsVPN runs the upstream client through a libbox
        // TUN wrapper. Its outbound sockets are protected through our
        // FD-protect server (SCM_RIGHTS -> VpnService.protect) so they
        // cannot loop back into the TUN. An explicit environment override
        // keeps the plain engine (and its external controller) usable.
        let override_socket =
            std::env::var("DUNE_MASTERDNSVPN_FD_CONTROL_SOCKET").unwrap_or_default();
        let engine = if !override_socket.trim().is_empty() {
            dune_android::AndroidMasterDnsVpnEngine::from_environment()
        } else {
            match dune_android::FdProtectServer::start_default() {
                Ok(server) => {
                    let path = server.path().to_string_lossy().into_owned();
                    fd_protect_server = Some(server);
                    dune_android::AndroidMasterDnsVpnEngine::with_fd_control_socket(
                        dune_masterdnsvpn::MasterDnsVpnEngine::from_environment(),
                        path,
                    )
                }
                Err(error) => {
                    tracing::warn!(%error, "unable to start MasterDnsVPN FD-protect server");
                    dune_android::AndroidMasterDnsVpnEngine::from_environment()
                }
            }
        };
        core.register_engine(EngineKind::MasterDnsVpn, Arc::new(engine));
    }
    let _runtime_guard = runtime.enter();
    core.start();
    drop(_runtime_guard);
    let app = AppWindow::new()?;
    sync_ui(&app, &core, &shared);
    phase_ready_if_guest(&app, &core);
    set_system_dark(&app);
    set_system_nav_inset(&app);
    install_callbacks(&app, &core, &runtime, &shared);
    install_event_bridge(&app, &core, &runtime, &shared);
    install_timers(&app, &core, &runtime, &shared);
    if core.settings().guest {
        shared.sync.lock().begin_public();
        let core2 = Arc::clone(&core);
        let sync = shared.clone();
        spawn_operation(
            app.as_weak(),
            &runtime,
            core2.clone(),
            &shared,
            async move {
                let result = core2.refresh_public().await;
                sync.sync.lock().finish(result.is_ok());
                let count = result?;
                if sync_has_failures(&sync) {
                    let persian = core2.settings().language == dune_domain::Language::Persian;
                    Ok(Some(configs_message(count, persian, false, true)))
                } else {
                    Ok(None)
                }
            },
        );
    }
    let result = app.run();
    runtime.block_on(core.shutdown());
    #[cfg(target_os = "android")]
    if let Some(mut server) = fd_protect_server.take() {
        if let Err(error) = server.stop() {
            tracing::warn!(%error, "unable to stop MasterDnsVPN FD-protect server");
        }
    }
    result
}

fn install_event_bridge(
    app: &AppWindow,
    core: &Arc<DuneCore>,
    runtime: &Arc<tokio::runtime::Runtime>,
    shared: &SharedState,
) {
    let mut events = core.subscribe();
    let weak = app.as_weak();
    let core = Arc::clone(core);
    let shared = shared.clone();
    runtime.spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => {
                    let core = Arc::clone(&core);
                    let shared = shared.clone();
                    let weak = weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            if let CoreEvent::Traffic(sample) = event {
                                let mut samples = shared.samples.lock();
                                samples.push_back((
                                    sample.download_bytes_per_second as f64,
                                    sample.upload_bytes_per_second as f64,
                                ));
                                while samples.len() > 40 {
                                    samples.pop_front();
                                }
                                drop(samples);
                                update_graphs(&app, &shared);
                            }
                            sync_ui(&app, &core, &shared);
                            if let CoreEvent::Warning(message) = event {
                                toast(
                                    &app.as_weak(),
                                    localized_error_message(&message, core_language_persian(&app)),
                                );
                            }
                        }
                    });
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });
}

fn install_timers(
    app: &AppWindow,
    core: &Arc<DuneCore>,
    runtime: &Arc<tokio::runtime::Runtime>,
    shared: &SharedState,
) {
    let animation = Timer::default();
    let weak = app.as_weak();
    animation.start(TimerMode::Repeated, Duration::from_millis(33), move || {
        if let Some(app) = weak.upgrade() {
            if !app.get_reduced_motion() {
                app.set_animation_tick(app.get_animation_tick() + 0.033);
            }
        }
    });
    std::mem::forget(animation);
    let updates = Timer::default();
    let weak = app.as_weak();
    let core = Arc::clone(core);
    let shared = shared.clone();
    updates.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        if let Some(app) = weak.upgrade() {
            sync_ui(&app, &core, &shared);
            set_system_dark(&app);
        }
    });
    std::mem::forget(updates);
    let _ = runtime;
}

fn install_callbacks(
    app: &AppWindow,
    core: &Arc<DuneCore>,
    runtime: &Arc<tokio::runtime::Runtime>,
    shared: &SharedState,
) {
    app.on_continue_public({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            shared.sync.lock().begin_public();
            if let Some(app) = weak.upgrade() {
                app.set_auth_warning("".into());
                app.set_locations_private_tab(false);
                app.set_phase(AppPhase::Syncing);
                sync_ui(&app, &core, &shared);
            }
            let core = Arc::clone(&core);
            let sync = shared.clone();
            spawn_operation_phase(
                weak.clone(),
                &runtime,
                core.clone(),
                &shared,
                AppPhase::Ready,
                AppPhase::Login,
                async move {
                    core.continue_as_guest()?;
                    let result = core.refresh_public().await;
                    sync.sync.lock().finish(result.is_ok());
                    let count = result?;
                    let persian = core.settings().language == dune_domain::Language::Persian;
                    Ok(Some(configs_message(
                        count,
                        persian,
                        false,
                        sync_has_failures(&sync),
                    )))
                },
            )
        }
    });
    app.on_sign_in({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move |username, password| {
            shared.sync.lock().begin_private();
            if let Some(app) = weak.upgrade() {
                app.set_auth_warning("".into());
                app.set_phase(AppPhase::Syncing);
                sync_ui(&app, &core, &shared);
            }
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            runtime.spawn(async move {
                match core.sign_in(&username, &password).await {
                    Ok(_) => match core.sync_private_configs().await {
                        Ok(configs) => {
                            shared2
                                .sync
                                .lock()
                                .update("Private configs", ProviderStage::Loaded(configs.len()));
                            shared2.sync.lock().begin_public();
                            publish_sync(&weak2, &core, &shared2);
                            match core.refresh_public().await {
                                Ok(count) => {
                                    shared2.sync.lock().finish(true);
                                    update_account_details(&weak2, &core, &shared2).await;
                                    let persian =
                                        core.settings().language == dune_domain::Language::Persian;
                                    let message = sync_has_failures(&shared2)
                                        .then(|| configs_message(count, persian, false, true));
                                    ui(&weak2, &core, &shared2, message, Some(AppPhase::Ready));
                                }
                                Err(error) => {
                                    shared2.sync.lock().finish(false);
                                    ui_error(&weak2, &core, &shared2, error, Some(AppPhase::Ready));
                                }
                            }
                        }
                        Err(error) => {
                            shared2
                                .sync
                                .lock()
                                .update("Private configs", ProviderStage::Failed);
                            shared2.sync.lock().finish(false);
                            let phase = if core.is_authenticated() {
                                AppPhase::Ready
                            } else {
                                AppPhase::Login
                            };
                            ui_error(&weak2, &core, &shared2, error, Some(phase));
                        }
                    },
                    Err(error) => {
                        shared2
                            .sync
                            .lock()
                            .update("Private configs", ProviderStage::Failed);
                        shared2.sync.lock().finish(false);
                        let phase = if core.is_authenticated() {
                            AppPhase::Ready
                        } else {
                            AppPhase::Login
                        };
                        ui_error(&weak2, &core, &shared2, error, Some(phase));
                    }
                }
            });
        }
    });
    app.on_request_sign_in({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_phase(AppPhase::Login);
            }
        }
    });
    app.on_page_changed({
        let weak = app.as_weak();
        move |page| {
            if let Some(app) = weak.upgrade() {
                app.set_current_page(page);
            }
        }
    });
    app.on_language_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |language| {
            apply_settings(&weak, &core, &shared, |s| {
                s.language = match language {
                    Language::Persian => dune_domain::Language::Persian,
                    _ => dune_domain::Language::English,
                }
            });
        }
    });
    app.on_theme_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |theme| {
            apply_settings(&weak, &core, &shared, |s| {
                s.theme = match theme {
                    ThemePreference::Light => dune_domain::Theme::Light,
                    ThemePreference::Dark => dune_domain::Theme::Dark,
                    _ => dune_domain::Theme::System,
                }
            });
        }
    });
    app.on_toggle_connection({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            let core = Arc::clone(&core);
            spawn_operation(weak.clone(), &runtime, core.clone(), &shared, async move {
                core.toggle().await?;
                Ok(None)
            })
        }
    });
    app.on_connection_mode_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move |automatic| {
            let core = Arc::clone(&core);
            spawn_operation(weak.clone(), &runtime, core.clone(), &shared, async move {
                if automatic {
                    core.select_automatic()?;
                } else if core.settings().selected_server.is_none() {
                    if let Some(server) = core.servers().first() {
                        core.select_server(server.id)?;
                    }
                }
                Ok(None)
            })
        }
    });
    app.on_auto_server_selected({
        let core = Arc::clone(core);
        let weak = app.as_weak();
        let shared = shared.clone();
        move || {
            let result = core.select_automatic();
            if let Some(app) = weak.upgrade() {
                report_local_result(&app, &shared, result);
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_server_selected({
        let core = Arc::clone(core);
        let weak = app.as_weak();
        let shared = shared.clone();
        move |id| {
            let Some(server) = shared.ids.lock().servers.get(&id).copied() else {
                return;
            };
            let result = core.select_server(server);
            if let Some(app) = weak.upgrade() {
                report_local_result(&app, &shared, result);
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_location_tab_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |private| {
            if let Some(app) = weak.upgrade() {
                app.set_locations_private_tab(private);
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_refresh_locations({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            let private = weak
                .upgrade()
                .map(|app| app.get_locations_private_tab())
                .unwrap_or(false);
            if private {
                shared.sync.lock().begin_private();
            } else {
                shared.sync.lock().begin_public();
            }
            if let Some(app) = weak.upgrade() {
                app.set_locations_refreshing(true);
            }
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            runtime.spawn(async move {
                let result = if private {
                    core.sync_private_configs()
                        .await
                        .map(|servers| servers.len())
                } else {
                    core.refresh_public().await
                };
                if private {
                    shared2.sync.lock().update(
                        "Private configs",
                        match &result {
                            Ok(count) => ProviderStage::Loaded(*count),
                            Err(_) => ProviderStage::Failed,
                        },
                    );
                }
                shared2.sync.lock().finish(result.is_ok());
                let weak3 = weak2.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak3.upgrade() {
                        app.set_locations_refreshing(false);
                    }
                });
                let persian = core.settings().language == dune_domain::Language::Persian;
                finish(
                    &weak2,
                    &core,
                    &shared2,
                    result.map(|count| {
                        Some(configs_message(
                            count,
                            persian,
                            true,
                            sync_has_failures(&shared2),
                        ))
                    }),
                );
            });
        }
    });
    app.on_test_locations({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_locations_testing(true);
            }
            let private = weak
                .upgrade()
                .map(|app| app.get_locations_private_tab())
                .unwrap_or(false);
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            runtime.spawn(async move {
                let result = if private {
                    core.test_private().await
                } else {
                    core.test_all().await
                };
                let weak3 = weak2.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak3.upgrade() {
                        app.set_locations_testing(false);
                    }
                });
                finish(
                    &weak2,
                    &core,
                    &shared2,
                    result.map(|_| {
                        Some(text(
                            core.settings().language == dune_domain::Language::Persian,
                            "Location tests completed",
                            "تست مکان‌ها کامل شد",
                        ))
                    }),
                );
            });
        }
    });
    app.on_default_route_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |vpn| {
            apply_settings(&weak, &core, &shared, |s| s.default_action_proxy = vpn);
        }
    });
    app.on_routing_preset_selected({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |id| {
            let result = core.apply_preset(id as usize);
            if let Some(app) = weak.upgrade() {
                let persian = core_language_persian(&app);
                match result {
                    Ok(0) => toast(
                        &app.as_weak(),
                        text(
                            persian,
                            "Preset already applied",
                            "پیش‌تنظیم از قبل اعمال شده است",
                        ),
                    ),
                    Ok(_) => toast(
                        &app.as_weak(),
                        text(persian, "Preset applied", "پیش‌تنظیم اعمال شد"),
                    ),
                    Err(error) => report_local_result(&app, &shared, Err(error)),
                }
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_rule_draft_changed({
        let weak = app.as_weak();
        move |text| {
            if let Some(app) = weak.upgrade() {
                let app_kind = guess_kind(&text) == RuleKind::Application;
                let persian = core_language_persian(&app);
                app.set_rule_suggestion(if text.trim().is_empty() {
                    "".into()
                } else if app_kind {
                    present::text(persian, "Application", "برنامه").into()
                } else {
                    present::text(persian, "Site", "سایت").into()
                });
            }
        }
    });
    app.on_add_rule({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |text, vpn| {
            let kind = guess_kind(&text);
            let result = core.add_rule(
                text.to_string(),
                kind,
                if vpn {
                    RouteAction::Proxy
                } else {
                    RouteAction::Direct
                },
            );
            if let Some(app) = weak.upgrade() {
                if result.is_ok() {
                    app.set_rule_draft("".into());
                    app.set_rule_suggestion("".into());
                }
                report_local_result(&app, &shared, result);
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_rule_route_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |id, vpn| {
            let result = shared.ids.lock().rules.get(&id).copied().map(|rule| {
                core.set_rule_action(
                    rule,
                    if vpn {
                        RouteAction::Proxy
                    } else {
                        RouteAction::Direct
                    },
                )
            });
            if let (Some(app), Some(result)) = (weak.upgrade(), result) {
                report_local_result(&app, &shared, result);
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_remove_rule({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |id| {
            let rule = { shared.ids.lock().rules.get(&id).copied() };
            if let Some(rule) = rule {
                let result = core.remove_rule(rule);
                if let Some(app) = weak.upgrade() {
                    report_local_result(&app, &shared, result);
                    sync_ui(&app, &core, &shared);
                }
            }
        }
    });
    app.on_route_query_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        move |text| {
            if let Some(app) = weak.upgrade() {
                if text.trim().is_empty() {
                    app.set_route_result_visible(false);
                    return;
                }
                let target = if guess_kind(&text) == RuleKind::Domain {
                    match dune_routing::normalize_domain(&text) {
                        Ok(domain) => RouteTarget::Domain(domain),
                        Err(error) => {
                            app.set_route_result_visible(true);
                            app.set_route_result(
                                localized_error(&error, core_language_persian(&app)).into(),
                            );
                            return;
                        }
                    }
                } else {
                    RouteTarget::Application(dune_routing::normalize_application(&text))
                };
                let decision = core.check_route(target);
                app.set_route_result_visible(true);
                app.set_route_result_vpn(decision.action == RouteAction::Proxy);
                let persian = core_language_persian(&app);
                app.set_route_result(if decision.action == RouteAction::Proxy {
                    present::text(persian, "Through VPN", "از طریق VPN").into()
                } else {
                    present::text(persian, "Direct", "مستقیم").into()
                });
            }
        }
    });
    app.on_usage_range_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        move |days| {
            if let Some(app) = weak.upgrade() {
                app.set_usage_range_days(days);
                sync_usage(
                    &app,
                    &core,
                    core.settings().language == dune_domain::Language::Persian,
                );
            }
        }
    });
    app.on_rotation_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |minutes| {
            apply_settings(&weak, &core, &shared, |s| {
                s.rotation_minutes = minutes.max(0) as u64
            });
        }
    });
    app.on_protocol_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |value| {
            apply_settings(&weak, &core, &shared, |s| {
                s.preferred_protocol = protocol(&value)
            });
        }
    });
    app.on_tunnel_mode_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |tun| {
            #[cfg(target_os = "android")]
            if !tun {
                if let Some(app) = weak.upgrade() {
                    app.set_tun_mode(true);
                    toast(
                        &app.as_weak(),
                        text(
                            core_language_persian(&app),
                            "Android connections always use VpnService",
                            "اتصال‌های اندروید همیشه از VpnService استفاده می‌کنند",
                        ),
                    );
                }
                return;
            }
            apply_settings(&weak, &core, &shared, |s| {
                s.routing_mode = if tun {
                    dune_domain::RoutingMode::Tun
                } else {
                    dune_domain::RoutingMode::SystemProxy
                }
            });
        }
    });
    app.on_kill_switch_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |enabled| {
            apply_settings(&weak, &core, &shared, |s| s.kill_switch = enabled);
        }
    });
    app.on_bypass_lan_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |enabled| {
            apply_settings(&weak, &core, &shared, |s| s.bypass_lan = enabled);
        }
    });
    app.on_start_on_login_changed({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let shared = shared.clone();
        move |enabled| {
            let result = dune_platform::set_start_on_login(enabled)
                .and_then(|_| core.update_settings(|s| s.start_on_login = enabled));
            if let Some(app) = weak.upgrade() {
                if result.is_ok() {
                    shared.settings_saved();
                }
                report_local_result(&app, &shared, result);
                sync_ui(&app, &core, &shared);
            }
        }
    });
    app.on_new_password_changed({
        let weak = app.as_weak();
        move |password| {
            if let Some(app) = weak.upgrade() {
                let strength = dune_api::password_strength(&password);
                app.set_password_strength(strength as i32);
                let persian = core_language_persian(&app);
                app.set_password_strength_label(
                    match strength {
                        0 | 1 => text(persian, "Weak", "ضعیف"),
                        2 | 3 => text(persian, "Fair", "متوسط"),
                        _ => text(persian, "Strong", "قوی"),
                    }
                    .into(),
                );
                app.set_password_error("".into());
            }
        }
    });
    app.on_change_password({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move |current, new, confirmation| {
            if let Some(app) = weak.upgrade() {
                let persian = core_language_persian(&app);
                let error = if current.is_empty() {
                    Some(text(persian, "Enter your current password.", "رمز عبور فعلی را وارد کنید."))
                } else if new.chars().count() < 8 {
                    Some(text(persian, "Use at least 8 characters.", "حداقل ۸ نویسه استفاده کنید."))
                } else if new != confirmation {
                    Some(text(persian, "Passwords do not match.", "رمزهای عبور یکسان نیستند."))
                } else if new == current {
                    Some(text(persian, "Choose a different password.", "رمز عبور دیگری انتخاب کنید."))
                } else {
                    None
                };
                if let Some(error) = error {
                    app.set_password_error(error.into());
                    return;
                }
            }
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            runtime.spawn(async move {
                let result = core.change_password(&current, &new).await;
                if matches!(&result, Err(DuneError::Storage(_))) {
                    shared2.settings_unsaved();
                }
                let authenticated = core.is_authenticated();
                let persian = core.settings().language == dune_domain::Language::Persian;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak2.upgrade() {
                        app.set_profile_current_password("".into());
                        app.set_profile_new_password("".into());
                        app.set_profile_confirm_password("".into());
                        app.set_password_strength(0);
                        app.set_password_strength_label("".into());
                        app.set_password_error("".into());
                        sync_ui(&app, &core, &shared2);
                        if !authenticated {
                            app.set_current_page(Page::Home);
                            app.set_locations_private_tab(false);
                            app.set_auth_warning(
                                text(
                                    persian,
                                    if result.is_ok() {
                                        "Password updated. Sign in again with your new password."
                                    } else {
                                        "The password operation returned an error and your local session was cleared. Sign in again; remote account state may need attention."
                                    },
                                    if result.is_ok() {
                                        "رمز عبور به‌روز شد. با رمز جدید دوباره وارد شوید."
                                    } else {
                                        "عملیات رمز عبور با خطا پایان یافت و نشست محلی پاک شد. دوباره وارد شوید؛ ممکن است وضعیت حساب روی سرور نیاز به بررسی داشته باشد."
                                    },
                                )
                                .into(),
                            );
                            app.set_phase(AppPhase::Login);
                        } else {
                            match result {
                                Ok(()) => toast(
                                    &app.as_weak(),
                                    text(persian, "Password updated", "رمز عبور به‌روز شد"),
                                ),
                                Err(error) => toast(
                                    &app.as_weak(),
                                    localized_error(&error, persian),
                                ),
                            }
                        }
                    }
                });
            });
        }
    });
    app.on_sign_out({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            runtime.spawn(async move {
                let result = core.sign_out().await;
                let authenticated = core.is_authenticated();
                let persian = core.settings().language == dune_domain::Language::Persian;
                if matches!(&result, Err(DuneError::Storage(_))) {
                    shared2.settings_unsaved();
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak2.upgrade() {
                        sync_ui(&app, &core, &shared2);
                        if !authenticated {
                            app.set_current_page(Page::Home);
                            app.set_locations_private_tab(false);
                            app.set_auth_warning(
                                if result.is_err() {
                                    text(
                                        persian,
                                        "You were signed out locally, but remote session revocation or VPN teardown failed. Check the connection and revoke any remaining sessions after signing in again.",
                                        "از حساب به‌صورت محلی خارج شدید، اما لغو نشست روی سرور یا قطع VPN ناموفق بود. اتصال را بررسی کنید و پس از ورود دوباره، نشست‌های باقی‌مانده را لغو کنید.",
                                    )
                                } else {
                                    String::new()
                                }
                                .into(),
                            );
                            app.set_phase(AppPhase::Login);
                            if result.is_ok() {
                                toast(
                                    &app.as_weak(),
                                    text(persian, "Signed out", "از حساب خارج شدید"),
                                );
                            }
                        } else {
                            app.set_phase(AppPhase::Ready);
                            let message = match result {
                                Ok(()) => text(
                                    persian,
                                    "The server accepted sign-out, but the local account is still present. Try again.",
                                    "سرور خروج را پذیرفت، اما حساب محلی هنوز باقی است. دوباره تلاش کنید.",
                                ),
                                Err(error) => localized_error(&error, persian),
                            };
                            toast(&app.as_weak(), message);
                        }
                    }
                });
            });
        }
    });
    app.on_sync_configs({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            shared.sync.lock().begin_private();
            if let Some(app) = weak.upgrade() {
                app.set_phase(AppPhase::Syncing);
                sync_ui(&app, &core, &shared);
            }
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            spawn_operation_phase(
                weak.clone(),
                &runtime,
                core.clone(),
                &shared,
                AppPhase::Ready,
                AppPhase::Ready,
                async move {
                    let private = core.sync_private_configs().await;
                    match private {
                        Ok(configs) => shared2
                            .sync
                            .lock()
                            .update("Private configs", ProviderStage::Loaded(configs.len())),
                        Err(error) => {
                            shared2
                                .sync
                                .lock()
                                .update("Private configs", ProviderStage::Failed);
                            shared2.sync.lock().finish(false);
                            return Err(error);
                        }
                    }
                    shared2.sync.lock().begin_public();
                    publish_sync(&weak2, &core, &shared2);
                    let public = core.refresh_public().await;
                    shared2.sync.lock().finish(public.is_ok());
                    public?;
                    update_account_details(&weak2, &core, &shared2).await;
                    let failed = shared2
                        .sync
                        .lock()
                        .providers
                        .iter()
                        .any(|provider| provider.stage == ProviderStage::Failed);
                    let persian = core.settings().language == dune_domain::Language::Persian;
                    Ok(Some(if failed {
                        text(
                            persian,
                            "Sync finished, but one or more providers failed",
                            "همگام‌سازی پایان یافت، اما دریافت از یک یا چند ارائه‌دهنده ناموفق بود",
                        )
                    } else {
                        text(persian, "Configs synced", "کانفیگ‌ها همگام شد")
                    }))
                },
            )
        }
    });
    app.on_copy_subscription_link({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            runtime.spawn(async move {
                let result = core.subscription_url().await;
                match result {
                    Ok(link) => {
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(app) = weak2.upgrade() {
                                let persian = core_language_persian(&app);
                                match arboard::Clipboard::new()
                                    .and_then(|mut clipboard| clipboard.set_text(link))
                                {
                                    Ok(_) => toast(
                                        &app.as_weak(),
                                        text(persian, "Link copied", "لینک کپی شد"),
                                    ),
                                    Err(_) => toast(
                                        &app.as_weak(),
                                        text(
                                            persian,
                                            "The clipboard is unavailable. Copy the link manually.",
                                            "کلیپ‌بورد در دسترس نیست. لینک را دستی کپی کنید.",
                                        ),
                                    ),
                                }
                            }
                        });
                    }
                    Err(error) => ui_error(&weak2, &core, &shared2, error, None),
                }
            });
        }
    });
    app.on_revoke_session({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move |id| {
            let Some(session) = shared.ids.lock().sessions.get(id as usize).cloned() else {
                return;
            };
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            spawn_operation(weak.clone(), &runtime, core.clone(), &shared, async move {
                core.revoke_session(&session).await?;
                update_account_details(&weak2, &core, &shared2).await;
                Ok(None)
            })
        }
    });
    app.on_end_other_sessions({
        let weak = app.as_weak();
        let core = Arc::clone(core);
        let runtime = Arc::clone(runtime);
        let shared = shared.clone();
        move || {
            let core = Arc::clone(&core);
            let weak2 = weak.clone();
            let shared2 = shared.clone();
            spawn_operation(weak.clone(), &runtime, core.clone(), &shared, async move {
                core.revoke_other_sessions().await?;
                update_account_details(&weak2, &core, &shared2).await;
                Ok(None)
            })
        }
    });
}

async fn update_account_details(
    weak: &Weak<AppWindow>,
    core: &Arc<DuneCore>,
    shared: &SharedState,
) {
    let sessions = core.sessions().await;
    let subscription = core.subscription_url().await;
    let persian = core.settings().language == dune_domain::Language::Persian;
    let weak = weak.clone();
    let shared = shared.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            match sessions {
                Ok(sessions) => set_sessions(&app, sessions, &shared, persian),
                Err(error) => {
                    app.set_sessions_known(false);
                    app.set_sessions(ModelRc::new(VecModel::from(Vec::<SessionRow>::new())));
                    app.set_session_count(0);
                    app.set_session_count_label("".into());
                    toast(&app.as_weak(), localized_error(&error, persian));
                }
            }
            match subscription {
                Ok(link) => set_subscription(&app, &link),
                Err(error) => {
                    set_subscription(&app, "");
                    toast(&app.as_weak(), localized_error(&error, persian));
                }
            }
        }
    });
}

fn spawn_operation<F>(
    weak: Weak<AppWindow>,
    runtime: &Arc<tokio::runtime::Runtime>,
    core: Arc<DuneCore>,
    shared: &SharedState,
    future: F,
) where
    F: Future<Output = Result<Option<String>, DuneError>> + Send + 'static,
{
    let shared = shared.clone();
    runtime.spawn(async move {
        let result = future.await;
        finish(&weak, &core, &shared, result)
    });
}
fn spawn_operation_phase<F>(
    weak: Weak<AppWindow>,
    runtime: &Arc<tokio::runtime::Runtime>,
    core: Arc<DuneCore>,
    shared: &SharedState,
    phase: AppPhase,
    error_phase: AppPhase,
    future: F,
) where
    F: Future<Output = Result<Option<String>, DuneError>> + Send + 'static,
{
    let shared = shared.clone();
    runtime.spawn(async move {
        match future.await {
            Ok(message) => ui(&weak, &core, &shared, message, Some(phase)),
            Err(error) => ui_error(&weak, &core, &shared, error, Some(error_phase)),
        }
    });
}

fn finish(
    weak: &Weak<AppWindow>,
    core: &Arc<DuneCore>,
    shared: &SharedState,
    result: Result<Option<String>, DuneError>,
) {
    match result {
        Ok(message) => ui(weak, core, shared, message, None),
        Err(error) => ui_error(weak, core, shared, error, None),
    }
}
fn ui(
    weak: &Weak<AppWindow>,
    core: &Arc<DuneCore>,
    shared: &SharedState,
    message: Option<String>,
    phase: Option<AppPhase>,
) {
    let weak = weak.clone();
    let core = Arc::clone(core);
    let shared = shared.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            sync_ui(&app, &core, &shared);
            if let Some(phase) = phase {
                app.set_phase(phase);
            }
            if let Some(message) = message {
                toast(&app.as_weak(), message);
            }
        }
    });
}
fn ui_error(
    weak: &Weak<AppWindow>,
    core: &Arc<DuneCore>,
    shared: &SharedState,
    error: DuneError,
    phase: Option<AppPhase>,
) {
    let weak = weak.clone();
    let core = Arc::clone(core);
    let shared = shared.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            if matches!(&error, DuneError::Storage(_)) {
                shared.settings_unsaved();
            }
            sync_ui(&app, &core, &shared);
            if let Some(phase) = phase {
                app.set_phase(phase);
            }
            let message = localized_error(&error, core_language_persian(&app));
            toast(&app.as_weak(), message);
        }
    });
}

fn apply_settings(
    weak: &Weak<AppWindow>,
    core: &Arc<DuneCore>,
    shared: &SharedState,
    update: impl FnOnce(&mut dune_domain::Settings),
) {
    let result = core.update_settings(update);
    if result.is_ok() {
        shared.settings_saved();
    }
    if let Some(app) = weak.upgrade() {
        report_local_result(&app, shared, result);
        sync_ui(&app, core, shared);
    }
}

fn report_local_result(app: &AppWindow, shared: &SharedState, result: Result<(), DuneError>) {
    if let Err(error) = result {
        if matches!(&error, DuneError::Storage(_)) {
            shared.settings_unsaved();
        }
        app.set_settings_error(shared.settings_error(core_language_persian(app)).into());
        toast(
            &app.as_weak(),
            localized_error(&error, core_language_persian(app)),
        );
    }
}

fn publish_sync(weak: &Weak<AppWindow>, core: &Arc<DuneCore>, shared: &SharedState) {
    let weak = weak.clone();
    let core = Arc::clone(core);
    let shared = shared.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            sync_ui(&app, &core, &shared);
        }
    });
}

fn sync_has_failures(shared: &SharedState) -> bool {
    shared
        .sync
        .lock()
        .providers
        .iter()
        .any(|provider| provider.stage == ProviderStage::Failed)
}

fn configs_message(count: usize, persian: bool, updated: bool, partial: bool) -> String {
    let count = localized(&count.to_string(), persian);
    let mut message = match (persian, updated) {
        (false, false) => format!("{count} configs loaded"),
        (false, true) => format!("{count} configs updated"),
        (true, false) => format!("{count} کانفیگ بارگذاری شد"),
        (true, true) => format!("{count} کانفیگ به‌روز شد"),
    };
    if partial {
        message.push_str(&text(
            persian,
            "; one or more providers failed",
            "؛ دریافت از یک یا چند ارائه‌دهنده ناموفق بود",
        ));
    }
    message
}

pub fn localized_error(error: &DuneError, persian: bool) -> String {
    match error {
        DuneError::BackendUnavailable(_) => text(
            persian,
            "This account service is unavailable. Try again later.",
            "این سرویس حساب در دسترس نیست. بعداً دوباره تلاش کنید.",
        ),
        DuneError::AuthenticationExpired => text(
            persian,
            "Your session expired. Sign in again.",
            "نشست شما منقضی شده است. دوباره وارد شوید.",
        ),
        DuneError::InvalidConfig(_) => text(
            persian,
            "The entered configuration is invalid. Check it and try again.",
            "پیکربندی واردشده معتبر نیست. آن را بررسی کنید و دوباره تلاش کنید.",
        ),
        DuneError::NoServerAvailable => text(
            persian,
            "No compatible server is available. Update locations or choose another protocol.",
            "سرور سازگاری موجود نیست. مکان‌ها را به‌روز کنید یا پروتکل دیگری انتخاب کنید.",
        ),
        DuneError::Cancelled => text(persian, "Operation cancelled", "عملیات لغو شد"),
        DuneError::Engine(_) => text(
            persian,
            "The connection or synchronization failed. Check the network and try again.",
            "اتصال یا همگام‌سازی ناموفق بود. شبکه را بررسی کنید و دوباره تلاش کنید.",
        ),
        DuneError::UnsupportedPlatform(_) => text(
            persian,
            "This operation is not supported on this device.",
            "این عملیات روی این دستگاه پشتیبانی نمی‌شود.",
        ),
        DuneError::Storage(_) => text(
            persian,
            "Data could not be saved. Check available storage and retry; your latest change is not durable.",
            "داده ذخیره نشد. فضای ذخیره‌سازی را بررسی کنید و دوباره تلاش کنید؛ آخرین تغییر ماندگار نشده است.",
        ),
    }
}

fn localized_error_message(message: &str, persian: bool) -> String {
    if !persian {
        return message.into();
    }
    if message.starts_with("storage error:") {
        localized_error(&DuneError::Storage(String::new()), true)
    } else if message.starts_with("configuration is invalid:") {
        localized_error(&DuneError::InvalidConfig(String::new()), true)
    } else if message.starts_with("backend is not configured:") {
        localized_error(&DuneError::BackendUnavailable("operation"), true)
    } else if message.starts_with("platform operation is unsupported:") {
        localized_error(&DuneError::UnsupportedPlatform("operation"), true)
    } else if message.contains("no compatible server") {
        localized_error(&DuneError::NoServerAvailable, true)
    } else if message.contains("session is no longer valid") {
        localized_error(&DuneError::AuthenticationExpired, true)
    } else if message.contains("cancelled") {
        localized_error(&DuneError::Cancelled, true)
    } else {
        localized_error(&DuneError::Engine(String::new()), true)
    }
}

fn toast(weak: &Weak<AppWindow>, message: impl Into<slint::SharedString>) {
    let Some(app) = weak.upgrade() else { return };
    let generation = app.get_toast_generation().wrapping_add(1);
    app.set_toast_generation(generation);
    app.set_toast_text(message.into());
    app.set_toast_visible(true);
    let weak = weak.clone();
    Timer::single_shot(Duration::from_millis(4200), move || {
        if let Some(app) = weak.upgrade() {
            if toast_generation_is_current(app.get_toast_generation(), generation) {
                app.set_toast_visible(false);
            }
        }
    });
}
fn toast_generation_is_current(displayed: i32, timer: i32) -> bool {
    displayed == timer
}

fn update_graphs(app: &AppWindow, shared: &SharedState) {
    let samples = shared.samples.lock();
    let max = samples.iter().fold(8.0f64, |m, (d, u)| m.max(*d).max(*u));
    let count = samples.len();
    let build = |upload: bool| {
        if count == 0 {
            return "".into();
        }
        let mut path = String::new();
        for (index, (download, up)) in samples.iter().enumerate() {
            let value = if upload { *up } else { *download };
            let x = ((index + 40 - count) as f64 / 39.0 * 240.0).max(0.0);
            let y = 62.0 - value / max * 56.0;
            path.push_str(&format!(
                "{}{:.1} {:.1} ",
                if index == 0 { "M" } else { "L" },
                x,
                y
            ));
        }
        slint::SharedString::from(path)
    };
    app.set_download_graph_path(build(false));
    app.set_upload_graph_path(build(true));
    if let Some((down, up)) = samples.back() {
        app.set_download_speed(format_speed(*down as u64, core_language_persian(app)).into());
        app.set_upload_speed(format_speed(*up as u64, core_language_persian(app)).into());
    }
}
fn core_language_persian(app: &AppWindow) -> bool {
    app.get_language() == Language::Persian
}
fn guess_kind(text: &str) -> RuleKind {
    let value = text.trim();
    if value.contains("://")
        || value.starts_with("*.")
        || (!value.contains(['/', '\\', ':']) && value.contains('.') && !value.ends_with(".exe"))
    {
        RuleKind::Domain
    } else {
        RuleKind::Application
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_tracks_each_provider_and_marks_unattempted_work() {
        let mut sync = SyncTracker::default();
        sync.register("JumpJump", "JumpJump");
        sync.register("Lantern", "Lantern");
        sync.begin_private();
        sync.update("Private configs", ProviderStage::Loaded(3));
        sync.begin_public();
        sync.update("JumpJump", ProviderStage::Loaded(4));
        sync.update("Lantern", ProviderStage::Failed);
        sync.finish(false);

        assert_eq!(sync.providers[0].stage, ProviderStage::Loaded(3));
        assert_eq!(sync.providers[1].stage, ProviderStage::Loaded(4));
        assert_eq!(sync.providers[2].stage, ProviderStage::Failed);
        assert!(!sync.active);

        sync.begin_public();
        sync.update("JumpJump", ProviderStage::Unchanged);
        sync.finish(false);
        assert_eq!(sync.providers[1].stage, ProviderStage::Unchanged);
        assert_eq!(sync.providers[2].stage, ProviderStage::NotAttempted);
    }

    #[test]
    fn temporary_storage_warning_cannot_be_cleared_by_an_in_memory_save() {
        let shared = SharedState::default();
        shared.temporary_storage();
        shared.settings_saved();
        assert!(shared.settings_error(false).contains("temporary"));
        assert!(shared.settings_error(true).contains("موقت"));
    }

    #[test]
    fn stale_toast_timer_cannot_hide_a_newer_message() {
        assert!(toast_generation_is_current(8, 8));
        assert!(!toast_generation_is_current(9, 8));
    }

    #[test]
    fn partial_sync_message_is_localized_and_not_a_success_only_claim() {
        let message = configs_message(12, true, false, true);
        assert!(message.contains("۱۲"));
        assert!(message.contains("ناموفق"));
        assert!(configs_message(12, false, false, true).contains("providers failed"));
    }

    #[test]
    fn localized_errors_do_not_leak_backend_or_storage_details_into_persian_ui() {
        let message = localized_error(
            &DuneError::Storage("private database path and SQL".into()),
            true,
        );
        assert!(message.contains("ذخیره"));
        assert!(!message.contains("private database"));
    }
}
