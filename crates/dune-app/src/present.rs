use crate::{
    AccountStatus, AppPhase, AppWindow, ConnectionState as UiConnectionState, Language, LogRow,
    PresetRow, ProviderStage, RuleRow, ServerRow, SessionRow, SharedState, SyncRow, SyncStatus,
    ThemePreference, UsageBar,
};
use chrono::{Datelike, Local};
use dune_core::DuneCore;
use dune_domain::{
    ConnectionState, EngineKind, Protocol, RouteAction, RuleKind, SelectionMode, ServerConfig,
    ServerVisibility, UsageTotals,
};
use slint::{ModelRc, VecModel};
use std::{collections::BTreeMap, sync::Arc};

pub fn ui_connection_state(state: ConnectionState) -> UiConnectionState {
    match state {
        ConnectionState::Disconnected => UiConnectionState::Disconnected,
        ConnectionState::Preparing => UiConnectionState::Preparing,
        ConnectionState::Connecting => UiConnectionState::Connecting,
        ConnectionState::Connected => UiConnectionState::Connected,
        ConnectionState::Reconnecting => UiConnectionState::Reconnecting,
        ConnectionState::SwitchingServer => UiConnectionState::Switching,
        ConnectionState::Disconnecting => UiConnectionState::Disconnecting,
        ConnectionState::Failed => UiConnectionState::Failed,
    }
}

pub fn sync_ui(app: &AppWindow, core: &Arc<DuneCore>, shared: &SharedState) {
    let settings = core.settings();
    let snapshot = core.snapshot();
    let servers = core.servers();
    let health = core.health();
    #[cfg(feature = "dev-fixtures")]
    let health = {
        let mut health = health;
        for server in &servers {
            health
                .entry(server.id)
                .or_insert_with(|| fixture_health(server));
        }
        health
    };
    let persian = settings.language == dune_domain::Language::Persian;
    app.set_language(if persian {
        Language::Persian
    } else {
        Language::English
    });
    app.set_theme(match settings.theme {
        dune_domain::Theme::Light => ThemePreference::Light,
        dune_domain::Theme::Dark => ThemePreference::Dark,
        dune_domain::Theme::System => ThemePreference::System,
    });
    app.set_show_start_on_login(!cfg!(target_os = "android"));
    app.set_settings_error(shared.settings_error(persian).into());
    app.set_signed_in(core.is_authenticated());
    app.set_connection_state(ui_connection_state(snapshot.state));
    app.set_auto_mode(settings.selection_mode == SelectionMode::Automatic);
    if snapshot.state == ConnectionState::Disconnected {
        shared.samples.lock().clear();
        app.set_download_speed(localized("0.0", persian).into());
        app.set_upload_speed(localized("0.0", persian).into());
        app.set_download_graph_path("".into());
        app.set_upload_graph_path("".into());
    }
    app.set_connection_elapsed(
        snapshot
            .connected_since
            .map(|start| {
                format_duration(
                    (chrono::Utc::now() - start).num_seconds().max(0) as u64,
                    persian,
                )
            })
            .unwrap_or_else(|| localized("00:00:00", persian))
            .into(),
    );
    app.set_next_rotation(
        snapshot
            .next_rotation_seconds
            .map(|v| format_clock(v, persian))
            .unwrap_or_else(|| "--:--".into())
            .into(),
    );
    app.set_tun_mode(settings.routing_mode == dune_domain::RoutingMode::Tun);
    app.set_show_tun_warning(
        settings.routing_mode == dune_domain::RoutingMode::SystemProxy
            && settings
                .rules
                .iter()
                .any(|r| r.kind == RuleKind::Application),
    );
    app.set_kill_switch(settings.kill_switch);
    app.set_bypass_lan(settings.bypass_lan);
    app.set_start_on_login(settings.start_on_login);
    app.set_rotation_minutes(settings.rotation_minutes as i32);
    app.set_preferred_protocol(settings.preferred_protocol.display_name().into());
    app.set_default_vpn(settings.default_action_proxy);
    let current = current_server(&settings, &servers, &snapshot, &health);
    if let Some(server) = current.as_ref() {
        app.set_current_country_code(server.country_code.clone().into());
        app.set_current_city_en(server.city_en.clone().into());
        app.set_current_city_fa(server.city_fa.clone().into());
        let ping = health.get(&server.id).and_then(|h| h.latency_ms);
        app.set_current_ping_ms(ping.unwrap_or(0) as i32);
        app.set_current_ping_label(format_ping(ping, persian).into());
    } else {
        app.set_current_country_code("--".into());
        app.set_current_city_en("".into());
        app.set_current_city_fa("".into());
        app.set_current_ping_ms(0);
        app.set_current_ping_label(text(persian, "Not measured", "اندازه‌گیری نشده").into());
    }
    let mut ids = shared.ids.lock();
    ids.servers.clear();
    ids.rules.clear();
    let testing = app.get_locations_testing();
    let rows = servers
        .iter()
        .map(|server| {
            let id = crate::stable_id(server.id);
            ids.servers.insert(id, server.id);
            let health = health.get(&server.id).copied().unwrap_or_default();
            ServerRow {
                id,
                country_code: server.country_code.clone().into(),
                city_en: server.city_en.clone().into(),
                city_fa: server.city_fa.clone().into(),
                protocol: if server.engine == EngineKind::JumpJump {
                    format!(
                        "JumpJump · {}",
                        server
                            .metadata
                            .get("protocol")
                            .map(|protocol| protocol.to_ascii_uppercase())
                            .unwrap_or_else(|| "VPN".into())
                    )
                    .into()
                } else {
                    server.protocol.display_name().into()
                },
                ping_ms: health.latency_ms.unwrap_or(0) as i32,
                ping_label: format_ping(health.latency_ms, persian).into(),
                load_percent: health.load_percent.unwrap_or(0) as i32,
                load_label: health
                    .load_percent
                    .map(|value| localized(&format!("{value}%"), persian))
                    .unwrap_or_else(|| text(persian, "Unknown", "نامشخص"))
                    .into(),
                load_known: health.load_percent.is_some(),
                is_private: server.visibility == ServerVisibility::Private,
                is_testing: testing,
            }
        })
        .collect::<Vec<_>>();
    app.set_servers(ModelRc::new(VecModel::from(rows)));
    let public_count = servers
        .iter()
        .filter(|s| s.visibility == ServerVisibility::Public)
        .count();
    let private_count = servers.len() - public_count;
    let visible_count = if app.get_locations_private_tab() {
        private_count
    } else {
        public_count
    };
    app.set_public_server_count(public_count as i32);
    app.set_private_server_count(private_count as i32);
    app.set_total_server_count(visible_count as i32);
    app.set_public_server_count_label(localized(&public_count.to_string(), persian).into());
    app.set_private_server_count_label(localized(&private_count.to_string(), persian).into());
    app.set_total_server_count_label(localized(&visible_count.to_string(), persian).into());
    app.set_selected_server_id(settings.selected_server.map(crate::stable_id).unwrap_or(-1));
    let best = best_server(&settings, &servers, &health);
    app.set_best_server_city_en(
        best.as_ref()
            .map(|s| s.city_en.clone())
            .unwrap_or_default()
            .into(),
    );
    app.set_best_server_city_fa(
        best.as_ref()
            .map(|s| s.city_fa.clone())
            .unwrap_or_default()
            .into(),
    );
    let sync = shared.sync.lock();
    let total = sync.providers.len();
    let completed = sync
        .providers
        .iter()
        .filter(|provider| provider.stage != ProviderStage::Pending)
        .count();
    app.set_sync_results_available(
        sync.providers
            .iter()
            .any(|provider| provider.stage != ProviderStage::NotAttempted),
    );
    app.set_sync_indeterminate(sync.active && completed < total);
    app.set_sync_progress(if total == 0 {
        0.0
    } else {
        completed as f32 / total as f32
    });
    app.set_synced_configs(ModelRc::new(VecModel::from(
        sync.providers
            .iter()
            .map(|provider| {
                let (status, detail) = sync_row_status(provider, persian);
                SyncRow {
                    name: text(persian, provider.name_en, provider.name_fa).into(),
                    status,
                    detail: detail.into(),
                }
            })
            .collect::<Vec<_>>(),
    )));
    drop(sync);
    let rule_rows = settings
        .rules
        .iter()
        .map(|rule| {
            let id = crate::stable_id(rule.id);
            ids.rules.insert(id, rule.id);
            RuleRow {
                id,
                name: rule.value.clone().into(),
                kind: if rule.kind == RuleKind::Application {
                    "app"
                } else {
                    "site"
                }
                .into(),
                use_vpn: rule.action == RouteAction::Proxy,
            }
        })
        .collect::<Vec<_>>();
    app.set_rules(ModelRc::new(VecModel::from(rule_rows)));
    app.set_vpn_rule_count(
        settings
            .rules
            .iter()
            .filter(|r| r.action == RouteAction::Proxy)
            .count() as i32,
    );
    app.set_direct_rule_count(
        settings
            .rules
            .iter()
            .filter(|r| r.action == RouteAction::Direct)
            .count() as i32,
    );
    app.set_vpn_rule_count_label(localized(&app.get_vpn_rule_count().to_string(), persian).into());
    app.set_direct_rule_count_label(
        localized(&app.get_direct_rule_count().to_string(), persian).into(),
    );
    app.set_routing_presets(ModelRc::new(VecModel::from(
        dune_routing::PRESETS
            .iter()
            .enumerate()
            .map(|(index, preset)| {
                let labels = preset_labels(index, persian);
                PresetRow {
                    id: index as i32,
                    label_en: labels.0.into(),
                    label_fa: labels.1.into(),
                    applied: preset.entries.iter().all(|(value, kind, _)| {
                        settings
                            .rules
                            .iter()
                            .any(|r| r.kind == *kind && r.value.eq_ignore_ascii_case(value))
                    }),
                }
            })
            .collect::<Vec<_>>(),
    )));
    drop(ids);
    if let Some(account) = core.account() {
        set_account(app, &account, persian);
    } else {
        app.set_profile_name("".into());
        app.set_plan_name("".into());
        app.set_subscription_link("".into());
        app.set_masked_subscription_link("".into());
        app.set_subscription_host("".into());
        app.set_cycle_days_left("".into());
        app.set_profile_initial("D".into());
        app.set_member_since("".into());
        app.set_account_status(AccountStatus::Unknown);
        app.set_account_status_label(text(persian, "Unknown", "نامشخص").into());
        app.set_profile_days_left(text(persian, "Unknown", "نامشخص").into());
        app.set_profile_quota_left(text(persian, "Unknown", "نامشخص").into());
        app.set_profile_quota_fraction(0.0);
        app.set_cycle_usage_known(false);
        app.set_cycle_direction_known(false);
        app.set_quota_unlimited(false);
        app.set_sessions(ModelRc::new(VecModel::from(Vec::<SessionRow>::new())));
        app.set_session_count(0);
        app.set_sessions_known(false);
        app.set_session_count_label(localized("0", persian).into());
    }
    let logs_read = set_logs(app, core, persian);
    let usage_read = sync_usage(app, core, persian);
    if logs_read && usage_read {
        shared.storage_read_ok();
    } else {
        shared.storage_read_failed();
    }
    app.set_settings_error(shared.settings_error(persian).into());
}

fn sync_row_status(provider: &crate::ProviderProgress, persian: bool) -> (SyncStatus, String) {
    match provider.stage {
        ProviderStage::Pending => (
            SyncStatus::Pending,
            text(persian, "Fetching…", "در حال دریافت…"),
        ),
        ProviderStage::Loaded(count) => {
            let count = localized(&count.to_string(), persian);
            (
                SyncStatus::Loaded,
                if persian {
                    format!("{count} کانفیگ دریافت شد")
                } else {
                    format!("{count} configs received")
                },
            )
        }
        ProviderStage::Unchanged => (
            SyncStatus::Unchanged,
            text(persian, "Already up to date", "از قبل به‌روز است"),
        ),
        ProviderStage::Empty => (
            SyncStatus::Empty,
            text(persian, "No configs supplied", "کانفیگی ارائه نشد"),
        ),
        ProviderStage::Failed => (
            SyncStatus::Failed,
            text(persian, "Fetch failed", "دریافت ناموفق بود"),
        ),
        ProviderStage::NotAttempted => (
            SyncStatus::NotAttempted,
            text(
                persian,
                "Not attempted in this operation",
                "در این عملیات انجام نشد",
            ),
        ),
    }
}

#[cfg(feature = "dev-fixtures")]
fn fixture_health(server: &ServerConfig) -> dune_domain::ServerHealth {
    let (latency_ms, load_percent) = match server.city_en.as_str() {
        "Frankfurt" => (48, 34),
        "Amsterdam" => (55, 52),
        "Istanbul" => (71, 41),
        "Dubai" => (92, 28),
        "Helsinki" => (64, 19),
        "London" => (61, 63),
        "New York" => (138, 47),
        "Tokyo" => (214, 22),
        _ => (0, 0),
    };
    dune_domain::ServerHealth {
        latency_ms: Some(latency_ms),
        load_percent: Some(load_percent),
        reachable: true,
    }
}

pub fn sync_usage(app: &AppWindow, core: &Arc<DuneCore>, persian: bool) -> bool {
    let days = app.get_usage_range_days().clamp(7, 30) as u32;
    let daily = core.usage(days);
    if let Ok(usage) = &daily {
        let max = usage
            .iter()
            .map(|v| v.totals.total())
            .max()
            .unwrap_or(1)
            .max(1) as f32;
        let totals = usage.iter().fold(UsageTotals::default(), |mut a, v| {
            a.downloaded += v.totals.downloaded;
            a.uploaded += v.totals.uploaded;
            a
        });
        let mut bars = usage
            .iter()
            .map(|day| usage_bar(format_weekday(day.day, persian), day.totals, max, persian))
            .collect::<Vec<_>>();
        if persian {
            bars.reverse();
        }
        app.set_usage_bars(ModelRc::new(VecModel::from(bars)));
        app.set_usage_download_total(format_gb(totals.downloaded, persian).into());
        app.set_usage_upload_total(format_gb(totals.uploaded, persian).into());
        app.set_usage_combined_total(format_gb(totals.total(), persian).into());
    } else {
        app.set_usage_bars(ModelRc::new(VecModel::from(Vec::<UsageBar>::new())));
        let unknown = text(persian, "Unknown", "نامشخص");
        app.set_usage_download_total(unknown.clone().into());
        app.set_usage_upload_total(unknown.clone().into());
        app.set_usage_combined_total(unknown.into());
    }

    let history = core.usage(220);
    if let Ok(history) = &history {
        let mut months: BTreeMap<String, UsageTotals> = BTreeMap::new();
        let today = chrono::Utc::now().date_naive();
        for day in history {
            if day.day.year() == today.year() && day.day.month() == today.month() {
                continue;
            }
            let key = format!("{:04}-{:02}", day.day.year(), day.day.month());
            let entry = months.entry(key).or_default();
            entry.downloaded += day.totals.downloaded;
            entry.uploaded += day.totals.uploaded;
        }
        let max = months.values().map(|v| v.total()).max().unwrap_or(1).max(1) as f32;
        let rows = months
            .into_iter()
            .rev()
            .take(6)
            .map(|(month, totals)| {
                let label = chrono::NaiveDate::parse_from_str(&(month + "-01"), "%Y-%m-%d")
                    .map(|date| format_month_year(date, persian))
                    .unwrap_or_default();
                usage_bar(label, totals, max, persian)
            })
            .collect::<Vec<_>>();
        app.set_usage_history(ModelRc::new(VecModel::from(rows)));
    } else {
        app.set_usage_history(ModelRc::new(VecModel::from(Vec::<UsageBar>::new())));
    }
    daily.is_ok() && history.is_ok()
}

fn set_logs(app: &AppWindow, core: &Arc<DuneCore>, persian: bool) -> bool {
    let logs = core.recent_logs();
    let read = logs.is_ok();
    if let Ok(logs) = logs {
        app.set_connection_logs(ModelRc::new(VecModel::from(
            logs.into_iter()
                .enumerate()
                .map(|(index, log)| {
                    let seconds = log
                        .ended_at
                        .map(|end| (end - log.started_at).num_seconds())
                        .unwrap_or(0)
                        .max(0) as u64;
                    let detail = if log.successful {
                        format!(
                            "{} {}, {}",
                            format_minutes(seconds, persian),
                            localized(if persian { "دقیقه" } else { "min" }, persian),
                            format_gb(log.totals.total(), persian)
                        )
                    } else {
                        localized(
                            if persian {
                                "اتصال ناموفق"
                            } else {
                                "Connection failed"
                            },
                            persian,
                        )
                        .to_string()
                    };
                    LogRow {
                        id: index as i32,
                        location: log.server_name.into(),
                        detail: detail.into(),
                        successful: log.successful,
                    }
                })
                .collect::<Vec<_>>(),
        )))
    } else {
        app.set_connection_logs(ModelRc::new(VecModel::from(Vec::<LogRow>::new())));
    }
    read
}

pub fn account_status(
    account: &dune_api::Account,
    now: chrono::DateTime<chrono::Utc>,
) -> AccountStatus {
    if account.expires_at.is_some_and(|expiry| expiry <= now) {
        return AccountStatus::Expired;
    }
    let quota = account.quota_bytes.filter(|quota| *quota > 0);
    if quota.is_some() && account.cycle_usage.is_none() {
        return AccountStatus::Unknown;
    }
    if quota.is_some_and(|quota| account.cycle_total_bytes() >= quota) {
        return AccountStatus::Exhausted;
    }
    if account.expires_at.is_none() && quota.is_none() {
        return AccountStatus::Unlimited;
    }
    AccountStatus::Active
}

fn set_account(app: &AppWindow, account: &dune_api::Account, persian: bool) {
    app.set_profile_name(account.display_name.clone().into());
    app.set_profile_initial(
        account
            .display_name
            .chars()
            .next()
            .unwrap_or('D')
            .to_string()
            .into(),
    );
    app.set_plan_name(account.plan_name.clone().into());
    app.set_member_since(
        account
            .member_since
            .map(|value| format_month_year(value.with_timezone(&Local).date_naive(), persian))
            .unwrap_or_default()
            .into(),
    );

    let now = chrono::Utc::now();
    let status = account_status(account, now);
    app.set_account_status(status);
    app.set_account_status_label(
        match status {
            AccountStatus::Active => text(persian, "Active", "فعال"),
            AccountStatus::Unlimited => text(persian, "Unlimited", "نامحدود"),
            AccountStatus::Expired => text(persian, "Expired", "منقضی شده"),
            AccountStatus::Exhausted => text(persian, "Quota exhausted", "سهمیه تمام شده"),
            AccountStatus::Unknown => text(persian, "Unknown", "نامشخص"),
        }
        .into(),
    );

    let days_left = account.expires_at.map(|expiry| {
        let seconds = (expiry - now).num_seconds().max(0) as u64;
        localized(&seconds.div_ceil(86_400).to_string(), persian)
    });
    app.set_profile_days_left(
        days_left
            .clone()
            .unwrap_or_else(|| text(persian, "No expiry", "بدون انقضا"))
            .into(),
    );
    app.set_cycle_days_left(
        match status {
            AccountStatus::Expired => text(persian, "Expired", "منقضی شده"),
            _ if account.expires_at.is_none() => text(persian, "No expiry", "بدون انقضا"),
            _ => {
                let days = days_left.unwrap_or_else(|| localized("0", persian));
                if persian {
                    format!("{days} روز مانده")
                } else {
                    format!("{days} days left")
                }
            }
        }
        .into(),
    );

    let usage_known = account.cycle_usage.is_some();
    let directional = account.directional_cycle_usage();
    let direction_known = directional.is_some();
    let used = account.cycle_total_bytes();
    let quota = account.quota_bytes.unwrap_or(0);
    let unlimited = quota == 0;
    app.set_cycle_usage_known(usage_known);
    app.set_cycle_direction_known(direction_known);
    app.set_quota_unlimited(unlimited);
    app.set_profile_cycle_used(
        if usage_known {
            format_gb(used, persian)
        } else {
            text(persian, "Unknown", "نامشخص")
        }
        .into(),
    );
    app.set_cycle_total(
        if usage_known {
            format_gb(used, persian)
        } else {
            text(persian, "Unknown", "نامشخص")
        }
        .into(),
    );
    app.set_cycle_quota(
        if unlimited {
            text(persian, "Unlimited", "نامحدود")
        } else {
            format_gb(quota, persian)
        }
        .into(),
    );
    app.set_cycle_download(
        directional
            .map(|usage| format_gb(usage.downloaded, persian))
            .unwrap_or_else(|| text(persian, "Not reported", "گزارش نشده"))
            .into(),
    );
    app.set_cycle_upload(
        directional
            .map(|usage| format_gb(usage.uploaded, persian))
            .unwrap_or_else(|| text(persian, "Not reported", "گزارش نشده"))
            .into(),
    );
    app.set_cycle_download_fraction(if usage_known && !unlimited {
        directional.map_or(used, |usage| usage.downloaded) as f32 / quota as f32
    } else {
        0.0
    });
    app.set_cycle_upload_fraction(if direction_known && !unlimited {
        directional.unwrap_or_default().uploaded as f32 / quota as f32
    } else {
        0.0
    });
    app.set_profile_quota_left(
        if unlimited {
            text(persian, "Unlimited", "نامحدود")
        } else if !usage_known {
            text(persian, "Unknown", "نامشخص")
        } else {
            format_gb(quota.saturating_sub(used), persian)
        }
        .into(),
    );
    app.set_profile_quota_fraction(if usage_known && !unlimited {
        used as f32 / quota as f32
    } else {
        0.0
    });
}

fn usage_bar(label: String, totals: UsageTotals, max: f32, persian: bool) -> UsageBar {
    UsageBar {
        label: localized(&label, persian).into(),
        download_gb: totals.downloaded as f32 / 1_073_741_824.0,
        upload_gb: totals.uploaded as f32 / 1_073_741_824.0,
        total_label: format_gb(totals.total(), persian).into(),
        fraction: totals.total() as f32 / max,
    }
}
fn current_server<'a>(
    settings: &dune_domain::Settings,
    servers: &'a [ServerConfig],
    snapshot: &dune_domain::ConnectionSnapshot,
    health: &std::collections::HashMap<uuid::Uuid, dune_domain::ServerHealth>,
) -> Option<&'a ServerConfig> {
    snapshot
        .active_server_id
        .and_then(|id| servers.iter().find(|s| s.id == id))
        .or_else(|| best_server(settings, servers, health))
}
fn best_server<'a>(
    settings: &dune_domain::Settings,
    servers: &'a [ServerConfig],
    health: &std::collections::HashMap<uuid::Uuid, dune_domain::ServerHealth>,
) -> Option<&'a ServerConfig> {
    if settings.selection_mode == SelectionMode::Manual {
        return settings
            .selected_server
            .and_then(|id| servers.iter().find(|s| s.id == id));
    }
    servers
        .iter()
        .filter(|s| s.visibility == ServerVisibility::Public)
        .min_by_key(|s| health.get(&s.id).copied().unwrap_or_default().score())
}
pub fn set_sessions(
    app: &AppWindow,
    sessions: Vec<dune_api::Session>,
    shared: &SharedState,
    persian: bool,
) {
    shared.ids.lock().sessions = sessions.iter().map(|s| s.id.clone()).collect();
    app.set_session_count(sessions.len() as i32);
    app.set_sessions_known(true);
    app.set_session_count_label(localized(&sessions.len().to_string(), persian).into());
    app.set_sessions(ModelRc::new(VecModel::from(
        sessions
            .into_iter()
            .enumerate()
            .map(|(index, session)| SessionRow {
                id: index as i32,
                name: if persian {
                    match session.device_name.as_str() {
                        "Windows laptop" => "لپ‌تاپ ویندوز".into(),
                        "Android phone" => "گوشی اندروید".into(),
                        "Linux desktop" => "دسکتاپ لینوکس".into(),
                        _ => session.device_name.into(),
                    }
                } else {
                    session.device_name.into()
                },
                last_active: format_relative_time(session.last_active, persian).into(),
                is_current: session.current,
            })
            .collect::<Vec<_>>(),
    )));
}

pub fn set_subscription(app: &AppWindow, link: &str) {
    app.set_subscription_link(link.into());
    app.set_subscription_host(link.split('/').nth(2).unwrap_or("").into());
    let masked = link
        .rsplit_once('/')
        .map(|(prefix, _)| format!("{prefix}/••••••••"))
        .unwrap_or_else(|| "••••••••".into());
    app.set_masked_subscription_link(masked.into());
}

fn format_relative_time(value: chrono::DateTime<chrono::Utc>, persian: bool) -> String {
    let seconds = (chrono::Utc::now() - value).num_seconds().max(0);
    let hours = seconds / 3600;
    if hours >= 48 {
        let days = localized(&(hours / 24).to_string(), persian);
        if persian {
            format!("{days} روز پیش")
        } else {
            format!("{days} days ago")
        }
    } else if hours >= 1 {
        let hours = localized(&hours.to_string(), persian);
        if persian {
            format!("{hours} ساعت پیش")
        } else {
            format!("{hours} hours ago")
        }
    } else if persian {
        "اکنون".into()
    } else {
        "now".into()
    }
}

fn format_weekday(value: chrono::NaiveDate, persian: bool) -> String {
    const EN: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const FA: [&str; 7] = [
        "یکشنبه",
        "دوشنبه",
        "سه‌شنبه",
        "چهارشنبه",
        "پنجشنبه",
        "جمعه",
        "شنبه",
    ];
    let index = value.weekday().num_days_from_sunday() as usize;
    if persian {
        FA[index].into()
    } else {
        EN[index].into()
    }
}

fn format_month_year(value: chrono::NaiveDate, persian: bool) -> String {
    const EN: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    const FA: [&str; 12] = [
        "ژانویه",
        "فوریه",
        "مارس",
        "آوریل",
        "مه",
        "ژوئن",
        "ژوئیه",
        "اوت",
        "سپتامبر",
        "اکتبر",
        "نوامبر",
        "دسامبر",
    ];
    let month = value.month0() as usize;
    let year = localized(&value.year().to_string(), persian);
    format!("{} {year}", if persian { FA[month] } else { EN[month] })
}

fn preset_labels(index: usize, _persian: bool) -> (&'static str, &'static str) {
    [
        ("Messaging via VPN", "پیام‌رسان‌ها با VPN"),
        ("Streaming via VPN", "استریم با VPN"),
        ("Local sites direct", "سایت‌های داخلی مستقیم"),
        ("Games direct", "بازی‌ها مستقیم"),
    ][index]
}
pub fn text(persian: bool, english: &'static str, persian_text: &'static str) -> String {
    if persian {
        persian_text.into()
    } else {
        english.into()
    }
}

fn format_ping(ping: Option<u32>, persian: bool) -> String {
    ping.map(|value| localized(&format!("{value} ms"), persian))
        .unwrap_or_else(|| text(persian, "Not measured", "اندازه‌گیری نشده"))
}

pub fn format_gb(bytes: u64, persian: bool) -> String {
    let value = bytes as f64 / 1_073_741_824.0;
    let precision = if value < 10.0 { 2 } else { 1 };
    localized(&format!("{value:.precision$} GB"), persian)
}
pub fn format_speed(bytes: u64, persian: bool) -> String {
    localized(&format!("{:.1}", bytes as f64 / 1_048_576.0), persian)
}
pub fn localized(value: &str, persian: bool) -> String {
    if !persian {
        return value.into();
    }
    value
        .chars()
        .map(|c| match c {
            '0' => '۰',
            '1' => '۱',
            '2' => '۲',
            '3' => '۳',
            '4' => '۴',
            '5' => '۵',
            '6' => '۶',
            '7' => '۷',
            '8' => '۸',
            '9' => '۹',
            _ => c,
        })
        .collect()
}
fn format_clock(seconds: u64, persian: bool) -> String {
    localized(&format!("{:02}:{:02}", seconds / 60, seconds % 60), persian)
}
fn format_duration(seconds: u64, persian: bool) -> String {
    localized(
        &format!(
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        ),
        persian,
    )
}
fn format_minutes(seconds: u64, persian: bool) -> String {
    localized(&(seconds / 60).to_string(), persian)
}
pub fn protocol(value: &str) -> Protocol {
    match value {
        "VLESS" => Protocol::Vless,
        "VMess" => Protocol::Vmess,
        "Trojan" => Protocol::Trojan,
        "Shadowsocks" => Protocol::Shadowsocks,
        "Hysteria" => Protocol::Hysteria,
        "Hysteria2" => Protocol::Hysteria2,
        "TUIC" => Protocol::Tuic,
        "WireGuard" => Protocol::Wireguard,
        "AnyTLS" => Protocol::AnyTls,
        "SSH" => Protocol::Ssh,
        "ShadowTLS" => Protocol::ShadowTls,
        _ => Protocol::Auto,
    }
}
pub fn phase_ready_if_guest(app: &AppWindow, core: &Arc<DuneCore>) {
    app.set_phase(if core.settings().guest {
        AppPhase::Ready
    } else {
        AppPhase::Login
    });
}
pub fn set_system_nav_inset(app: &AppWindow) {
    #[cfg(target_os = "android")]
    {
        app.set_system_nav_bottom_inset(crate::system_nav_inset_bottom_dp() as f32);
        app.set_system_nav_top_inset(crate::system_nav_inset_top_dp() as f32);
    }
}

pub fn set_system_dark(app: &AppWindow) {
    #[cfg(not(target_os = "android"))]
    {
        app.set_system_dark(dark_light::detect().is_ok_and(|mode| mode == dark_light::Mode::Dark));
    }
    #[cfg(target_os = "android")]
    {
        let (dark, reduced) = crate::android_ui_preferences();
        app.set_system_dark(dark);
        app.set_reduced_motion(reduced);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> dune_api::Account {
        dune_api::Account {
            id: "account".into(),
            display_name: "User".into(),
            plan_name: "Plan".into(),
            member_since: None,
            expires_at: None,
            quota_bytes: None,
            cycle_usage: Some(UsageTotals::default()),
        }
    }

    #[test]
    fn connection_states_are_not_collapsed() {
        assert_eq!(
            ui_connection_state(ConnectionState::Reconnecting),
            UiConnectionState::Reconnecting
        );
        assert_eq!(
            ui_connection_state(ConnectionState::SwitchingServer),
            UiConnectionState::Switching
        );
        assert_eq!(
            ui_connection_state(ConnectionState::Disconnecting),
            UiConnectionState::Disconnecting
        );
        assert_eq!(
            ui_connection_state(ConnectionState::Preparing),
            UiConnectionState::Preparing
        );
    }

    #[test]
    fn account_status_distinguishes_unlimited_expired_exhausted_and_unknown() {
        let now = chrono::Utc::now();
        let mut value = account();
        assert_eq!(account_status(&value, now), AccountStatus::Unlimited);

        value.expires_at = Some(now - chrono::Duration::seconds(1));
        assert_eq!(account_status(&value, now), AccountStatus::Expired);

        value.expires_at = Some(now + chrono::Duration::days(2));
        value.quota_bytes = Some(100);
        value.cycle_usage = Some(UsageTotals {
            downloaded: 60,
            uploaded: 40,
        });
        assert_eq!(account_status(&value, now), AccountStatus::Exhausted);

        value.cycle_usage = None;
        assert_eq!(account_status(&value, now), AccountStatus::Unknown);

        value.cycle_usage = Some(UsageTotals {
            downloaded: 10,
            uploaded: 20,
        });
        assert_eq!(account_status(&value, now), AccountStatus::Active);
    }

    #[test]
    fn zero_quota_is_unlimited_and_persian_digits_cover_every_ascii_digit() {
        let mut value = account();
        value.quota_bytes = Some(0);
        value.cycle_usage = None;
        assert_eq!(
            account_status(&value, chrono::Utc::now()),
            AccountStatus::Unlimited
        );
        assert_eq!(localized("0123456789", true), "۰۱۲۳۴۵۶۷۸۹");
        assert_eq!(localized("0123456789", false), "0123456789");
    }

    #[test]
    fn unknown_latency_is_not_presented_as_zero_ping() {
        assert_eq!(format_ping(None, false), "Not measured");
        assert_eq!(format_ping(Some(42), true), "۴۲ ms");
    }
}
