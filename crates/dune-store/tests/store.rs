use chrono::{NaiveDate, Utc};
use dune_domain::{
    ConnectionLog, EngineKind, Protocol, ServerConfig, ServerSource, ServerVisibility, Settings,
    UsageTotals,
};
use dune_store::Store;

#[test]
fn settings_and_usage_survive_reopening() {
    let store = Store::in_memory().unwrap();
    let settings = Settings {
        rotation_minutes: 30,
        ..Settings::default()
    };
    store.save_settings(&settings).unwrap();
    assert_eq!(store.load_settings().unwrap().rotation_minutes, 30);

    let day = NaiveDate::from_ymd_opt(2026, 12, 3).unwrap();
    store.add_usage(day, 100, 20).unwrap();
    store.add_usage(day, 50, 10).unwrap();
    let usage = store.usage_since(day).unwrap();
    assert_eq!(usage[0].totals.total(), 180);
}

#[test]
fn connection_log_is_upserted() {
    let store = Store::in_memory().unwrap();
    let mut log = ConnectionLog {
        id: uuid::Uuid::new_v4(),
        server_id: None,
        server_name: "Public".into(),
        started_at: Utc::now(),
        ended_at: None,
        successful: false,
        totals: UsageTotals::default(),
    };
    store.append_log(&log).unwrap();
    log.successful = true;
    log.totals.downloaded = 1024;
    store.append_log(&log).unwrap();
    assert_eq!(store.recent_logs(6).unwrap()[0].totals.downloaded, 1024);
}

fn server(name: &str) -> ServerConfig {
    ServerConfig {
        id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, name.as_bytes()),
        name: name.into(),
        country_code: "US".into(),
        city_en: "New York".into(),
        city_fa: "نیویورک".into(),
        protocol: Protocol::Vless,
        engine: EngineKind::Xray,
        visibility: ServerVisibility::Public,
        source: ServerSource::LocalFixture,
        payload: "vless://redacted@example.com:443".into(),
        metadata: Default::default(),
    }
}

#[test]
fn catalog_and_etag_roll_back_together_on_write_failure() {
    let store = Store::in_memory().unwrap();
    store
        .replace_public_catalog(&[server("original")], Some("old-etag"))
        .unwrap();
    // Duplicate primary keys force a failure after DELETE and the first INSERT.
    let replacement = [server("replacement"), server("replacement")];
    assert!(store
        .replace_public_catalog(&replacement, Some("new-etag"))
        .is_err());
    assert_eq!(store.servers().unwrap()[0].name, "original");
    assert_eq!(
        store.public_config_etag().unwrap().as_deref(),
        Some("old-etag")
    );
}

#[cfg(unix)]
#[test]
fn database_and_parent_permissions_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!("dune-store-test-{}", uuid::Uuid::new_v4()));
    let path = root.join("nested").join("dune.sqlite3");
    let store = Store::open(&path).unwrap();
    store.save_settings(&Settings::default()).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn server_debug_does_not_expose_payload_or_metadata_secrets() {
    let mut server = server("secret-debug");
    server.payload = "vless://very-secret-uuid@example.com:443".into();
    server
        .metadata
        .insert("key".into(), "very-secret-key".into());
    let debug = format!("{server:?}");
    assert!(!debug.contains("very-secret-uuid"));
    assert!(!debug.contains("very-secret-key"));
    assert!(debug.contains("redacted"));
}
