use dune_domain::{EngineKind, Protocol, ServerConfig, ServerSource, ServerVisibility};
use dune_masterdnsvpn::MasterDnsVpnEngine;
use dune_xray::ProxyEngine;
use std::collections::BTreeMap;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let payload = std::env::var("DUNE_MASTERDNSVPN_PROFILE")?;
    let probe_url = std::env::var("DUNE_MASTERDNSVPN_PROBE_URL")?;
    let server = ServerConfig {
        id: uuid::Uuid::new_v4(),
        name: "MasterDnsVPN integration".into(),
        country_code: "US".into(),
        city_en: "New York".into(),
        city_fa: "نیویورک".into(),
        protocol: Protocol::MasterDnsVpn,
        engine: EngineKind::MasterDnsVpn,
        visibility: ServerVisibility::Private,
        source: ServerSource::PrivateBackend,
        payload,
        metadata: BTreeMap::new(),
    };
    let engine = MasterDnsVpnEngine::from_environment().with_probe_url(probe_url);
    let mut session = engine.start(&server, &[], true, true).await?;
    let latency = session.probe().await;
    let _ = session.stop().await;
    println!("MasterDnsVPN probe: {} ms", latency?);
    Ok(())
}
