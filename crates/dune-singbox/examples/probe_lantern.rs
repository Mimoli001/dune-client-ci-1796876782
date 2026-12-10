//! Real-provider Lantern coverage probe.
//!
//! Fetches the live catalog, structurally builds a sing-box config for
//! *every* server, then live-probes *every* server through the pinned
//! sing-box sidecar (`DUNE_SINGBOX_PATH`). Results are summarised per
//! protocol family so each distinct family in the real catalog is proven
//! to connect, not just the first few entries. Prints only country,
//! protocol, tag and latency — never identity values or credentials.
//! Exits non-zero if any server fails to build or connect.

use dune_api::{LanternPublicProvider, PublicConfigProvider};
use dune_singbox::{build_singbox_config, SingBoxEngine};
use dune_xray::ProxyEngine;
use std::collections::BTreeMap;

#[derive(Default)]
struct Family {
    total: usize,
    build_ok: usize,
    live_ok: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = LanternPublicProvider::production()?;
    let snapshot = provider.fetch(None).await?;
    let engine = SingBoxEngine::from_environment();

    println!("lantern catalog: {} servers", snapshot.servers.len());
    let mut families: BTreeMap<String, Family> = BTreeMap::new();
    let mut failures = 0usize;

    for server in &snapshot.servers {
        let family_name = server.protocol.display_name().to_owned();
        let entry = families.entry(family_name.clone()).or_default();
        entry.total += 1;
        let tag = server
            .metadata
            .get("tag")
            .map(String::as_str)
            .unwrap_or("?");
        print!("{} {family_name} {tag}: ", server.country_code);

        // Structural validation for every catalog entry (not a sample).
        match build_singbox_config(server, &[], true, true, 18080, 19090) {
            Ok(_) => entry.build_ok += 1,
            Err(error) => {
                failures += 1;
                println!("build failed: {error}");
                continue;
            }
        }

        // Live validation through the real pinned engine for every server.
        match engine.start(server, &[], true, true).await {
            Ok(mut session) => {
                let result = session.probe().await;
                let _ = session.stop().await;
                match result {
                    Ok(latency) => {
                        entry.live_ok += 1;
                        println!("{latency} ms");
                    }
                    Err(error) => {
                        failures += 1;
                        println!("probe failed: {error}");
                    }
                }
            }
            Err(error) => {
                failures += 1;
                println!("engine rejected configuration: {error}");
            }
        }
    }

    // Distinct protocol families actually present in the real catalog.
    println!("\nprotocol coverage:");
    println!("protocol\tservers\tbuild_ok\tlive_ok");
    for (name, family) in &families {
        println!(
            "{name}\t{}\t{}\t{}",
            family.total, family.build_ok, family.live_ok
        );
    }
    println!(
        "\nfamilies: {}, servers: {}, failures: {}",
        families.len(),
        snapshot.servers.len(),
        failures
    );
    if failures > 0 {
        std::process::exit(1);
    }
    Ok(())
}
