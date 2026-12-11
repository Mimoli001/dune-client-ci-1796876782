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
use dune_xray::{ProxyEngine, ProxySession};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const THROUGHPUT_SERVERS: usize = 5;
const THROUGHPUT_BYTES: usize = 10 * 1024 * 1024;

/// Real download throughput (MB/s) through the session SOCKS chain:
/// 10 MiB from the Cloudflare speed endpoint, timed end to end.
async fn throughput_mbps(socks_address: &str) -> Result<f64, Box<dyn std::error::Error>> {
    let proxy = reqwest::Proxy::all(format!("socks5h://{socks_address}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .no_proxy()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(90))
        .build()?;
    let started = Instant::now();
    let response = client
        .get(format!(
            "https://speed.cloudflare.com/__down?bytes={THROUGHPUT_BYTES}"
        ))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("speed endpoint returned HTTP {}", response.status()).into());
    }
    let body = response.bytes().await?;
    if body.len() < THROUGHPUT_BYTES / 2 {
        return Err(format!("short download: {} bytes", body.len()).into());
    }
    Ok(body.len() as f64 / started.elapsed().as_secs_f64() / 1_000_000.0)
}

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
    let mut successes: Vec<(usize, u32)> = Vec::new();

    for (index, server) in snapshot.servers.iter().enumerate() {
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
                        successes.push((index, latency));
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

    // Real throughput on the fastest live servers (report only; latency
    // coverage above remains the pass/fail criterion).
    successes.sort_by_key(|&(_, latency)| latency);
    println!("\nthroughput (10 MiB download through SOCKS):");
    let mut measured = 0usize;
    for &(index, latency) in successes.iter().take(THROUGHPUT_SERVERS) {
        let server = &snapshot.servers[index];
        let tag = server.metadata.get("tag").map(String::as_str).unwrap_or("?");
        print!(
            "{} {} {tag} ({latency} ms): ",
            server.country_code,
            server.protocol.display_name()
        );
        match engine.start(server, &[], true, true).await {
            Ok(mut session) => {
                let socks_address = session.socks_address();
                let result = throughput_mbps(&socks_address).await;
                let _ = session.stop().await;
                match result {
                    Ok(mbps) => {
                        measured += 1;
                        println!("{mbps:.2} MB/s");
                    }
                    Err(error) => println!("throughput failed: {error}"),
                }
            }
            Err(error) => println!("engine rejected configuration: {error}"),
        }
    }
    if measured == 0 {
        println!("throughput: no successful download measurement");
    }
    if failures > 0 {
        std::process::exit(1);
    }
    Ok(())
}
