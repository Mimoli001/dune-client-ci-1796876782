//! Real-provider JumpJump performance probe.
//!
//! Fetches the live catalog through the reverse-engineered guest API,
//! live-probes *every* server through the real Xray/sing-box sidecars
//! (latency measured by an actual HTTP request through the SOCKS chain),
//! then measures real download throughput (10 MiB from the Cloudflare
//! speed endpoint through the SOCKS chain) on the first servers that
//! connect. Prints only country, protocol, core, latency and MB/s —
//! never identity values or credentials. Exits non-zero if no server
//! connects at all.

use dune_api::{JumpJumpPublicProvider, PublicConfigProvider};
use dune_jumpjump::JumpJumpEngine;
use dune_xray::{ProxyEngine, ProxySession};
use std::time::{Duration, Instant};

const THROUGHPUT_SERVERS: usize = 8;
const THROUGHPUT_BYTES: usize = 10 * 1024 * 1024;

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
    let seconds = started.elapsed().as_secs_f64();
    if body.len() < THROUGHPUT_BYTES / 2 {
        return Err(format!("short download: {} bytes", body.len()).into());
    }
    Ok(body.len() as f64 / seconds / 1_000_000.0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = JumpJumpPublicProvider::production()?;
    let snapshot = provider.fetch(None).await?;
    let engine = JumpJumpEngine::from_environment();

    println!("jumpjump catalog: {} servers", snapshot.servers.len());
    let mut live_ok = 0usize;
    let mut failures = 0usize;
    let mut throughput_tested = 0usize;
    let mut latencies: Vec<u32> = Vec::new();
    let mut throughputs: Vec<f64> = Vec::new();

    for server in &snapshot.servers {
        let label = format!(
            "{} {} {:?}/{:?}",
            server.country_code,
            server.protocol.display_name(),
            server.engine,
            server
                .metadata
                .get("core_type")
                .map(String::as_str)
                .unwrap_or("?")
        );
        print!("{label}: ");
        match engine.start(server, &[], true, true).await {
            Ok(mut session) => {
                let socks_address = session.socks_address();
                match session.probe().await {
                    Ok(latency) => {
                        live_ok += 1;
                        latencies.push(latency);
                        print!("{latency} ms");
                        if throughput_tested < THROUGHPUT_SERVERS {
                            throughput_tested += 1;
                            match throughput_mbps(&socks_address).await {
                                Ok(mbps) => {
                                    throughputs.push(mbps);
                                    print!(", {mbps:.2} MB/s");
                                }
                                Err(error) => print!(", throughput failed: {error}"),
                            }
                        }
                        println!();
                    }
                    Err(error) => {
                        failures += 1;
                        println!("probe failed: {error}");
                    }
                }
                let _ = session.stop().await;
            }
            Err(error) => {
                failures += 1;
                println!("engine rejected configuration: {error}");
            }
        }
    }

    latencies.sort_unstable();
    let median = latencies.get(latencies.len() / 2).copied();
    println!(
        "\nservers: {}, live: {}, failures: {}",
        snapshot.servers.len(),
        live_ok,
        failures
    );
    if let Some(median) = median {
        println!(
            "latency ms: min={} median={} max={}",
            latencies.first().copied().unwrap_or_default(),
            median,
            latencies.last().copied().unwrap_or_default()
        );
    }
    if throughputs.is_empty() {
        println!("throughput: no successful download measurement");
    } else {
        let best = throughputs.iter().copied().fold(0.0f64, f64::max);
        let avg = throughputs.iter().sum::<f64>() / throughputs.len() as f64;
        println!(
            "throughput MB/s ({} servers, 10 MiB each): avg={avg:.2} best={best:.2}",
            throughputs.len()
        );
    }
    if live_ok == 0 {
        std::process::exit(1);
    }
    Ok(())
}
