use dune_api::{JumpJumpPublicProvider, PublicConfigProvider};
use dune_jumpjump::JumpJumpEngine;
use dune_xray::ProxyEngine;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = JumpJumpPublicProvider::production()?;
    let snapshot = provider.fetch(None).await?;
    let selected = std::env::var("JUMPJUMP_SERVER_ID").ok();
    let server = snapshot
        .servers
        .iter()
        .find(|server| {
            selected
                .as_ref()
                .is_none_or(|id| &server.id.to_string() == id)
        })
        .or_else(|| snapshot.servers.first())
        .ok_or("no JumpJump server available")?;
    let engine = JumpJumpEngine::from_environment();
    let mut session = engine.start(server, &[], true, true).await?;
    let result = session.probe().await;
    let traffic = session.traffic().await;
    let _ = session.stop().await;
    println!("{}: {} ms", server.name, result?);
    println!("traffic counters available: {:?}", traffic.is_ok());
    Ok(())
}
