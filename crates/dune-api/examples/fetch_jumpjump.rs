use dune_api::{JumpJumpPublicProvider, PublicConfigProvider};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = JumpJumpPublicProvider::production()?;
    let snapshot = provider.fetch(None).await?;
    println!(
        "Fetched {} JumpJump configurations from {}",
        snapshot.servers.len(),
        snapshot.source_url
    );
    Ok(())
}
