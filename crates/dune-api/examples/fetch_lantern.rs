use dune_api::{LanternPublicProvider, PublicConfigProvider};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = LanternPublicProvider::production()?;
    let snapshot = provider.fetch(None).await?;
    println!(
        "Fetched {} supported public configurations",
        snapshot.servers.len()
    );
    for server in snapshot.servers.iter().take(20) {
        println!(
            "{} {} {}",
            server.country_code,
            server.protocol.display_name(),
            server.city_en
        );
    }
    Ok(())
}
