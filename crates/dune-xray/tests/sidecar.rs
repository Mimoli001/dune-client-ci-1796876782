use dune_config::server_from_payload;
use dune_domain::{ServerSource, ServerVisibility};
use dune_xray::{ProxyEngine, XrayEngine};

#[tokio::test]
async fn starts_real_sidecar_and_reads_stats() {
    let Ok(path) = std::env::var("DUNE_XRAY_PATH") else {
        return;
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = server_from_payload(
        &format!("socks://127.0.0.1:{port}#Local test"),
        ServerVisibility::Public,
        ServerSource::LocalFixture,
    )
    .unwrap();
    let mut session = XrayEngine::new(path)
        .start(&server, &[], true, true)
        .await
        .unwrap();
    let stats = session.traffic().await.unwrap();
    assert_eq!(stats.download_bytes, 0);
    session.stop().await.unwrap();
}
