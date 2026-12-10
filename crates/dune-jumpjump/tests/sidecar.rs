use dune_domain::{DuneError, ServerSource, ServerVisibility};
use dune_jumpjump::{BundleMetadata, CoreType, JumpJumpBundle, ProxyNodeChannel, JUMPJUMP_SCHEMA};
use dune_xray::ProxyEngine;
use serde_json::{json, Value};
use std::{collections::BTreeMap, io::Write, path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
};

fn environment(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_file())
}

fn direct_bundle(core_type: CoreType, origin_port: u16) -> JumpJumpBundle {
    let (tcp, udp) = match core_type {
        CoreType::Singbox => (
            json!({"tag":"tcp","type":"direct"}),
            json!({"tag":"udp","type":"direct"}),
        ),
        CoreType::Xray => (
            json!({"tag":"tcp","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}),
            json!({"tag":"udp","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}),
        ),
    };
    let core = match core_type {
        CoreType::Singbox => json!({
            "log":{"level":"debug"},
            "inbounds":[],
            "outbounds":[tcp,udp],
            "route":{"rules":[],"final":"old"}
        }),
        CoreType::Xray => json!({
            "log":{"loglevel":"debug"},
            "inbounds":[],
            "outbounds":[tcp,udp],
            "routing":{"rules":[]}
        }),
    };
    let channel = ProxyNodeChannel {
        node_id: "local-test".into(),
        node_attrs: None,
        measure_url: None,
        server_id: None,
        server_address: "127.0.0.1".into(),
        server_name: Some("local-test".into()),
        line_purpose: None,
        tcp_outbound_tag: "tcp".into(),
        udp_outbound_tag: "udp".into(),
        probe_urls: None,
        extra: BTreeMap::new(),
    };
    let channels = serde_json::to_string(&json!([channel])).unwrap();
    JumpJumpBundle {
        schema: JUMPJUMP_SCHEMA.into(),
        name: "local-test".into(),
        node_id: "local-test".into(),
        core_type,
        core_config: core.to_string(),
        core_runtime_env_vars: BTreeMap::from([
            ("XVPN_PROXY_NODE_CHANNELS".into(), channels),
            ("XVPN_INBOUNDS_SOCKS_PORT".into(), "1080".into()),
        ]),
        channel,
        socks_port: 1080,
        provider_anchored_tls: false,
        metadata: BundleMetadata {
            address: "127.0.0.1".into(),
            port: origin_port,
            protocol: "direct".into(),
            channel_index: 0,
            extra: BTreeMap::new(),
        },
        extra: BTreeMap::new(),
    }
}

async fn origin() -> (u16, UdpSocket, tokio::task::JoinHandle<()>) {
    let http = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = http.local_addr().unwrap().port();
    let udp = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0_u8; 2048];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, udp, task)
}

async fn udp_echo(socket: UdpSocket) {
    let mut buffer = [0_u8; 2048];
    loop {
        let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
            break;
        };
        let _ = socket.send_to(&buffer[..size], peer).await;
    }
}

fn engine(core_type: CoreType, port: u16) -> Option<JumpJumpEngine> {
    let xray = environment("DUNE_JUMPJUMP_XRAY_PATH")?;
    let singbox = environment("DUNE_JUMPJUMP_SINGBOX_PATH")?;
    let _ = core_type;
    let mut engine = JumpJumpEngine::new(xray, singbox)
        .with_probe_url(format!("http://127.0.0.1:{port}/generate_204"));
    if let Some(naive) = environment("DUNE_JUMPJUMP_NAIVE_SINGBOX_PATH") {
        engine = engine.with_naive_singbox(naive);
    }
    Some(engine)
}

use dune_jumpjump::JumpJumpEngine;

async fn socks5_udp_probe(address: &str, origin_port: u16) -> Result<(), DuneError> {
    let mut stream = TcpStream::connect(address).await.map_err(io)?;
    stream.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut response = [0_u8; 2];
    stream.read_exact(&mut response).await.map_err(io)?;
    if response != [5, 0] {
        return Err(DuneError::Engine(
            "SOCKS5 authentication negotiation failed".into(),
        ));
    }
    stream
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(io)?;
    let mut head = [0_u8; 4];
    stream.read_exact(&mut head).await.map_err(io)?;
    if head[0] != 5 || head[1] != 0 || head[3] != 1 {
        return Err(DuneError::Engine("SOCKS5 UDP ASSOCIATE failed".into()));
    }
    let mut ip = [0_u8; 4];
    let mut port = [0_u8; 2];
    stream.read_exact(&mut ip).await.map_err(io)?;
    stream.read_exact(&mut port).await.map_err(io)?;
    let relay = UdpSocket::bind(("127.0.0.1", 0)).await.map_err(io)?;
    let payload = b"jumpjump-udp-test";
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&origin_port.to_be_bytes());
    packet.extend_from_slice(payload);
    relay
        .send_to(
            &packet,
            (std::net::Ipv4Addr::LOCALHOST, u16::from_be_bytes(port)),
        )
        .await
        .map_err(io)?;
    let mut response = [0_u8; 512];
    let (size, _) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut response))
        .await
        .map_err(|_| DuneError::Engine("SOCKS5 UDP response timed out".into()))?
        .map_err(io)?;
    if size < 10
        || !response
            .windows(payload.len())
            .any(|window| window == payload)
    {
        return Err(DuneError::Engine(
            "SOCKS5 UDP response did not contain the echo payload".into(),
        ));
    }
    Ok(())
}

fn io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

async fn exercise(core_type: CoreType) -> Result<(), DuneError> {
    let (port, udp, http_task) = origin().await;
    let udp_port = udp.local_addr().map_err(io)?.port();
    let udp_task = tokio::spawn(udp_echo(udp));
    let Some(engine) = engine(core_type, port) else {
        eprintln!("sidecar paths are not set; skipping {core_type} integration");
        http_task.abort();
        udp_task.abort();
        return Ok(());
    };
    let bundle = direct_bundle(core_type, port);
    engine.validate_config(&bundle).await?;
    let server = bundle.to_server_config(
        "local",
        ServerVisibility::Private,
        ServerSource::LocalFixture,
    )?;
    let mut session = engine.start(&server, &[], true, true).await?;
    session.probe().await?;
    socks5_udp_probe(&session.socks_address(), udp_port).await?;
    let sample = session.traffic().await?;
    assert!(sample.upload_bytes > 0 || sample.download_bytes > 0);
    session.stop().await?;
    session.stop().await?;
    http_task.abort();
    udp_task.abort();
    Ok(())
}

#[tokio::test]
async fn xray_real_tcp_udp_stats_and_stop() {
    exercise(CoreType::Xray).await.unwrap();
}

#[tokio::test]
async fn singbox_real_tcp_udp_stats_and_stop() {
    exercise(CoreType::Singbox).await.unwrap();
}

fn extended_bundle(kind: &str) -> JumpJumpBundle {
    let port = 443;
    let outbound = match kind {
        "trusttunnel" => {
            json!({"tag":"tcp","type":"trusttunnel","server":"example.com","server_port":port,"username":"test","password":"test","tls":{"enabled":true,"server_name":"example.com"}})
        }
        "mieru" => {
            json!({"tag":"tcp","type":"mieru","server":"example.com","server_port":port,"portBindings":[{"protocol":"TCP","port":port}],"username":"test","password":"test","multiplexing":"MULTIPLEXING_LOW","handshake_mode":"HANDSHAKE_STANDARD"})
        }
        "anytls" => {
            json!({"tag":"tcp","type":"anytls","server":"example.com","server_port":port,"password":"test","tls":{"enabled":true,"server_name":"example.com"}})
        }
        "naive" => {
            json!({"tag":"tcp","type":"naive","server":"example.com","server_port":port,"username":"test","password":"test","tls":{"enabled":true,"server_name":"example.com","certificate":include_str!("fixtures/cert.pem")}})
        }
        _ => panic!("unknown protocol fixture"),
    };
    let mut bundle = direct_bundle(CoreType::Singbox, port);
    let udp = json!({"tag":"udp","type":"direct"});
    bundle.core_config =
        json!({"inbounds":[],"outbounds":[outbound,udp],"route":{"final":"tcp"}}).to_string();
    bundle.metadata.address = "example.com".into();
    bundle.metadata.port = port;
    bundle.metadata.protocol = kind.into();
    bundle
}

#[tokio::test]
async fn extended_protocol_configs_pass_real_preflight() {
    let (Some(xray), Some(singbox)) = (
        environment("DUNE_JUMPJUMP_XRAY_PATH"),
        environment("DUNE_JUMPJUMP_EXTENDED_SINGBOX_PATH"),
    ) else {
        eprintln!("extended JumpJump core is not set; skipping extended protocol preflight");
        return;
    };
    let engine = JumpJumpEngine::new(xray, singbox);
    for kind in ["trusttunnel", "mieru", "anytls", "naive"] {
        engine
            .validate_config(&extended_bundle(kind))
            .await
            .unwrap();
    }
}

fn protocol_outbound(kind: &str, tag: &str, port: u16) -> Value {
    match kind {
        "trusttunnel" => {
            json!({"tag":tag,"type":"trusttunnel","server":"127.0.0.1","server_port":port,"username":"u","password":"p","tls":{"enabled":true,"server_name":"localhost","insecure":true}})
        }
        "anytls" => {
            json!({"tag":tag,"type":"anytls","server":"127.0.0.1","server_port":port,"password":"p","tls":{"enabled":true,"server_name":"localhost","insecure":true}})
        }
        "mieru" => {
            json!({"tag":tag,"type":"mieru","server":"127.0.0.1","server_port":port,"portBindings":[{"protocol":"TCP","port":port}],"username":"u","password":"p","multiplexing":"MULTIPLEXING_LOW","handshake_mode":"HANDSHAKE_STANDARD"})
        }
        "naive" => {
            json!({"tag":tag,"type":"naive","server":"127.0.0.1","server_port":port,"username":"u","password":"p","tls":{"enabled":true,"server_name":"localhost","certificate":include_str!("fixtures/cert.pem")}})
        }
        _ => panic!("unknown live protocol"),
    }
}

fn protocol_pair(kind: &str, port: u16) -> (Value, JumpJumpBundle) {
    let certificate = format!("{}/tests/fixtures/cert.pem", env!("CARGO_MANIFEST_DIR"));
    let key = format!("{}/tests/fixtures/key.pem", env!("CARGO_MANIFEST_DIR"));
    let tls = json!({"enabled":true,"certificate_path":certificate,"key_path":key});
    let inbound = match kind {
        "trusttunnel" => {
            json!({"type":"trusttunnel","tag":"server","listen":"127.0.0.1","listen_port":port,"users":[{"username":"u","password":"p"}],"tls":tls})
        }
        "anytls" => {
            json!({"type":"anytls","tag":"server","listen":"127.0.0.1","listen_port":port,"users":[{"name":"u","password":"p"}],"tls":tls})
        }
        "mieru" => {
            json!({"type":"mieru","tag":"server","listen":"127.0.0.1","listen_port":port,"portBindings":[{"protocol":"TCP","port":port}],"users":[{"username":"u","password":"p"}]})
        }
        "naive" => {
            json!({"type":"naive","tag":"server","listen":"127.0.0.1","listen_port":port,"users":[{"username":"u","password":"p"}],"tls":tls})
        }
        _ => panic!("unknown live protocol"),
    };
    let server = json!({
        "log":{"level":"error"},
        "inbounds":[inbound],
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"final":"direct"}
    });
    let mut bundle = direct_bundle(CoreType::Singbox, port);
    bundle.core_config = json!({
        "inbounds":[],
        "outbounds":[protocol_outbound(kind,"tcp",port),protocol_outbound(kind,"udp",port)],
        "route":{"final":"tcp"}
    })
    .to_string();
    bundle.metadata.address = "127.0.0.1".into();
    bundle.metadata.port = port;
    bundle.metadata.protocol = kind.into();
    (server, bundle)
}

async fn exercise_live_protocol(kind: &str) -> Result<(), DuneError> {
    exercise_live_protocol_mode(kind, false).await
}

async fn exercise_live_protocol_mode(kind: &str, udp_only: bool) -> Result<(), DuneError> {
    let Some(xray) = environment("DUNE_JUMPJUMP_XRAY_PATH") else {
        return Ok(());
    };
    let Some(singbox) = (if kind == "naive" {
        environment("DUNE_JUMPJUMP_NAIVE_SINGBOX_PATH")
    } else {
        environment("DUNE_JUMPJUMP_EXTENDED_SINGBOX_PATH")
    }) else {
        eprintln!("extended JumpJump core is not set; skipping {kind} live integration");
        return Ok(());
    };
    let reservation = TcpListener::bind(("127.0.0.1", 0)).await.map_err(io)?;
    let port = reservation.local_addr().map_err(io)?.port();
    drop(reservation);
    let (origin_port, udp, http_task) = origin().await;
    let udp_port = udp.local_addr().map_err(io)?.port();
    let udp_task = tokio::spawn(udp_echo(udp));
    let (server_config, mut bundle) = protocol_pair(kind, port);
    if udp_only {
        // A broken TCP leg makes this test fail if UDP is accidentally sent to
        // tcpOutboundTag instead of the channel's distinct udpOutboundTag.
        let mut core = bundle.core()?;
        core["outbounds"][0]["password"] = json!("deliberately-wrong");
        bundle.core_config = core.to_string();
    }
    let mut server_file = tempfile::Builder::new()
        .suffix(".json")
        .tempfile()
        .map_err(io)?;
    server_file
        .write_all(
            serde_json::to_string_pretty(&server_config)
                .unwrap()
                .as_bytes(),
        )
        .map_err(io)?;
    let check = Command::new(&singbox)
        .arg("check")
        .arg("-c")
        .arg(server_file.path())
        .output()
        .await
        .map_err(io)?;
    if !check.status.success() {
        return Err(DuneError::Engine(format!(
            "{kind} server configuration failed"
        )));
    }
    let mut server = Command::new(&singbox)
        .arg("run")
        .arg("-c")
        .arg(server_file.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(io)?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    if server.try_wait().map_err(io)?.is_some() {
        return Err(DuneError::Engine(format!(
            "{kind} server exited during startup"
        )));
    }
    let mut engine = JumpJumpEngine::new(xray, singbox)
        .with_probe_url(format!("http://127.0.0.1:{origin_port}/generate_204"));
    if let Some(naive) = environment("DUNE_JUMPJUMP_NAIVE_SINGBOX_PATH") {
        engine = engine.with_naive_singbox(naive);
    }
    engine.validate_config(&bundle).await?;
    let server_config = bundle.to_server_config(
        format!("live-{kind}"),
        ServerVisibility::Private,
        ServerSource::LocalFixture,
    )?;
    let mut session = engine.start(&server_config, &[], true, true).await?;
    if !udp_only {
        session.probe().await?;
    }
    socks5_udp_probe(&session.socks_address(), udp_port).await?;
    let sample = session.traffic().await?;
    assert!(sample.upload_bytes > 0 || sample.download_bytes > 0);
    session.stop().await?;
    server.kill().await.map_err(io)?;
    let _ = server.wait().await;
    http_task.abort();
    udp_task.abort();
    Ok(())
}

#[tokio::test]
async fn trusttunnel_live_client_server_tcp_udp() {
    exercise_live_protocol("trusttunnel").await.unwrap();
}

#[tokio::test]
async fn anytls_live_client_server_tcp_udp() {
    exercise_live_protocol("anytls").await.unwrap();
}

#[tokio::test]
async fn mieru_live_client_server_tcp_udp() {
    exercise_live_protocol("mieru").await.unwrap();
}

#[tokio::test]
async fn naive_live_client_server_tcp_udp() {
    exercise_live_protocol("naive").await.unwrap();
}

#[tokio::test]
async fn anytls_udp_uses_distinct_channel_outbound() {
    exercise_live_protocol_mode("anytls", true).await.unwrap();
}

#[tokio::test]
async fn actual_jumpjump_bundle_passes_preflight() {
    let Some(path) = std::env::var_os("DUNE_JUMPJUMP_BUNDLE") else {
        eprintln!("DUNE_JUMPJUMP_BUNDLE is not set; skipping production bundle preflight");
        return;
    };
    let input = tokio::fs::read_to_string(PathBuf::from(path))
        .await
        .map_err(io)
        .unwrap();
    let bundle = JumpJumpBundle::parse(&input).unwrap();
    JumpJumpEngine::from_environment()
        .validate_config(&bundle)
        .await
        .unwrap();
}
