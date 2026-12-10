use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use dune_api::{AccountBackend, MezdBackend};
use dune_domain::{DuneError, EngineKind, ServerVisibility};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn response(value: Value) -> Vec<u8> {
    let body = value.to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    ).into_bytes()
}

#[tokio::test]
async fn authenticated_flow_syncs_both_engines_and_revokes_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let master_payload = json!({
        "schema":"dune.masterdnsvpn.v1","domains":["d.mezd.ir"],
        "resolvers":["203.0.113.10:23456"],"encryption":{"id":5,"key":"a".repeat(32)}
    });
    let master_uri = format!(
        "masterdnsvpn://{}",
        URL_SAFE_NO_PAD.encode(master_payload.to_string())
    );
    let server = tokio::spawn(async move {
        for index in 0..6 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0_u8; 16_384];
            let length = socket.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..length]);
            if index > 0 {
                assert!(
                    request.contains("authorization: Bearer test-access-token")
                        || request.contains("Authorization: Bearer test-access-token")
                );
            }
            let body = match index {
                0 => {
                    assert!(request.starts_with("POST /api/v1/app/auth/login"));
                    assert!(request.contains("Test device"));
                    json!({
                        "access_token":"test-access-token","session_id":"00000000-0000-0000-0000-000000000009",
                        "expires_at":"2027-01-02T12:00:00Z",
                        "user":{"id":"alice-id","username":"alice","role":"user","quota_bytes":1000,"used_bytes":100,"expires_at":"2027-01-01T00:00:00Z","created_at":"2026-01-01T00:00:00Z"}
                    })
                }
                1 | 4 => {
                    assert!(request.starts_with("GET /api/v1/me/configs"));
                    json!({
                        "subscription_url":"https://panel.mezd.ir/s/stable",
                        "servers":[
                            {"name":"alice VLESS Direct","uri":"vless://00000000-0000-0000-0000-000000000001@go.mezd.ir:443?security=tls&type=ws&path=%2Fws#vless","protocol":"vless","route":"direct","country_code":"US","city_en":"New York","city_fa":"نیویورک"},
                            {"name":"alice MasterDnsVPN","uri":master_uri,"protocol":"masterdnsvpn","route":"dns","country_code":"US","city_en":"New York","city_fa":"نیویورک"}
                        ]
                    })
                }
                2 => {
                    json!({"session_id":"00000000-0000-0000-0000-000000000009","user":{"id":"alice-id","username":"alice","role":"user","quota_bytes":1000,"used_bytes":100,"expires_at":"2027-01-01T00:00:00Z","created_at":"2026-01-01T00:00:00Z"}})
                }
                3 => {
                    json!({"sessions":[{"id":"00000000-0000-0000-0000-000000000009","device_name":"Test device","current":true,"created_at":"2026-12-01T00:00:00Z","last_active":"2026-12-02T00:00:00Z"}]})
                }
                _ => {
                    assert!(request.starts_with("POST /api/v1/auth/logout"));
                    json!({"ok":true})
                }
            };
            socket.write_all(&response(body)).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });

    let temporary = tempfile::tempdir().unwrap();
    let session_path = temporary.path().join("session.json");
    let backend = MezdBackend::with_base_url(
        &format!("http://{address}/"),
        session_path.clone(),
        "Test device".into(),
    )
    .unwrap();
    let account = backend.sign_in("alice", "test-password").await.unwrap();
    assert_eq!(account.display_name, "alice");
    assert_eq!(account.plan_name, "Mezd");
    assert_eq!(account.cycle_total_bytes(), 100);
    assert!(account.directional_cycle_usage().is_none());
    assert!(session_path.exists());
    assert!(!format!("{backend:?}").contains("test-access-token"));

    let servers = backend.sync_subscription().await.unwrap();
    assert_eq!(servers.len(), 2);
    assert!(servers
        .iter()
        .any(|server| server.engine == EngineKind::Xray
            && server.visibility == ServerVisibility::Private));
    assert!(servers
        .iter()
        .any(|server| server.engine == EngineKind::MasterDnsVpn));
    assert_eq!(backend.account().await.unwrap().id, "alice-id");
    let sessions = backend.sessions().await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].current);
    assert_eq!(
        backend.subscription_url().await.unwrap(),
        "https://panel.mezd.ir/s/stable"
    );
    backend.sign_out().await.unwrap();
    assert!(!session_path.exists());
    server.await.unwrap();
}

fn login_response() -> Value {
    json!({
        "access_token":"test-access-token",
        "session_id":"00000000-0000-0000-0000-000000000009",
        "expires_at":"2099-01-02T12:00:00Z",
        "user":{"id":"alice-id","username":"alice","quota_bytes":1000,"used_bytes":100}
    })
}

fn status_response(status: u16, value: Value) -> Vec<u8> {
    let body = value.to_string();
    format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    )
    .into_bytes()
}

async fn login_then(
    second: Vec<u8>,
) -> (MezdBackend, tempfile::TempDir, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for (index, response) in [response(login_response()), second].into_iter().enumerate() {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0_u8; 16_384];
            let length = socket.read(&mut request).await.unwrap();
            assert!(length > 0, "request {index} was not sent");
            socket.write_all(&response).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });
    let temporary = tempfile::tempdir().unwrap();
    let session_path = temporary.path().join("session.json");
    let backend = MezdBackend::with_base_url(
        &format!("http://{address}/"),
        session_path,
        "Test device".into(),
    )
    .unwrap();
    backend.sign_in("alice", "test-password").await.unwrap();
    (backend, temporary, server)
}

#[tokio::test]
async fn remote_logout_failure_still_clears_local_session() {
    let (backend, temporary, server) =
        login_then(status_response(500, json!({"error":"unavailable"}))).await;
    let path = temporary.path().join("session.json");
    assert!(backend.sign_out().await.is_err());
    assert!(!path.exists());
    assert!(matches!(
        backend.account().await,
        Err(DuneError::AuthenticationExpired)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn malformed_replacement_login_does_not_keep_previous_session() {
    let (backend, temporary, server) = login_then(response(json!({
        "access_token":"new-token", "session_id":"new-session", "expires_at":"2099-01-02T12:00:00Z"
    })))
    .await;
    assert!(backend.sign_in("bob", "new-password").await.is_err());
    assert!(!temporary.path().join("session.json").exists());
    assert!(matches!(
        backend.account().await,
        Err(DuneError::AuthenticationExpired)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn password_request_failure_still_clears_local_session() {
    let (backend, temporary, server) =
        login_then(status_response(500, json!({"error":"unknown"}))).await;
    assert!(backend.change_password("old", "new").await.is_err());
    assert!(!temporary.path().join("session.json").exists());
    server.await.unwrap();
}

#[tokio::test]
async fn authenticated_401_is_typed_and_clears_persisted_token() {
    let (backend, temporary, server) =
        login_then(status_response(401, json!({"error":"expired"}))).await;
    assert!(matches!(
        backend.account().await,
        Err(DuneError::AuthenticationExpired)
    ));
    assert!(!temporary.path().join("session.json").exists());
    assert!(matches!(
        backend.private_configs().await,
        Err(DuneError::AuthenticationExpired)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn revoking_current_session_forces_reauthentication() {
    let (backend, temporary, server) =
        login_then(response(json!({"ok":true,"current_revoked":true}))).await;
    assert!(matches!(
        backend
            .revoke_session("00000000-0000-0000-0000-000000000009")
            .await,
        Err(DuneError::AuthenticationExpired)
    ));
    assert!(!temporary.path().join("session.json").exists());
    server.await.unwrap();
}

#[test]
fn expired_and_corrupt_session_files_are_not_silently_restored() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("session.json");
    std::fs::write(
        &path,
        json!({
            "access_token":"expired-token", "session_id":"session", "user_id":"alice",
            "expires_at":"2000-01-01T00:00:00Z"
        })
        .to_string(),
    )
    .unwrap();
    MezdBackend::with_base_url("http://127.0.0.1:1/", path.clone(), "Test device".into()).unwrap();
    assert!(!path.exists());

    std::fs::write(&path, "not json").unwrap();
    assert!(matches!(
        MezdBackend::with_base_url("http://127.0.0.1:1/", path, "Test device".into()),
        Err(DuneError::Storage(_))
    ));
}

#[tokio::test]
async fn streaming_response_limit_applies_without_content_length() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0_u8; 16_384];
        let _ = socket.read(&mut request).await.unwrap();
        let body = " ".repeat(8 * 1024 * 1024 + 1);
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        socket.write_all(head.as_bytes()).await.unwrap();
        socket
            .write_all(format!("{:X}\r\n", body.len()).as_bytes())
            .await
            .unwrap();
        socket.write_all(body.as_bytes()).await.unwrap();
        socket.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let temporary = tempfile::tempdir().unwrap();
    let backend = MezdBackend::with_base_url(
        &format!("http://{address}/"),
        temporary.path().join("session.json"),
        "Test device".into(),
    )
    .unwrap();
    let error = backend.sign_in("alice", "test-password").await.unwrap_err();
    assert!(error.to_string().contains("too large"));
    assert!(!temporary.path().join("session.json").exists());
    server.await.unwrap();
}

#[cfg(unix)]
#[test]
fn session_loader_rejects_symbolic_links() {
    let temporary = tempfile::tempdir().unwrap();
    let target = temporary.path().join("target.json");
    let path = temporary.path().join("session.json");
    std::fs::write(&target, "{}").unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(matches!(
        MezdBackend::with_base_url("http://127.0.0.1:1/", path, "Test device".into()),
        Err(DuneError::Storage(_))
    ));
}

fn vmess_uri(uuid: &str, host: &str, path: &str) -> String {
    let payload = json!({
        "v":"2","ps":"alice VMess","add":host,"port":"443","id":uuid,"aid":"0",
        "scy":"auto","net":"ws","type":"none","host":host,"path":path,
        "tls":"tls","sni":host
    });
    format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(payload.to_string())
    )
}

#[tokio::test]
async fn vmess_and_trojan_quick_configs_sync_with_stable_identity() {
    let uuid = "00000000-0000-0000-0000-000000000001";
    let quick_host = "rapid-otter-123.trycloudflare.com";
    let configs = json!({
        "subscription_url":"https://panel.mezd.ir/s/stable-token",
        "servers":[
            {"name":"alice VMess Direct","uri":vmess_uri(uuid, "go.mezd.ir", "/vmess"),"protocol":"vmess","route":"direct"},
            {"name":"alice VMess Quick","uri":vmess_uri(uuid, quick_host, "/vmess"),"protocol":"vmess","route":"quick"},
            {"name":"alice Trojan Direct","uri":format!("trojan://{uuid}@go.mezd.ir:443?encryption=none&security=tls&type=ws&path=%2Ftrojan&sni=go.mezd.ir&host=go.mezd.ir#trojan"),"protocol":"trojan","route":"direct"},
            {"name":"alice Trojan Quick","uri":format!("trojan://{uuid}@{quick_host}:443?encryption=none&security=tls&type=ws&path=%2Ftrojan&sni={quick_host}&host={quick_host}#trojan"),"protocol":"trojan","route":"quick"}
        ]
    });
    let (backend, temporary, server) = login_then(response(configs)).await;
    let servers = backend.sync_subscription().await.unwrap();
    assert_eq!(servers.len(), 4);
    assert!(servers
        .iter()
        .all(|server| server.engine == EngineKind::Xray
            && server.visibility == ServerVisibility::Private
            && server.private_owner() == Some("alice-id")));
    assert!(matches!(
        backend.reset_subscription_url().await,
        Err(DuneError::BackendUnavailable(_))
    ));
    drop(temporary);
    let _ = server.await;
}

#[tokio::test]
async fn direct_config_with_mismatched_sni_is_rejected() {
    let configs = json!({
        "subscription_url":"https://panel.mezd.ir/s/stable-token",
        "servers":[
            {"name":"bad","uri":"vless://00000000-0000-0000-0000-000000000001@go.mezd.ir:443?encryption=none&security=tls&type=ws&path=%2Fws&sni=t.go.mezd.ir&host=go.mezd.ir#direct","protocol":"vless","route":"direct"}
        ]
    });
    let (backend, _temporary, server) = login_then(response(configs)).await;
    assert!(backend.sync_subscription().await.is_err());
    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn persisted_session_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0_u8; 16_384];
        let _ = socket.read(&mut request).await.unwrap();
        socket.write_all(&response(login_response())).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("session.json");
    let backend = MezdBackend::with_base_url(
        &format!("http://{address}/"),
        path.clone(),
        "Test device".into(),
    )
    .unwrap();
    backend.sign_in("alice", "test-password").await.unwrap();
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    server.await.unwrap();
}
