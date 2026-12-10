use crate::{
    atomic_write_private, default_identity_path, valid_identity_field, PublicConfigProvider,
    PublicConfigSnapshot,
};
use async_trait::async_trait;
use dune_domain::{DuneError, EngineKind, Protocol, ServerConfig, ServerSource, ServerVisibility};
use parking_lot::RwLock;
use reqwest::{header, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

const MAX_RESPONSE: u64 = 32 * 1024 * 1024;
// Compatibility levels reported by the current open-source Lantern client.
// Keep these independent from Dune's own package version.
const LANTERN_API_VERSION: &str = "9.0.29";
const LANTERN_SINGBOX_VERSION: &str = "1.11.15";
const MAX_USER_ID: usize = 128;
const MAX_TOKEN: usize = 4096;
const MAX_DEVICE_ID: usize = 128;
pub(crate) const LANTERN_PAYLOAD_SCHEMA: &str = "dune.lantern.singbox.v1";
const SUPPORTED: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "shadowtls",
    "ssh",
    "socks",
    "http",
];

#[derive(Debug, Clone)]
pub struct LanternPublicProvider {
    client: reqwest::Client,
    config_url: url::Url,
    user_create_url: url::Url,
    identity_path: PathBuf,
    locale: String,
    identity: Arc<tokio::sync::Mutex<Option<LanternIdentity>>>,
    last_modified: Arc<RwLock<Option<SystemTime>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanternIdentity {
    user_id: String,
    token: String,
    device_id: String,
}

impl LanternPublicProvider {
    pub fn production() -> Result<Self, DuneError> {
        let identity_path = default_identity_path("lantern-public-identity.json")?;
        Self::with_endpoints(
            url::Url::parse("https://df.iantem.io/api/v1/config-new").unwrap(),
            url::Url::parse("https://api.getiantem.org/user-create").unwrap(),
            identity_path,
            "en-US".into(),
        )
    }

    pub fn with_endpoints(
        config_url: url::Url,
        user_create_url: url::Url,
        identity_path: PathBuf,
        locale: String,
    ) -> Result<Self, DuneError> {
        for endpoint in [&config_url, &user_create_url] {
            validate_api_endpoint(endpoint)?;
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!("Dune/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| DuneError::Engine("could not initialize Lantern HTTP client".into()))?;
        let identity = load_identity(&identity_path)?;
        Ok(Self {
            client,
            config_url,
            user_create_url,
            identity_path,
            locale,
            identity: Arc::new(tokio::sync::Mutex::new(identity)),
            last_modified: Arc::new(RwLock::new(None)),
        })
    }

    pub fn endpoint(&self) -> &url::Url {
        &self.config_url
    }

    fn headers(
        &self,
        request: reqwest::RequestBuilder,
        identity: Option<&LanternIdentity>,
    ) -> reqwest::RequestBuilder {
        let request = request
            .header("X-Lantern-App", "lantern")
            .header("X-Lantern-App-Version", LANTERN_API_VERSION)
            .header("X-Lantern-Version", LANTERN_API_VERSION)
            .header("X-Lantern-Platform", std::env::consts::OS);
        match identity {
            Some(identity) => request
                .header("X-Lantern-Device-Id", &identity.device_id)
                .header("X-Lantern-User-Id", &identity.user_id)
                .header("X-Lantern-Pro-Token", &identity.token),
            None => request,
        }
    }

    async fn ensure_identity(&self) -> Result<LanternIdentity, DuneError> {
        let mut guard = self.identity.lock().await;
        if let Some(identity) = guard.as_ref() {
            return Ok(identity.clone());
        }
        let device_id = Uuid::new_v4().simple().to_string();
        let request = self
            .client
            .post(self.user_create_url.clone())
            .header("X-Lantern-Device-Id", &device_id);
        let response = self.headers(request, None).send().await.map_err(|_| {
            DuneError::Engine("Lantern public identity request failed without a response".into())
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "Lantern public identity endpoint returned HTTP {status}"
            )));
        }
        let bytes = bounded_body(response, MAX_RESPONSE).await?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
            DuneError::InvalidConfig("invalid Lantern identity response JSON".into())
        })?;
        let user_id = field(&value, &["userId", "user_id", "userID"])
            .and_then(scalar_string)
            .filter(|value| valid_identity_field(value, MAX_USER_ID))
            .ok_or_else(|| {
                DuneError::InvalidConfig("Lantern identity has an invalid user ID".into())
            })?;
        let token = field(&value, &["token", "proToken", "pro_token"])
            .and_then(scalar_string)
            .filter(|value| valid_identity_field(value, MAX_TOKEN))
            .ok_or_else(|| {
                DuneError::InvalidConfig("Lantern identity has an invalid token".into())
            })?;
        let identity = LanternIdentity {
            user_id,
            token,
            device_id,
        };
        // Cache before persisting: once the provider has issued an identity,
        // a storage failure must never trigger a second user-create (which
        // would mint a different anonymous account). The first caller still
        // sees the storage error; later callers reuse this identity.
        *guard = Some(identity.clone());
        store_identity(&self.identity_path, &identity)?;
        Ok(identity)
    }
}

#[async_trait]
impl PublicConfigProvider for LanternPublicProvider {
    async fn fetch(&self, previous_etag: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        let identity = self.ensure_identity().await?;
        let request_body = json!({
            "device_id":identity.device_id,"singbox_version":LANTERN_SINGBOX_VERSION,
            "platform":std::env::consts::OS,"app_name":"lantern",
            "user_id":identity.user_id,"pro_token":identity.token,
            "backend":"sing-box","locale":self.locale,"protocols":SUPPORTED,
            // Advertise only behavior implemented by Dune. Lantern's additional
            // unbounded, transport-module and smart-dialer capabilities require
            // their own engines and must never be claimed by this provider.
            "capabilities":["non_selectable_outbounds"]
        });
        let mut request = self
            .client
            .post(self.config_url.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("X-Lantern-Rand", random_noise())
            .json(&request_body);
        request = self.headers(request, Some(&identity));
        if let Some(etag) = previous_etag.filter(|v| !v.is_empty()) {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        if let Some(modified) = *self.last_modified.read() {
            request = request.header(header::IF_MODIFIED_SINCE, httpdate::fmt_http_date(modified));
        }
        let response = request.send().await.map_err(|_| {
            DuneError::Engine("Lantern public config request failed without a response".into())
        })?;
        let status = response.status();
        let response_etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let response_last_modified = response
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| httpdate::parse_http_date(value).ok());
        if status == StatusCode::NOT_MODIFIED {
            if let Some(modified) = response_last_modified {
                *self.last_modified.write() = Some(modified);
            }
            return Ok(PublicConfigSnapshot::not_modified(
                response_etag.or_else(|| previous_etag.map(str::to_owned)),
            ));
        }
        if status == StatusCode::NO_CONTENT {
            // 204 is an authoritative empty response, not a validator hit.
            // Never reuse stale ETag/Last-Modified validators or cached nodes.
            *self.last_modified.write() = None;
            return Ok(PublicConfigSnapshot::empty());
        }
        if !matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
            // Authenticated error bodies can contain account or token material;
            // status alone is sufficient for diagnostics.
            return Err(DuneError::Engine(format!(
                "Lantern config endpoint returned HTTP {status}"
            )));
        }
        let bytes = bounded_body(response, MAX_RESPONSE).await?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| DuneError::InvalidConfig("invalid Lantern config response JSON".into()))?;
        let servers = parse_public_response(&value)?;
        if servers.is_empty() {
            return Err(DuneError::InvalidConfig(
                "Lantern response contained no supported public outbound".into(),
            ));
        }
        *self.last_modified.write() = response_last_modified;
        Ok(PublicConfigSnapshot {
            servers,
            etag: response_etag,
            source_url: self.config_url.to_string(),
        })
    }
}

fn parse_public_response(response: &Value) -> Result<Vec<ServerConfig>, DuneError> {
    let options = response.get("options").unwrap_or(response);
    let locations = response
        .get("outbound_locations")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let non_selectable = response
        .get("non_selectable_outbounds")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    let provider_defines_auto = ["outbounds", "endpoints"].iter().any(|field| {
        options
            .get(*field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|outbound| outbound.get("tag").and_then(Value::as_str) == Some("auto"))
    });
    let catalog = outbound_catalog(options);
    let mut clean_outbounds = Vec::new();
    let mut clean_endpoints = Vec::new();
    for entry in catalog.values() {
        if entry.endpoint {
            clean_endpoints.push(entry.value.clone());
        } else {
            clean_outbounds.push(entry.value.clone());
        }
    }

    let mut servers = Vec::new();
    for (tag, entry) in &catalog {
        let outbound = &entry.value;
        let Some(kind) = outbound.get("type").and_then(Value::as_str) else {
            continue;
        };
        if !SUPPORTED.contains(&kind) || non_selectable.contains(tag.as_str()) {
            continue;
        }
        let Some((address, port)) = outbound_server_endpoint(outbound) else {
            continue;
        };
        if address.is_empty()
            || address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
        {
            continue;
        }
        let protocol = protocol(kind);
        let location = locations.get(tag);
        let country = location
            .and_then(|value| value.get("country_code"))
            .and_then(Value::as_str)
            .unwrap_or("--")
            .to_owned();
        let city = location
            .and_then(|value| value.get("city"))
            .and_then(Value::as_str)
            .unwrap_or("Lantern public")
            .to_owned();
        let mut payload = json!({
            "schema": LANTERN_PAYLOAD_SCHEMA,
            "singbox_version": LANTERN_SINGBOX_VERSION,
            "selected_tag": tag,
            "outbounds": clean_outbounds,
            "endpoints": clean_endpoints,
        });
        if let Some(dns) = options.get("dns") {
            payload["dns"] = dns.clone();
        }
        if !provider_defines_auto {
            bind_implicit_auto_detours(&mut payload, tag);
        }
        let mut metadata = BTreeMap::new();
        metadata.insert("address".into(), address);
        metadata.insert("port".into(), port.to_string());
        metadata.insert("tag".into(), tag.clone());
        metadata.insert("selected_tag".into(), tag.clone());
        let id = Uuid::new_v5(&Uuid::NAMESPACE_URL, format!("lantern:{tag}").as_bytes());
        servers.push(ServerConfig {
            id,
            name: format!("{} · {}", city, protocol.display_name()),
            country_code: country,
            city_en: city.clone(),
            city_fa: city,
            protocol,
            engine: EngineKind::SingBox,
            visibility: ServerVisibility::Public,
            source: ServerSource::Lantern,
            payload: payload.to_string(),
            metadata,
        });
    }
    Ok(servers)
}

/// Lantern uses `auto` as an implicit client-selection detour without sending
/// an outbound definition. Each Dune server already represents one explicit
/// selection, so bind that reference to this payload's selected outbound.
fn bind_implicit_auto_detours(payload: &mut Value, selected_tag: &str) {
    for field in ["outbounds", "endpoints"] {
        for outbound in payload
            .get_mut(field)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if outbound.get("detour").and_then(Value::as_str) == Some("auto") {
                outbound["detour"] = Value::String(selected_tag.into());
            }
            if outbound.get("default").and_then(Value::as_str) == Some("auto") {
                outbound["default"] = Value::String(selected_tag.into());
            }
            if let Some(members) = outbound.get_mut("outbounds").and_then(Value::as_array_mut) {
                for member in members {
                    if member.as_str() == Some("auto") {
                        *member = Value::String(selected_tag.into());
                    }
                }
            }
        }
    }
    for server in payload
        .get_mut("dns")
        .and_then(|dns| dns.get_mut("servers"))
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if server.get("detour").and_then(Value::as_str) == Some("auto") {
            server["detour"] = Value::String(selected_tag.into());
        }
    }
}

#[derive(Clone)]
struct CatalogEntry {
    endpoint: bool,
    value: Value,
}

/// Builds one unambiguous tag namespace for dial dependencies. Identical
/// duplicates are harmless; conflicting definitions are all excluded rather
/// than selecting whichever malicious or malformed definition appeared last.
fn outbound_catalog(options: &Value) -> BTreeMap<String, CatalogEntry> {
    let mut catalog = BTreeMap::<String, CatalogEntry>::new();
    let mut conflicts = std::collections::BTreeSet::new();
    for (field, endpoint) in [("outbounds", false), ("endpoints", true)] {
        for outbound in options
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(tag) = outbound
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
            else {
                continue;
            };
            let entry = CatalogEntry {
                endpoint,
                value: outbound.clone(),
            };
            match catalog.get(tag) {
                None => {
                    catalog.insert(tag.to_owned(), entry);
                }
                Some(previous)
                    if previous.endpoint == endpoint && previous.value == entry.value => {}
                Some(_) => {
                    conflicts.insert(tag.to_owned());
                }
            }
        }
    }
    catalog.retain(|tag, _| !conflicts.contains(tag));
    catalog
}

/// Locates the dial endpoint of a selectable entry. Ordinary outbounds carry
/// top-level `server`/`server_port`; WireGuard (outbound peers and the
/// 1.11 endpoint form) carries it on the first peer instead
/// (`address`/`port`, or legacy `server`/`server_port`). Without this, an
/// advertised WireGuard endpoint would be silently dropped from the catalog.
fn outbound_server_endpoint(outbound: &Value) -> Option<(String, u16)> {
    let top_level = outbound
        .get("server")
        .and_then(Value::as_str)
        .filter(|address| !address.is_empty())
        .and_then(|address| {
            outbound
                .get("server_port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
                .map(|port| (address.to_owned(), port))
        });
    if top_level.is_some() {
        return top_level;
    }
    if outbound.get("type").and_then(Value::as_str) != Some("wireguard") {
        return None;
    }
    let peer = outbound
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|peers| peers.first())?;
    let address = peer
        .get("address")
        .and_then(Value::as_str)
        .filter(|address| !address.is_empty())
        .or_else(|| {
            peer.get("server")
                .and_then(Value::as_str)
                .filter(|a| !a.is_empty())
        })?;
    let port = peer
        .get("port")
        .or_else(|| peer.get("server_port"))
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)?;
    Some((address.to_owned(), port))
}

fn random_noise() -> String {
    use rand::Rng;

    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let length = rng.gen_range(0..300);
    (0..length)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn protocol(value: &str) -> Protocol {
    match value {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" => Protocol::Shadowsocks,
        "hysteria" => Protocol::Hysteria,
        "hysteria2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "anytls" => Protocol::AnyTls,
        "wireguard" => Protocol::Wireguard,
        "shadowtls" => Protocol::ShadowTls,
        "ssh" => Protocol::Ssh,
        "socks" => Protocol::Socks,
        "http" => Protocol::Http,
        _ => Protocol::Other,
    }
}
fn field<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| value.get(*name))
}
fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(v) => Some(v.clone()),
        Value::Number(v) => Some(v.to_string()),
        _ => None,
    }
}
async fn bounded_body(mut response: reqwest::Response, limit: u64) -> Result<Vec<u8>, DuneError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(DuneError::InvalidConfig(
            "Lantern response exceeds size limit".into(),
        ));
    }
    let initial_capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(limit as usize);
    let mut bytes = Vec::with_capacity(initial_capacity);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| DuneError::Engine("Lantern response body could not be read".into()))?
    {
        if bytes.len().saturating_add(chunk.len()) as u64 > limit {
            return Err(DuneError::InvalidConfig(
                "Lantern response exceeds size limit".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn is_local(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

fn validate_api_endpoint(endpoint: &url::Url) -> Result<(), DuneError> {
    if (endpoint.scheme() != "https" && !(endpoint.scheme() == "http" && is_local(endpoint)))
        || endpoint.host().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.fragment().is_some()
    {
        return Err(DuneError::InvalidConfig(
            "Lantern endpoints must be credential-free HTTPS URLs".into(),
        ));
    }
    Ok(())
}

fn load_identity(path: &Path) -> Result<Option<LanternIdentity>, DuneError> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let identity: LanternIdentity = serde_json::from_slice(&bytes)
                .map_err(|_| DuneError::Storage("stored Lantern identity is malformed".into()))?;
            if !valid_identity_field(&identity.user_id, MAX_USER_ID)
                || !valid_identity_field(&identity.token, MAX_TOKEN)
                || !valid_identity_field(&identity.device_id, MAX_DEVICE_ID)
            {
                return Err(DuneError::Storage(
                    "stored Lantern identity has invalid fields".into(),
                ));
            }
            Ok(Some(identity))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(DuneError::Storage(format!(
            "could not read Lantern identity: {}",
            error.kind()
        ))),
    }
}

fn store_identity(path: &Path, identity: &LanternIdentity) -> Result<(), DuneError> {
    let bytes = serde_json::to_vec(identity)
        .map_err(|_| DuneError::Storage("could not encode Lantern identity".into()))?;
    atomic_write_private(path, bytes.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{Response as HttpResponse, Server as TestServer};

    fn config_body() -> Vec<u8> {
        json!({"options":{"outbounds":[{"type":"vless","tag":"nl-1","server":"203.0.113.1","server_port":443}]}})
            .to_string()
            .into_bytes()
    }

    fn write_test_identity(path: &Path) {
        store_identity(
            path,
            &LanternIdentity {
                user_id: "12345".into(),
                token: "test-token".into(),
                device_id: "test-device".into(),
            },
        )
        .unwrap();
    }

    #[test]
    fn malformed_stored_identity_is_an_error_not_a_registration_request() {
        let registration = TestServer::spawn(vec![HttpResponse::new(
            200,
            br#"{"userId":"new","token":"new-token"}"#.to_vec(),
        )]);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.json");
        std::fs::write(&path, b"{not-json").unwrap();
        let result = LanternPublicProvider::with_endpoints(
            registration.url("/config"),
            registration.url("/register"),
            path.clone(),
            "en-US".into(),
        );
        assert!(result.is_err());
        std::fs::write(
            &path,
            br#"{"user_id":"","token":"secret","device_id":"device"}"#,
        )
        .unwrap();
        let result = LanternPublicProvider::with_endpoints(
            registration.url("/config"),
            registration.url("/register"),
            path,
            "en-US".into(),
        );
        assert!(result.is_err());
        assert_eq!(registration.hits(), 0);
    }

    #[tokio::test]
    async fn storage_failure_after_create_never_recreates_identity() {
        let server = TestServer::spawn(vec![
            HttpResponse::new(200, br#"{"userId":"new","token":"new-token"}"#.to_vec()),
            HttpResponse::new(200, config_body()),
        ]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        let provider = LanternPublicProvider::with_endpoints(
            server.url("/config"),
            server.url("/register"),
            identity_path.clone(),
            "en-US".into(),
        )
        .unwrap();
        // Block persistence after construction (load already saw NotFound):
        // replacing a file onto an existing directory must fail.
        std::fs::create_dir(&identity_path).unwrap();
        // First caller observes the storage error...
        assert!(provider.fetch(None).await.is_err());
        // ...but the issued identity stays cached, so the retry reuses it
        // instead of registering a second anonymous account.
        let snapshot = provider.fetch(None).await.unwrap();
        assert_eq!(snapshot.servers.len(), 1);
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.contains("post /register"))
                .count(),
            1
        );
        assert!(requests
            .iter()
            .any(|request| request.contains("x-lantern-pro-token: new-token")));
        let _ = std::fs::remove_dir(&identity_path);
    }

    #[tokio::test]
    async fn identity_is_reused_across_provider_reload() {
        let server = TestServer::spawn(vec![
            HttpResponse::new(200, br#"{"userId":"new","token":"new-token"}"#.to_vec()),
            HttpResponse::new(200, config_body()),
            HttpResponse::new(200, config_body()),
        ]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        let provider = LanternPublicProvider::with_endpoints(
            server.url("/config"),
            server.url("/register"),
            identity_path.clone(),
            "en-US".into(),
        )
        .unwrap();
        provider.fetch(None).await.unwrap();
        drop(provider);
        let reloaded = LanternPublicProvider::with_endpoints(
            server.url("/config"),
            server.url("/register"),
            identity_path,
            "en-US".into(),
        )
        .unwrap();
        reloaded.fetch(None).await.unwrap();
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.contains("post /register"))
                .count(),
            1
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.contains("x-lantern-pro-token: new-token"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn identity_response_fields_must_be_nonempty_and_bounded() {
        for body in [
            json!({"userId":"","token":"token"}).to_string(),
            json!({"userId":"user","token":"x".repeat(MAX_TOKEN + 1)}).to_string(),
            json!({"userId":"user","token":"line\nbreak"}).to_string(),
        ] {
            let server = TestServer::spawn(vec![HttpResponse::new(200, body.into_bytes())]);
            let directory = tempfile::tempdir().unwrap();
            let identity_path = directory.path().join("identity.json");
            let provider = LanternPublicProvider::with_endpoints(
                server.url("/config"),
                server.url("/register"),
                identity_path.clone(),
                "en-US".into(),
            )
            .unwrap();
            assert!(provider.fetch(None).await.is_err());
            assert!(!identity_path.exists());
        }
    }

    #[tokio::test]
    async fn identity_redirects_are_not_followed() {
        let target = TestServer::spawn(vec![HttpResponse::new(
            200,
            br#"{"userId":"new","token":"new-token"}"#.to_vec(),
        )]);
        let redirect =
            TestServer::spawn(vec![HttpResponse::new(302, Vec::new())
                .header("Location", target.url("/register").as_str())]);
        let directory = tempfile::tempdir().unwrap();
        let provider = LanternPublicProvider::with_endpoints(
            redirect.url("/config"),
            redirect.url("/register"),
            directory.path().join("identity.json"),
            "en-US".into(),
        )
        .unwrap();
        assert!(provider.fetch(None).await.is_err());
        assert_eq!(target.hits(), 0);
    }

    #[tokio::test]
    async fn authenticated_config_redirects_are_not_followed() {
        let target = TestServer::spawn(vec![HttpResponse::new(200, config_body())]);
        let redirect =
            TestServer::spawn(vec![HttpResponse::new(302, Vec::new())
                .header("Location", target.url("/config").as_str())]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        write_test_identity(&identity_path);
        let provider = LanternPublicProvider::with_endpoints(
            redirect.url("/config"),
            redirect.url("/register"),
            identity_path,
            "en-US".into(),
        )
        .unwrap();
        assert!(provider.fetch(None).await.is_err());
        assert_eq!(target.hits(), 0);
    }

    #[tokio::test]
    async fn error_diagnostics_do_not_include_authenticated_response_bodies() {
        let server = TestServer::spawn(vec![HttpResponse::new(
            400,
            br#"{"token":"do-not-leak","detail":"private"}"#.to_vec(),
        )]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        write_test_identity(&identity_path);
        let provider = LanternPublicProvider::with_endpoints(
            server.url("/config"),
            server.url("/register"),
            identity_path,
            "en-US".into(),
        )
        .unwrap();
        let error = provider.fetch(None).await.unwrap_err().to_string();
        assert!(!error.contains("do-not-leak"));
        assert!(!error.contains("private"));
    }

    #[tokio::test]
    async fn chunked_response_limit_is_enforced_while_streaming() {
        let server = TestServer::spawn(vec![
            HttpResponse::new(200, b"0123456789abcdef".to_vec()).without_content_length()
        ]);
        let response = reqwest::get(server.url("/large")).await.unwrap();
        assert!(bounded_body(response, 8).await.is_err());
    }

    #[tokio::test]
    async fn fresh_missing_validators_and_204_clear_stale_state() {
        let modified = "Wed, 21 Oct 2015 07:28:00 GMT";
        let server = TestServer::spawn(vec![
            HttpResponse::new(200, config_body())
                .header("ETag", "\"v1\"")
                .header("Last-Modified", modified),
            HttpResponse::new(200, config_body()),
            HttpResponse::new(304, Vec::new()),
            HttpResponse::new(204, Vec::new()),
            HttpResponse::new(200, config_body()),
        ]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        write_test_identity(&identity_path);
        let provider = LanternPublicProvider::with_endpoints(
            server.url("/config"),
            server.url("/register"),
            identity_path,
            "en-US".into(),
        )
        .unwrap();

        let first = provider.fetch(None).await.unwrap();
        assert_eq!(first.etag.as_deref(), Some("\"v1\""));
        let second = provider.fetch(Some("\"v1\"")).await.unwrap();
        assert_eq!(second.status(), crate::PublicConfigStatus::Fresh);
        assert_eq!(second.etag, None);
        assert!(provider.last_modified.read().is_none());
        let unchanged = provider.fetch(None).await.unwrap();
        assert_eq!(unchanged.status(), crate::PublicConfigStatus::NotModified);
        assert_eq!(unchanged.etag, None);
        let empty = provider.fetch(None).await.unwrap();
        assert_eq!(empty.status(), crate::PublicConfigStatus::Empty);
        assert_eq!(empty.etag, None);
        assert_eq!(
            provider.fetch(None).await.unwrap().status(),
            crate::PublicConfigStatus::Fresh
        );

        let requests = server.requests();
        assert!(requests[1].contains("if-none-match: \"v1\""));
        assert!(requests[1].contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"));
        for request in &requests[2..] {
            assert!(!request.contains("if-none-match:"));
            assert!(!request.contains("if-modified-since:"));
        }
    }

    #[test]
    fn conflicting_duplicate_tags_and_zero_ports_are_rejected() {
        let response = json!({"options":{"outbounds":[
            {"type":"vless","tag":"conflict","server":"203.0.113.1","server_port":443},
            {"type":"trojan","tag":"conflict","server":"203.0.113.2","server_port":443},
            {"type":"socks","tag":"zero","server":"203.0.113.3","server_port":0},
            {"type":"socks","tag":"valid","server":"203.0.113.4","server_port":1080},
            {"type":"socks","tag":"valid","server":"203.0.113.4","server_port":1080}
        ]}});
        let servers = parse_public_response(&response).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].metadata["tag"], "valid");
        let payload: Value = serde_json::from_str(&servers[0].payload).unwrap();
        assert_eq!(payload["schema"], LANTERN_PAYLOAD_SCHEMA);
        assert_eq!(payload["singbox_version"], "1.11.15");
        assert!(payload["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|outbound| outbound["tag"] != "conflict"));
    }

    #[test]
    fn payload_retains_non_selectable_dependencies_and_dns() {
        let response = json!({
            "options":{
                "outbounds":[
                    {"type":"vless","tag":"selected","server":"203.0.113.1","server_port":443,"detour":"dialer"},
                    {"type":"direct","tag":"dialer"}
                ],
                "dns":{"servers":[{"tag":"dns","address":"local","detour":"dialer"}],"final":"dns"}
            },
            "non_selectable_outbounds":["dialer"]
        });
        let servers = parse_public_response(&response).unwrap();
        assert_eq!(servers.len(), 1);
        let payload: Value = serde_json::from_str(&servers[0].payload).unwrap();
        assert_eq!(payload["selected_tag"], "selected");
        assert_eq!(payload["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(payload["dns"]["final"], "dns");
    }

    #[test]
    fn implicit_auto_detours_bind_to_each_selected_server() {
        let response = json!({
            "options":{
                "outbounds":[
                    {"type":"socks","tag":"one","server":"203.0.113.1","server_port":1080},
                    {"type":"socks","tag":"two","server":"203.0.113.2","server_port":1080}
                ],
                "dns":{"servers":[{
                    "tag":"provider","type":"https","server":"1.1.1.1",
                    "server_port":443,"path":"/dns-query","detour":"auto"
                }],"final":"provider"}
            }
        });
        let servers = parse_public_response(&response).unwrap();
        assert_eq!(servers.len(), 2);
        for server in servers {
            let selected = server.metadata["selected_tag"].clone();
            let payload: Value = serde_json::from_str(&server.payload).unwrap();
            assert_eq!(payload["dns"]["servers"][0]["detour"], selected);
        }
    }

    #[test]
    fn wireguard_endpoint_peers_are_selectable_servers() {
        // sing-box 1.11 WireGuard endpoints carry address/port on peers,
        // not top-level server fields; advertising wireguard must not drop it.
        let response = json!({"options":{
            "endpoints":[
                {"type":"wireguard","tag":"wg-ep","private_key":"key","address":["10.0.0.2/32"],
                 "peers":[{"address":"203.0.113.9","port":51820,"public_key":"pub","allowed_ips":["0.0.0.0/0"]}]}
            ],
            "outbounds":[
                {"type":"wireguard","tag":"wg-peer","private_key":"key","local_address":["10.0.0.3/32"],
                 "peers":[{"server":"203.0.113.10","server_port":51821,"public_key":"pub"}]}
            ]
        }});
        let servers = parse_public_response(&response).unwrap();
        assert_eq!(servers.len(), 2);
        let endpoint = servers
            .iter()
            .find(|server| server.metadata["tag"] == "wg-ep")
            .unwrap();
        assert_eq!(endpoint.protocol, Protocol::Wireguard);
        assert_eq!(endpoint.metadata["address"], "203.0.113.9");
        assert_eq!(endpoint.metadata["port"], "51820");
        let payload: Value = serde_json::from_str(&endpoint.payload).unwrap();
        assert_eq!(payload["schema"], LANTERN_PAYLOAD_SCHEMA);
        assert_eq!(payload["selected_tag"], "wg-ep");
        assert_eq!(payload["endpoints"][0]["tag"], "wg-ep");
        assert_eq!(payload["endpoints"][0]["peers"][0]["port"], 51820);
    }

    #[test]
    fn parses_locations_and_skips_custom_protocols() {
        let response = json!({"options":{"outbounds":[{"type":"vless","tag":"nl-1","server":"203.0.113.1","server_port":443},{"type":"reflex","tag":"custom","server":"203.0.113.2","server_port":443},{"type":"http","tag":"infra","server":"203.0.113.3","server_port":8080}]},"outbound_locations":{"nl-1":{"country_code":"NL","city":"Amsterdam"}},"non_selectable_outbounds":["infra"]});
        let servers = parse_public_response(&response).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].country_code, "NL");
        assert_eq!(servers[0].protocol, Protocol::Vless);
    }
    #[test]
    fn one_bad_entry_does_not_wipe_servers() {
        let response = json!({"options":{"outbounds":[{"type":"socks","tag":"ok","server":"203.0.113.4","server_port":1080},{"type":"tuic","tag":"bad"}]}});
        assert_eq!(parse_public_response(&response).unwrap().len(), 1);
    }

    #[tokio::test]
    #[ignore = "contacts the real Lantern identity and config services"]
    async fn production_fetches_real_config() {
        let directory = tempfile::tempdir().unwrap();
        let provider = LanternPublicProvider::with_endpoints(
            url::Url::parse("https://df.iantem.io/api/v1/config-new").unwrap(),
            url::Url::parse("https://api.getiantem.org/user-create").unwrap(),
            directory.path().join("identity.json"),
            "en-US".into(),
        )
        .unwrap();
        let snapshot = provider.fetch(None).await.unwrap();
        assert!(!snapshot.servers.is_empty());
        for server in &snapshot.servers {
            assert_ne!(server.protocol, Protocol::Other);
            let payload: Value = serde_json::from_str(&server.payload).unwrap();
            assert_eq!(payload["schema"], LANTERN_PAYLOAD_SCHEMA);
            assert_eq!(payload["singbox_version"], LANTERN_SINGBOX_VERSION);
            let selected = payload["selected_tag"].as_str().unwrap();
            assert_eq!(server.metadata["selected_tag"], selected);
            let selectable = ["outbounds", "endpoints"].iter().any(|field| {
                payload[field]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["tag"] == selected)
            });
            assert!(selectable, "selected tag must be preserved in payload");
        }
    }

    #[test]
    fn request_noise_matches_upstream_bounds_and_alphabet() {
        for _ in 0..100 {
            let noise = random_noise();
            assert!(noise.len() < 300);
            assert!(noise.bytes().all(|byte| byte.is_ascii_lowercase()));
        }
        assert_eq!(LANTERN_SINGBOX_VERSION, "1.11.15");
        // Exactly the outbound types sing-box 1.11.15 implements. AnyTLS
        // (1.12+) and Lantern-internal types must never be advertised.
        assert_eq!(
            SUPPORTED,
            &[
                "vless",
                "vmess",
                "trojan",
                "shadowsocks",
                "hysteria",
                "hysteria2",
                "tuic",
                "wireguard",
                "shadowtls",
                "ssh",
                "socks",
                "http",
            ]
        );
        assert!(!SUPPORTED.contains(&"anytls"));
    }
}
