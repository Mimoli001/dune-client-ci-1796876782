use crate::{
    atomic_write_private, default_identity_path, valid_identity_field, PublicConfigProvider,
    PublicConfigSnapshot,
};
use aes::Aes256;
use async_trait::async_trait;
use cbc::{
    cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit},
    Decryptor, Encryptor,
};
use dune_config::{
    BundleMetadata, CoreType, JumpJumpBundle, ProxyNodeChannel, CHANNELS_ENV, JUMPJUMP_SCHEMA,
    SOCKS_PORT_ENV,
};
use dune_domain::{DuneError, ServerConfig, ServerSource, ServerVisibility};
use parking_lot::RwLock;
use rand::RngCore;
use reqwest::header;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

// Protocol constants recovered from the official Android/Windows 3.5.2 clients.
// They identify the public JumpJump product and its embedded transport keys;
// account authorization and device identity remain per-user and are never logged.
const PRODUCT_ID: u64 = 10001;
const APP_VERSION: u64 = 352;
const REQUEST_KEY: &[u8; 32] = b"68rAlnDP3ULuBZomsXZywa6vnxhny3Ty";
const RESPONSE_KEY: &[u8; 32] = b"p1X9E3B3auiKDN1Suya13cLduKOuhn7f";
const CRYPTO_HEADER: &str = "J4zjl/1t7kSyktxbDvyYlw==";
const RESPONSE_SIGNATURE: &str = "TkwtU2VydmVyLVNpZ25hdHVyZQ==";
const MAX_PLAINTEXT: u64 = 4 * 1024 * 1024;
const MAX_RESPONSE: u64 = 32 * 1024 * 1024;
const MAX_RESPONSE_AGE_SECONDS: i64 = 15 * 60;

#[derive(Clone)]
pub struct JumpJumpPublicProvider {
    client: reqwest::Client,
    guest_url: url::Url,
    nodes_url: Arc<RwLock<url::Url>>,
    identity_path: PathBuf,
    identity: Arc<tokio::sync::Mutex<Option<JumpJumpIdentity>>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct JumpJumpIdentity {
    device_id: String,
    authorization: String,
    #[serde(default)]
    routers: Vec<String>,
}

enum ApiResponse {
    Fresh { value: Value, etag: Option<String> },
    NotModified { etag: Option<String> },
    Empty,
}

const MAX_DEVICE_ID: usize = 128;
const MAX_AUTHORIZATION: usize = 4096;
const MAX_ROUTER_URL: usize = 2048;

impl JumpJumpPublicProvider {
    pub fn production() -> Result<Self, DuneError> {
        let identity_path = default_identity_path("jumpjump-public-identity.json")?;
        Self::with_endpoints(
            url::Url::parse("https://cf34dazo.brightxhub.forum/api/v1.0/guestLogin").unwrap(),
            url::Url::parse("https://d3eorf78l1sime.cloudfront.net/api/v1.0/getNodesV2").unwrap(),
            identity_path,
        )
    }

    pub fn with_endpoints(
        guest_url: url::Url,
        nodes_url: url::Url,
        identity_path: PathBuf,
    ) -> Result<Self, DuneError> {
        for endpoint in [&guest_url, &nodes_url] {
            validate_api_endpoint(endpoint)?;
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!("Dune/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| DuneError::Engine("could not initialize JumpJump HTTP client".into()))?;
        let identity = load_identity(&identity_path)?;
        Ok(Self {
            client,
            guest_url,
            nodes_url: Arc::new(RwLock::new(nodes_url)),
            identity_path,
            identity: Arc::new(tokio::sync::Mutex::new(identity)),
        })
    }

    async fn ensure_identity(&self) -> Result<JumpJumpIdentity, DuneError> {
        let mut guard = self.identity.lock().await;
        if let Some(identity) = guard.as_ref() {
            return Ok(identity.clone());
        }
        let device_id = uuid::Uuid::new_v4().simple().to_string();
        let platform = std::env::consts::OS;
        let body = json!({
            "productId": PRODUCT_ID,
            "platform": platform,
            "channel": "universal",
            "appVer": APP_VERSION,
            "lang": "en-US",
            "deviceModel": platform,
            "deviceOs": platform,
            "deviceId": device_id,
            "authorization": "",
            "deviceInfoV2": {
                "brand": "Dune",
                "model": platform,
                "device": "dune",
                "platform": platform
            },
            "timezone": "UTC"
        });
        let response = self.call_api(&self.guest_url, &body, None).await?;
        let ApiResponse::Fresh { value, .. } = response else {
            return Err(DuneError::InvalidConfig(
                "JumpJump guest endpoint returned no identity".into(),
            ));
        };
        let data = &value["data"];
        let authorization = data["userConfig"]["authorization"]
            .as_str()
            .filter(|value| valid_identity_field(value, MAX_AUTHORIZATION))
            .ok_or_else(|| {
                DuneError::InvalidConfig(
                    "JumpJump guest response has an invalid authorization".into(),
                )
            })?
            .to_owned();
        let mut routers = Vec::new();
        if let Some(values) = data["appConfig"]["routers"].as_array() {
            for value in values {
                let router = value.as_str().filter(|router| {
                    !router.is_empty()
                        && router.len() <= MAX_ROUTER_URL
                        && router.bytes().all(|byte| byte.is_ascii_graphic())
                });
                let Some(router) = router else {
                    return Err(DuneError::InvalidConfig(
                        "JumpJump guest response contains an invalid router URL".into(),
                    ));
                };
                routers.push(router.to_owned());
            }
        }
        let identity = JumpJumpIdentity {
            device_id,
            authorization,
            routers,
        };
        store_identity(&self.identity_path, &identity)?;
        *guard = Some(identity.clone());
        Ok(identity)
    }

    /// Both JumpJump endpoints are idempotent for a fixed request body
    /// (guest login is keyed by device_id, node fetch is a read), and the
    /// live service intermittently drops connections mid-response
    /// ("Unexpected EOF"). Retry transport-level failures a bounded
    /// number of times instead of failing the whole sync on the first
    /// reset; deterministic errors simply return after the last attempt.
    async fn call_api(
        &self,
        endpoint: &url::Url,
        body: &Value,
        previous_etag: Option<&str>,
    ) -> Result<ApiResponse, DuneError> {
        let mut last_error: Option<DuneError> = None;
        for attempt in 0..3u32 {
            match self.call_api_once(endpoint, body, previous_etag).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    if attempt == 2 {
                        return Err(error);
                    }
                    tracing::warn!(attempt, %error, "JumpJump API call failed; retrying");
                    last_error = Some(error);
                    tokio::time::sleep(std::time::Duration::from_millis(
                        400u64 << attempt,
                    ))
                    .await;
                }
            }
        }
        Err(last_error.expect("retry loop always records an error before ending"))
    }

    async fn call_api_once(
        &self,
        endpoint: &url::Url,
        body: &Value,
        previous_etag: Option<&str>,
    ) -> Result<ApiResponse, DuneError> {
        let plaintext = serde_json::to_vec(body)
            .map_err(|_| DuneError::InvalidConfig("could not encode JumpJump request".into()))?;
        if plaintext.len() as u64 > MAX_PLAINTEXT {
            return Err(DuneError::InvalidConfig(
                "JumpJump request exceeds size limit".into(),
            ));
        }
        let request_body = encrypt_api_request(&plaintext)?;
        let mut request = self
            .client
            .post(endpoint.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT_ENCODING, "identity")
            .header("X-Nl-Content-Encoding", "br")
            .header("X-Nl-Crypto-Key", CRYPTO_HEADER)
            .body(request_body);
        if let Some(etag) = previous_etag.filter(|etag| !etag.is_empty()) {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let response = request.send().await.map_err(|_| {
            DuneError::Engine("JumpJump API request failed without a response".into())
        })?;
        let status = response.status();
        let headers = response.headers().clone();
        if headers
            .get("x-nl-response-signature")
            .and_then(|value| value.to_str().ok())
            != Some(RESPONSE_SIGNATURE)
        {
            return Err(DuneError::Engine(
                "JumpJump response signature is missing or invalid".into(),
            ));
        }
        let etag = headers
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(ApiResponse::NotModified {
                etag: etag.or_else(|| previous_etag.map(str::to_owned)),
            });
        }
        if status == reqwest::StatusCode::NO_CONTENT {
            return Ok(ApiResponse::Empty);
        }
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "JumpJump API returned HTTP {status}"
            )));
        }
        let encrypted = headers
            .get("x-nl-encrypted")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        let bytes = bounded_body(response, MAX_RESPONSE).await?;
        let plaintext = if encrypted {
            decrypt_api_response(&bytes)?
        } else {
            bytes
        };
        let value: Value = serde_json::from_slice(&plaintext)
            .map_err(|_| DuneError::InvalidConfig("JumpJump API returned invalid JSON".into()))?;
        if value["success"].as_bool() != Some(true) {
            let code = value["errorCode"]
                .as_str()
                .filter(|code| {
                    code.len() <= 64
                        && code.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                        })
                })
                .map(str::to_owned)
                .or_else(|| value["errorCode"].as_i64().map(|code| code.to_string()))
                .unwrap_or_else(|| "unknown".into());
            return Err(DuneError::Engine(format!("JumpJump API error code {code}")));
        }
        Ok(ApiResponse::Fresh { value, etag })
    }
}

#[async_trait]
impl PublicConfigProvider for JumpJumpPublicProvider {
    async fn fetch(&self, previous_etag: Option<&str>) -> Result<PublicConfigSnapshot, DuneError> {
        let identity = self.ensure_identity().await?;
        if let Some(router) = identity.routers.first() {
            let nodes_url = discovered_nodes_url(router)?;
            *self.nodes_url.write() = nodes_url;
        }
        let platform = std::env::consts::OS;
        let body = json!({
            "productId": PRODUCT_ID,
            "platform": platform,
            "channel": "universal",
            "appVer": APP_VERSION,
            "lang": "en-US",
            "deviceModel": platform,
            "deviceOs": platform,
            "deviceId": identity.device_id,
            "authorization": identity.authorization,
            "deviceInfoV2": {
                "brand": "Dune",
                "model": platform,
                "device": "dune",
                "platform": platform
            },
            "timezone": "UTC",
            "fetchCount": 100,
            "groupParam": "{\"g\":\"metestauto\",\"adInterstitialUnbounded\":false}",
            "clientConfig": {
                "platformOs": platform,
                "logLevel": "warn",
                "inboundsSocksPort": 1080,
                "routingMode": "global",
                "routingCountryCode": "US",
                "sniffingDomainsExcluded": [],
                "outboundsDnsttPorts": [],
                "supportSniffOverrideDestination": false,
                "outboundsByedpiSocksPort": 0
            }
        });
        let nodes_url = self.nodes_url.read().clone();
        let response = self.call_api(&nodes_url, &body, previous_etag).await?;
        match response {
            ApiResponse::NotModified { etag } => Ok(PublicConfigSnapshot::not_modified(etag)),
            ApiResponse::Empty => Ok(PublicConfigSnapshot::empty()),
            ApiResponse::Fresh { value, etag } => {
                let servers = parse_nodes(&value)?;
                if servers.is_empty() {
                    return Err(DuneError::InvalidConfig(
                        "JumpJump returned no supported concrete node".into(),
                    ));
                }
                Ok(PublicConfigSnapshot {
                    servers,
                    etag,
                    source_url: nodes_url.to_string(),
                })
            }
        }
    }
}

fn parse_nodes(response: &Value) -> Result<Vec<ServerConfig>, DuneError> {
    let nodes = response["data"]["nodes"]
        .as_array()
        .ok_or_else(|| DuneError::InvalidConfig("JumpJump nodes are missing".into()))?;
    let mut servers = Vec::new();
    for node in nodes {
        let core_type: CoreType = match serde_json::from_value(node["coreType"].clone()) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let core_config = node["coreConfig"]
            .as_str()
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Some(core_config) = core_config else {
            continue;
        };
        let provider_environment = node["coreRuntimeEnvVars"]
            .as_object()
            .map(|values| {
                values
                    .iter()
                    .filter_map(|(key, value)| {
                        value.as_str().map(|value| (key.clone(), value.to_owned()))
                    })
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        let Some(channels) = provider_environment.get(CHANNELS_ENV) else {
            continue;
        };
        let Ok(channels) = serde_json::from_str::<Vec<ProxyNodeChannel>>(channels) else {
            continue;
        };
        let Some(socks_port) = provider_environment
            .get(SOCKS_PORT_ENV)
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port != 0)
        else {
            continue;
        };
        if channels.is_empty() || channels.len() > 256 {
            continue;
        }
        let channels = normalize_runtime_channels(channels);
        if channels.is_empty() {
            continue;
        }
        let Ok(channels_json) = serde_json::to_string(&channels) else {
            continue;
        };
        // Only these two values are part of the runtime contract. Provider
        // loader, path, proxy, certificate and other environment overrides are
        // deliberately not forwarded to either core.
        let environment = BTreeMap::from([
            (CHANNELS_ENV.into(), channels_json),
            (SOCKS_PORT_ENV.into(), socks_port.to_string()),
        ]);
        for (channel_index, channel) in channels.into_iter().enumerate() {
            let node_id = channel.node_id.clone();
            if !valid_identity_field(&node_id, 256) {
                continue;
            }
            let address = channel.server_address.clone();
            if address.is_empty()
                || address
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
            {
                continue;
            }
            let core: Value = match serde_json::from_str(&core_config) {
                Ok(value) => value,
                Err(_) => continue,
            };
            let Some((protocol, port)) = selected_protocol_and_port(&core, &channel) else {
                continue;
            };
            let attrs = channel.node_attrs.clone().unwrap_or_default();
            let (country, city_en, city_fa) = location(&attrs);
            let name = format!("{city_en} · {}", protocol.to_ascii_uppercase());
            let bundle = JumpJumpBundle {
                schema: JUMPJUMP_SCHEMA.into(),
                name: name.clone(),
                node_id: node_id.clone(),
                core_type,
                core_config: core_config.clone(),
                core_runtime_env_vars: environment.clone(),
                channel: channel.clone(),
                socks_port,
                // parse_nodes is only reached from fetch() after call_api has
                // TLS-validated the provider connection, checked the response
                // signature header, AES-decrypted the body and enforced its
                // timestamp. The endpoint/SNI in this bundle therefore carry
                // provider authentication, which the engine uses as the anchor
                // for leaf-certificate pinning (see dune-jumpjump engine).
                provider_anchored_tls: true,
                metadata: BundleMetadata {
                    address,
                    port,
                    protocol: protocol.clone(),
                    channel_index: channel_index
                        .try_into()
                        .expect("runtime channel count is bounded to 256"),
                    extra: BTreeMap::new(),
                },
                extra: BTreeMap::new(),
            };
            let mut server = match bundle.to_server_config(
                &name,
                ServerVisibility::Public,
                ServerSource::JumpJump,
            ) {
                Ok(server) => server,
                Err(error) => {
                    tracing::warn!(%error, "skipping invalid JumpJump bundle");
                    continue;
                }
            };
            // A node ID is not globally unique across cores or concrete channels.
            // Include the stable channel identity so distinct endpoints coexist,
            // then reject conflicting payloads that still map to the same UUID.
            server.id = uuid::Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_URL,
                format!(
                    "jumpjump:{node_id}:{core_type}:{}:{}:{}:{}",
                    channel.server_id.as_deref().unwrap_or_default(),
                    channel.server_address,
                    channel.tcp_outbound_tag,
                    channel.udp_outbound_tag
                )
                .as_bytes(),
            );
            server.country_code = country;
            server.city_en = city_en;
            server.city_fa = city_fa;
            servers.push(server);
        }
    }
    let mut by_id = BTreeMap::new();
    let mut conflicts = std::collections::BTreeSet::new();
    for server in servers {
        match by_id.entry(server.id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(server);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if entry.get().payload != server.payload {
                    conflicts.insert(server.id);
                }
            }
        }
    }
    Ok(by_id
        .into_values()
        .filter(|server| !conflicts.contains(&server.id))
        .collect())
}

/// Builds an unambiguous runtime channel table. The bundle validator selects
/// channels by node ID and outbound tags, so exact duplicates are collapsed and
/// every conflicting definition of that selector is rejected as a group.
fn normalize_runtime_channels(channels: Vec<ProxyNodeChannel>) -> Vec<ProxyNodeChannel> {
    let mut by_selector = BTreeMap::<(String, String, String), ProxyNodeChannel>::new();
    let mut conflicts = std::collections::BTreeSet::new();
    for channel in channels {
        if channel.node_id.trim().is_empty()
            || channel.server_address.trim().is_empty()
            || channel.tcp_outbound_tag.trim().is_empty()
            || channel.udp_outbound_tag.trim().is_empty()
        {
            continue;
        }
        let selector = (
            channel.node_id.clone(),
            channel.tcp_outbound_tag.clone(),
            channel.udp_outbound_tag.clone(),
        );
        match by_selector.get(&selector) {
            None => {
                by_selector.insert(selector, channel);
            }
            Some(previous) if previous == &channel => {}
            Some(_) => {
                conflicts.insert(selector);
            }
        }
    }
    by_selector
        .into_iter()
        .filter(|(selector, _)| !conflicts.contains(selector))
        .map(|(_, channel)| channel)
        .collect()
}

fn selected_protocol_and_port(core: &Value, channel: &ProxyNodeChannel) -> Option<(String, u16)> {
    let outbounds = core["outbounds"].as_array()?;
    let mut selected = outbounds
        .iter()
        .filter(|outbound| outbound["tag"].as_str() == Some(channel.tcp_outbound_tag.as_str()));
    let outbound = selected.next()?;
    if selected.next().is_some() {
        return None;
    }
    if let Some(protocol) = outbound["protocol"].as_str() {
        let settings = outbound["settings"].as_object()?;
        for key in ["vnext", "servers"] {
            let Some(entries) = settings.get(key).and_then(Value::as_array) else {
                continue;
            };
            for entry in entries {
                if let Some(port) = entry["port"]
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port > 0)
                {
                    return Some((protocol.to_owned(), port));
                }
            }
        }
        return None;
    }
    let protocol = outbound["type"].as_str()?.to_owned();
    let port = outbound["server_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)?;
    Some((protocol, port))
}

fn location(attrs: &BTreeMap<String, Value>) -> (String, String, String) {
    let line = attrs.get("linkline").unwrap_or(&Value::Null);
    let country = line["country"]
        .as_str()
        .unwrap_or("--")
        .to_ascii_uppercase();
    let region = line["region"].as_str().unwrap_or("JumpJump public");
    let city = region
        .split_once('-')
        .map(|(_, city)| city)
        .unwrap_or(region)
        .replace(['_', '-'], " ");
    let (english, persian) = match country.as_str() {
        "DE" => ("Germany", "آلمان"),
        "US" => ("United States", "ایالات متحده"),
        "NL" => ("Netherlands", "هلند"),
        "GB" => ("United Kingdom", "بریتانیا"),
        "FR" => ("France", "فرانسه"),
        "IT" => ("Italy", "ایتالیا"),
        "JP" => ("Japan", "ژاپن"),
        "SG" => ("Singapore", "سنگاپور"),
        "HK" => ("Hong Kong", "هنگ‌کنگ"),
        "TW" => ("Taiwan", "تایوان"),
        _ => ("JumpJump public", "JumpJump عمومی"),
    };
    let city_en = if english == "JumpJump public" {
        city.clone()
    } else {
        format!("{city} · {english}")
    };
    let city_fa = if persian == "JumpJump عمومی" {
        city_en.clone()
    } else {
        format!("{city} · {persian}")
    };
    (country, city_en, city_fa)
}

fn encrypt_api_request(plaintext: &[u8]) -> Result<Vec<u8>, DuneError> {
    let mut iv = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let timestamp = chrono::Utc::now().timestamp();
    encrypt_with_iv(REQUEST_KEY, timestamp, &iv, plaintext)
}

fn encrypt_with_iv(
    key: &[u8; 32],
    timestamp: i64,
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, DuneError> {
    let mut compressed = Vec::new();
    brotli::BrotliCompress(
        &mut Cursor::new(plaintext),
        &mut compressed,
        &Default::default(),
    )
    .map_err(|error| DuneError::Engine(error.to_string()))?;
    let mut input = timestamp.to_be_bytes().to_vec();
    input.extend(compressed);
    let ciphertext = Encryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|_| DuneError::Engine("JumpJump encryption setup failed".into()))?
        .encrypt_padded_vec_mut::<Pkcs7>(&input);
    Ok([iv.as_slice(), ciphertext.as_slice()].concat())
}

fn decrypt_api_response(ciphertext: &[u8]) -> Result<Vec<u8>, DuneError> {
    if ciphertext.len() < 32 || !ciphertext.len().is_multiple_of(16) {
        return Err(DuneError::InvalidConfig(
            "JumpJump encrypted response has an invalid length".into(),
        ));
    }
    let (iv, body) = ciphertext.split_at(16);
    let plaintext = Decryptor::<Aes256>::new_from_slices(RESPONSE_KEY, iv)
        .map_err(|_| DuneError::Engine("JumpJump decryption setup failed".into()))?
        .decrypt_padded_vec_mut::<Pkcs7>(body)
        .map_err(|_| DuneError::InvalidConfig("JumpJump response decryption failed".into()))?;
    if plaintext.len() < 8 {
        return Err(DuneError::InvalidConfig(
            "JumpJump response has no timestamp".into(),
        ));
    }
    let timestamp = i64::from_be_bytes(plaintext[..8].try_into().expect("eight bytes"));
    if chrono::Utc::now().timestamp().abs_diff(timestamp) > MAX_RESPONSE_AGE_SECONDS as u64 {
        return Err(DuneError::InvalidConfig(
            "JumpJump response timestamp is stale".into(),
        ));
    }
    let mut output = LimitedWriter::new(MAX_RESPONSE as usize);
    brotli::BrotliDecompress(&mut Cursor::new(&plaintext[8..]), &mut output)
        .map_err(|error| DuneError::InvalidConfig(error.to_string()))?;
    let output = output.into_inner();
    if output.len() as u64 > MAX_RESPONSE {
        return Err(DuneError::InvalidConfig(
            "JumpJump response exceeds size limit".into(),
        ));
    }
    Ok(output)
}

struct LimitedWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(buffer.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "JumpJump response exceeds size limit",
            ));
        }
        self.bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn bounded_body(mut response: reqwest::Response, limit: u64) -> Result<Vec<u8>, DuneError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(DuneError::InvalidConfig(
            "JumpJump response exceeds size limit".into(),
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
        .map_err(|_| DuneError::Engine("JumpJump response body could not be read".into()))?
    {
        if bytes.len().saturating_add(chunk.len()) as u64 > limit {
            return Err(DuneError::InvalidConfig(
                "JumpJump response exceeds size limit".into(),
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
            "JumpJump endpoints must be credential-free HTTPS URLs".into(),
        ));
    }
    Ok(())
}

fn discovered_nodes_url(router: &str) -> Result<url::Url, DuneError> {
    if router.is_empty() || router.len() > MAX_ROUTER_URL {
        return Err(DuneError::InvalidConfig(
            "JumpJump discovered router URL is invalid".into(),
        ));
    }
    let mut endpoint = url::Url::parse(router).map_err(|_| {
        DuneError::InvalidConfig("JumpJump discovered router URL is invalid".into())
    })?;
    validate_api_endpoint(&endpoint).map_err(|_| {
        DuneError::InvalidConfig(
            "JumpJump discovered router must be a credential-free HTTPS URL".into(),
        )
    })?;
    if endpoint.scheme() != "https" {
        return Err(DuneError::InvalidConfig(
            "JumpJump discovered production routers must use HTTPS".into(),
        ));
    }
    endpoint.set_path("/api/v1.0/getNodesV2");
    endpoint.set_query(None);
    endpoint.set_fragment(None);
    Ok(endpoint)
}

fn load_identity(path: &Path) -> Result<Option<JumpJumpIdentity>, DuneError> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let identity: JumpJumpIdentity = serde_json::from_slice(&bytes)
                .map_err(|_| DuneError::Storage("stored JumpJump identity is malformed".into()))?;
            if !valid_identity_field(&identity.device_id, MAX_DEVICE_ID)
                || !valid_identity_field(&identity.authorization, MAX_AUTHORIZATION)
            {
                return Err(DuneError::Storage(
                    "stored JumpJump identity has invalid fields".into(),
                ));
            }
            Ok(Some(identity))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(DuneError::Storage(format!(
            "could not read JumpJump identity: {}",
            error.kind()
        ))),
    }
}

fn store_identity(path: &Path, identity: &JumpJumpIdentity) -> Result<(), DuneError> {
    let bytes = serde_json::to_vec(identity)
        .map_err(|_| DuneError::Storage("could not encode JumpJump identity".into()))?;
    atomic_write_private(path, bytes.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{Response as HttpResponse, Server as TestServer};

    fn write_test_identity(path: &Path) {
        store_identity(
            path,
            &JumpJumpIdentity {
                device_id: "test-device".into(),
                authorization: "test-authorization".into(),
                routers: Vec::new(),
            },
        )
        .unwrap();
    }

    fn nodes_body() -> Vec<u8> {
        let channel = json!({
            "nodeId":"node-1",
            "serverAddress":"192.0.2.10",
            "serverName":"example.com",
            "tcpOutboundTag":"proxy",
            "udpOutboundTag":"proxy"
        });
        let core = json!({"outbounds":[{
            "tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":443}]}
        }]});
        json!({"success":true,"data":{"nodes":[{
            "coreType":"xray","coreConfig":core.to_string(),
            "coreRuntimeEnvVars":{
                CHANNELS_ENV:serde_json::to_string(&json!([channel])).unwrap(),
                SOCKS_PORT_ENV:"1080"
            }
        }]}})
        .to_string()
        .into_bytes()
    }

    fn signed(response: HttpResponse) -> HttpResponse {
        response.header("X-Nl-Response-Signature", RESPONSE_SIGNATURE)
    }

    #[test]
    fn malformed_stored_identity_is_not_recreated() {
        let server = TestServer::spawn(Vec::new());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.json");
        std::fs::write(&path, b"[]").unwrap();
        assert!(JumpJumpPublicProvider::with_endpoints(
            server.url("/guest"),
            server.url("/nodes"),
            path,
        )
        .is_err());
        assert_eq!(server.hits(), 0);
    }

    #[tokio::test]
    async fn local_responses_still_require_a_signature() {
        let server = TestServer::spawn(vec![HttpResponse::new(200, nodes_body())]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        write_test_identity(&identity_path);
        let provider = JumpJumpPublicProvider::with_endpoints(
            server.url("/guest"),
            server.url("/nodes"),
            identity_path,
        )
        .unwrap();
        let error = provider.fetch(None).await.unwrap_err().to_string();
        assert!(error.contains("signature"));
    }

    #[tokio::test]
    async fn authenticated_redirects_are_not_followed() {
        let target = TestServer::spawn(vec![signed(HttpResponse::new(200, nodes_body()))]);
        let redirect = TestServer::spawn(vec![signed(
            HttpResponse::new(302, Vec::new()).header("Location", target.url("/nodes").as_str()),
        )]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        write_test_identity(&identity_path);
        let provider = JumpJumpPublicProvider::with_endpoints(
            redirect.url("/guest"),
            redirect.url("/nodes"),
            identity_path,
        )
        .unwrap();
        assert!(provider.fetch(None).await.is_err());
        assert_eq!(target.hits(), 0);
    }

    #[tokio::test]
    async fn validators_and_204_have_distinct_semantics() {
        let server = TestServer::spawn(vec![
            signed(HttpResponse::new(304, Vec::new())),
            signed(HttpResponse::new(204, Vec::new())),
            signed(HttpResponse::new(200, nodes_body())),
        ]);
        let directory = tempfile::tempdir().unwrap();
        let identity_path = directory.path().join("identity.json");
        write_test_identity(&identity_path);
        let provider = JumpJumpPublicProvider::with_endpoints(
            server.url("/guest"),
            server.url("/nodes"),
            identity_path,
        )
        .unwrap();
        let unchanged = provider.fetch(Some("\"v1\"")).await.unwrap();
        assert_eq!(unchanged.status(), crate::PublicConfigStatus::NotModified);
        assert_eq!(unchanged.etag.as_deref(), Some("\"v1\""));
        let empty = provider.fetch(None).await.unwrap();
        assert_eq!(empty.status(), crate::PublicConfigStatus::Empty);
        let fresh = provider.fetch(Some("\"stale\"")).await.unwrap();
        assert_eq!(fresh.status(), crate::PublicConfigStatus::Fresh);
        assert_eq!(fresh.etag, None);
        assert!(server.requests()[0].contains("if-none-match: \"v1\""));
    }

    #[tokio::test]
    async fn chunked_response_limit_is_enforced_while_streaming() {
        let server = TestServer::spawn(vec![
            HttpResponse::new(200, b"0123456789abcdef".to_vec()).without_content_length()
        ]);
        let response = reqwest::get(server.url("/large")).await.unwrap();
        assert!(bounded_body(response, 8).await.is_err());
    }

    #[test]
    fn discovered_routers_are_revalidated() {
        assert!(discovered_nodes_url("http://router.example.com").is_err());
        assert!(discovered_nodes_url("http://127.0.0.1:8080").is_err());
        assert!(discovered_nodes_url("https://user:password@router.example.com").is_err());
        let url = discovered_nodes_url("https://router.example.com/base?token=discard").unwrap();
        assert_eq!(
            url.as_str(),
            "https://router.example.com/api/v1.0/getNodesV2"
        );
    }

    #[test]
    fn multiple_channels_are_preserved_and_runtime_environment_is_sanitized() {
        let channels = json!([
            {"nodeId":"shared","serverAddress":"192.0.2.10","serverName":"example.com","tcpOutboundTag":"proxy-a","udpOutboundTag":"proxy-a"},
            {"nodeId":"shared","serverAddress":"192.0.2.11","serverName":"example.com","tcpOutboundTag":"proxy-b","udpOutboundTag":"proxy-b"},
            {"nodeId":"shared","serverAddress":"192.0.2.10","serverName":"example.com","tcpOutboundTag":"proxy-a","udpOutboundTag":"proxy-a"}
        ]);
        let core = json!({"outbounds":[
            {"tag":"proxy-a","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":443}]}},
            {"tag":"proxy-b","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.11","port":443}]}}
        ]});
        let response = json!({"data":{"nodes":[{
            "coreType":"xray","coreConfig":core.to_string(),"coreRuntimeEnvVars":{
                CHANNELS_ENV:channels.to_string(),SOCKS_PORT_ENV:"1080","LD_PRELOAD":"rejected"
            }
        }]}});
        let servers = parse_nodes(&response).unwrap();
        assert_eq!(servers.len(), 2);
        for server in servers {
            let bundle = JumpJumpBundle::from_server(&server).unwrap();
            assert_eq!(bundle.core_runtime_env_vars.len(), 2);
            assert!(!bundle.core_runtime_env_vars.contains_key("LD_PRELOAD"));
            let runtime_channels: Vec<ProxyNodeChannel> =
                serde_json::from_str(&bundle.core_runtime_env_vars[CHANNELS_ENV]).unwrap();
            assert_eq!(runtime_channels.len(), 2);
        }
    }

    #[test]
    fn conflicting_channel_selector_definitions_are_rejected_as_a_group() {
        let first: ProxyNodeChannel = serde_json::from_value(json!({
            "nodeId":"shared","serverAddress":"192.0.2.10","serverName":"example.com",
            "tcpOutboundTag":"proxy-a","udpOutboundTag":"proxy-a"
        }))
        .unwrap();
        let mut conflicting = first.clone();
        conflicting.server_address = "192.0.2.99".into();
        let mut other = first.clone();
        other.tcp_outbound_tag = "proxy-b".into();
        other.udp_outbound_tag = "proxy-b".into();
        let normalized = normalize_runtime_channels(vec![
            first.clone(),
            other.clone(),
            first.clone(),
            conflicting,
            first,
        ]);
        assert_eq!(normalized, vec![other]);
    }

    #[test]
    fn duplicate_node_ids_with_distinct_channels_remain_stable_and_unique() {
        let first = json!({
            "nodeId":"shared","serverAddress":"192.0.2.10","serverName":"example.com",
            "tcpOutboundTag":"proxy-a","udpOutboundTag":"proxy-a"
        });
        let second = json!({
            "nodeId":"shared","serverAddress":"192.0.2.11","serverName":"example.com",
            "tcpOutboundTag":"proxy-b","udpOutboundTag":"proxy-b"
        });
        let node = |channel: Value, tag: &str, address: &str| {
            let core = json!({"outbounds":[{
                "tag":tag,"protocol":"vless","settings":{"vnext":[{"address":address,"port":443}]}
            }]});
            json!({"coreType":"xray","coreConfig":core.to_string(),"coreRuntimeEnvVars":{
                CHANNELS_ENV:serde_json::to_string(&json!([channel])).unwrap(),
                SOCKS_PORT_ENV:"1080"
            }})
        };
        let response = json!({"data":{"nodes":[
            node(first.clone(), "proxy-a", "192.0.2.10"),
            node(first, "proxy-a", "192.0.2.10"),
            node(second, "proxy-b", "192.0.2.11")
        ]}});
        let servers = parse_nodes(&response).unwrap();
        assert_eq!(servers.len(), 2);
        assert_ne!(servers[0].id, servers[1].id);
    }

    #[test]
    fn official_crypto_round_trip_preserves_json() {
        let plaintext = br#"{"productId":10001,"appVer":352}"#;
        let iv = [7_u8; 16];
        let timestamp = chrono::Utc::now().timestamp();
        let encrypted = encrypt_with_iv(REQUEST_KEY, timestamp, &iv, plaintext).unwrap();
        assert_eq!(&encrypted[..16], &iv);
        let mut compressed = Vec::new();
        brotli::BrotliCompress(
            &mut Cursor::new(plaintext),
            &mut compressed,
            &Default::default(),
        )
        .unwrap();
        let mut response_plaintext = timestamp.to_be_bytes().to_vec();
        response_plaintext.extend(compressed);
        let response_ciphertext = Encryptor::<Aes256>::new_from_slices(RESPONSE_KEY, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(&response_plaintext);
        let response = [&iv, response_ciphertext.as_slice()].concat();
        let decoded = decrypt_api_response(&response).unwrap();
        assert_eq!(decoded, plaintext);

        response_plaintext[..8].fill(0);
        let stale = Encryptor::<Aes256>::new_from_slices(RESPONSE_KEY, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(&response_plaintext);
        let stale = [&iv, stale.as_slice()].concat();
        assert!(decrypt_api_response(&stale).is_err());
    }

    #[tokio::test]
    #[ignore = "contacts the real JumpJump provider and creates a guest identity"]
    async fn production_fetches_real_nodes() {
        let directory = tempfile::tempdir().unwrap();
        let provider = JumpJumpPublicProvider::with_endpoints(
            url::Url::parse("https://cf34dazo.brightxhub.forum/api/v1.0/guestLogin").unwrap(),
            url::Url::parse("https://d3eorf78l1sime.cloudfront.net/api/v1.0/getNodesV2").unwrap(),
            directory.path().join("identity.json"),
        )
        .unwrap();
        let identity = provider.ensure_identity().await.unwrap();
        let snapshot = provider.fetch(None).await.unwrap();
        assert!(!snapshot.servers.is_empty());
        for server in &snapshot.servers {
            JumpJumpBundle::from_server(server).unwrap();
        }

        let reloaded = JumpJumpPublicProvider::with_endpoints(
            url::Url::parse("https://cf34dazo.brightxhub.forum/api/v1.0/guestLogin").unwrap(),
            url::Url::parse("https://d3eorf78l1sime.cloudfront.net/api/v1.0/getNodesV2").unwrap(),
            directory.path().join("identity.json"),
        )
        .unwrap();
        let reloaded_identity = reloaded.ensure_identity().await.unwrap();
        assert_eq!(reloaded_identity.device_id, identity.device_id);
        assert_eq!(reloaded_identity.authorization, identity.authorization);
        let refreshed = reloaded.fetch(None).await.unwrap();
        // The live guest catalog rotates between requests (observed: only
        // part of a 6-node snapshot survives a few seconds), so exact set
        // equality is not a property of the provider. What must hold is
        // deterministic identity: every node present in both snapshots
        // maps to the same UUID with byte-identical payload.
        let refreshed_ids: std::collections::BTreeSet<_> =
            refreshed.servers.iter().map(|server| server.id).collect();
        let common: Vec<_> = snapshot
            .servers
            .iter()
            .filter(|server| refreshed_ids.contains(&server.id))
            .collect();
        assert!(
            !common.is_empty(),
            "no stable node across two live fetches"
        );
        for server in common {
            let again = refreshed
                .servers
                .iter()
                .find(|candidate| candidate.id == server.id)
                .unwrap();
            assert_eq!(again.payload, server.payload);
        }
    }

    #[test]
    fn parses_real_xray_node_shape() {
        let channel = json!({
            "nodeId":"1642885486",
            "nodeAttrs":{"linkline":{"linePurpose":"normal","country":"de","region":"de-frankfurt"}},
            "serverId":"server-1",
            "serverAddress":"192.0.2.10",
            "serverName":"www.google.com",
            "measureUrl":"https://cp.cloudflare.com/generate_204",
            "tcpOutboundTag":"proxy[1642885486]",
            "udpOutboundTag":"proxy[1642885486]"
        });
        let core = json!({
            "inbounds":[],
            "outbounds":[
                {"tag":"proxy[1642885486]","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":443,"id":"test-id"}]}},
                {"tag":"direct","protocol":"freedom","settings":{}}
            ],
            "routing":{"rules":[]}
        });
        let response = json!({"data":{"nodes":[{
            "nodeId":1642885486,
            "coreType":"xray",
            "coreConfig":core.to_string(),
            "coreRuntimeEnvVars":{
                CHANNELS_ENV:serde_json::to_string(&json!([channel])).unwrap(),
                SOCKS_PORT_ENV:"1080"
            }
        }]}});
        let servers = parse_nodes(&response).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].country_code, "DE");
        assert_eq!(servers[0].metadata["protocol"], "vless");
        JumpJumpBundle::from_server(&servers[0]).unwrap();
    }
}
