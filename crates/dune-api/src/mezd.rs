use crate::{Account, AccountBackend, Session};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dune_config::{parse_config, server_from_payload, MasterDnsProfile};
use dune_domain::{
    DuneError, EngineKind, Protocol, ServerConfig, ServerSource, ServerVisibility, UsageTotals,
};
use parking_lot::RwLock;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

const MAX_RESPONSE: u64 = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct MezdBackend {
    client: reqwest::Client,
    base_url: String,
    session_path: PathBuf,
    device_name: String,
    session: Arc<RwLock<SessionState>>,
    operation: Arc<tokio::sync::Mutex<()>>,
}

impl fmt::Debug for MezdBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MezdBackend")
            .field("base_url", &self.base_url)
            .field("session_path", &self.session_path)
            .field("device_name", &self.device_name)
            .field("session", &self.session.read().current)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSession {
    access_token: String,
    session_id: String,
    user_id: String,
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredSession")
            .field("access_token", &"<redacted>")
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Default)]
struct SessionState {
    generation: u64,
    current: Option<StoredSession>,
}

#[derive(Clone)]
struct RequestSession {
    generation: u64,
    session: StoredSession,
}

impl MezdBackend {
    pub fn production() -> Result<Self, DuneError> {
        let base_url =
            std::env::var("DUNE_MEZD_BASE_URL").unwrap_or_else(|_| "https://panel.mezd.ir".into());
        #[cfg(target_os = "android")]
        let session_path = PathBuf::from("/data/user/0/org.dune.client/files/mezd-session.json");
        #[cfg(not(target_os = "android"))]
        let session_path = {
            let data = directories::ProjectDirs::from("org", "Dune", "Dune").ok_or_else(|| {
                DuneError::Storage("application data directory unavailable".into())
            })?;
            data.data_local_dir().join("mezd-session.json")
        };
        let device_name = std::env::var("DUNE_DEVICE_NAME").unwrap_or_else(|_| {
            format!("Dune {} {}", std::env::consts::OS, std::env::consts::ARCH)
        });
        Self::with_base_url(&base_url, session_path, device_name)
    }

    pub fn with_base_url(
        base_url: &str,
        session_path: PathBuf,
        device_name: String,
    ) -> Result<Self, DuneError> {
        let parsed = url::Url::parse(base_url)
            .map_err(|_| DuneError::InvalidConfig("Mezd base URL is invalid".into()))?;
        let loopback = parsed
            .host_str()
            .and_then(|host| host.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
            || parsed.host_str() == Some("localhost");
        if (parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback))
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.path() != "/"
        {
            return Err(DuneError::InvalidConfig(
                "Mezd production base URL must be an HTTPS origin without credentials or paths"
                    .into(),
            ));
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!("Dune/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(45))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let session = load_session(&session_path)?;
        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').into(),
            session_path,
            device_name: device_name.chars().take(80).collect(),
            session: Arc::new(RwLock::new(SessionState {
                generation: 0,
                current: session,
            })),
            operation: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/api/v1{path}", self.base_url)
    }

    fn request_session(&self, authenticated: bool) -> Result<Option<RequestSession>, DuneError> {
        if !authenticated {
            return Ok(None);
        }
        let state = self.session.read();
        let session = state
            .current
            .clone()
            .ok_or(DuneError::AuthenticationExpired)?;
        if session.expires_at <= Utc::now() {
            drop(state);
            let _ = self.clear_session();
            return Err(DuneError::AuthenticationExpired);
        }
        Ok(Some(RequestSession {
            generation: state.generation,
            session,
        }))
    }

    fn clear_session_if_current(&self, generation: u64) -> bool {
        let cleared = {
            let mut state = self.session.write();
            if state.generation == generation && state.current.is_some() {
                state.current = None;
                state.generation = state.generation.wrapping_add(1);
                true
            } else {
                false
            }
        };
        if cleared {
            let _ = remove_session_file(&self.session_path);
        }
        cleared
    }

    fn clear_session(&self) -> Result<(), DuneError> {
        {
            let mut state = self.session.write();
            state.current = None;
            state.generation = state.generation.wrapping_add(1);
        }
        remove_session_file(&self.session_path)
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<Value, DuneError> {
        let request_session = self.request_session(authenticated)?;
        let mut request = self
            .client
            .request(method, self.endpoint(path))
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(session) = request_session.as_ref() {
            request = request.bearer_auth(&session.session.access_token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| DuneError::Engine(format!("Mezd request failed: {error}")))?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            if let Some(session) = request_session {
                self.clear_session_if_current(session.generation);
                return Err(DuneError::AuthenticationExpired);
            }
            return Err(DuneError::BackendUnavailable("Mezd sign-in credentials"));
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            return Err(DuneError::Engine(format!(
                "Mezd rate limit reached{}",
                retry_after
                    .map(|seconds| format!("; retry after {seconds} seconds"))
                    .unwrap_or_default()
            )));
        }
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "Mezd endpoint returned HTTP {status}"
            )));
        }
        let bytes = bounded_body(response).await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| DuneError::InvalidConfig("Mezd returned invalid JSON".into()))
    }

    fn configs_response(&self) -> Result<String, DuneError> {
        self.session
            .read()
            .current
            .as_ref()
            .map(|session| session.user_id.clone())
            .ok_or(DuneError::AuthenticationExpired)
    }
}

#[async_trait]
impl AccountBackend for MezdBackend {
    async fn sign_in(&self, username: &str, password: &str) -> Result<Account, DuneError> {
        let _operation = self.operation.lock().await;
        // A sign-in attempt is also an account transition. Never leave the
        // previous account active if credentials or persistence fail.
        self.clear_session()?;
        let value = self
            .request(
                Method::POST,
                "/app/auth/login",
                Some(json!({
                    "username": username,
                    "password": password,
                    "device_name": self.device_name,
                })),
                false,
            )
            .await?;
        let session = StoredSession {
            access_token: required_string(&value, "access_token")?,
            session_id: required_string(&value, "session_id")?,
            user_id: pointer_string(&value, "/user/id")?,
            expires_at: parse_time(&value, "expires_at")?,
        };
        if session.expires_at <= Utc::now() {
            return Err(DuneError::AuthenticationExpired);
        }
        let account = account_from_user(value.get("user").unwrap_or(&Value::Null))?;
        if account.id != session.user_id {
            return Err(DuneError::InvalidConfig(
                "Mezd login returned inconsistent account identities".into(),
            ));
        }
        store_session(&self.session_path, &session)?;
        let mut state = self.session.write();
        state.current = Some(session);
        state.generation = state.generation.wrapping_add(1);
        drop(state);
        Ok(account)
    }

    async fn sign_out(&self) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        let result = self.request(Method::POST, "/auth/logout", None, true).await;
        let local = self.clear_session();
        match (result, local) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
            (Ok(_), Ok(())) => Ok(()),
        }
    }

    async fn account(&self) -> Result<Account, DuneError> {
        let _operation = self.operation.lock().await;
        let value = self.request(Method::GET, "/auth/me", None, true).await?;
        let account = account_from_user(value.get("user").unwrap_or(&Value::Null))?;
        let mut state = self.session.write();
        let session = state
            .current
            .as_mut()
            .ok_or(DuneError::AuthenticationExpired)?;
        if account.id != session.user_id {
            drop(state);
            let _ = self.clear_session();
            return Err(DuneError::AuthenticationExpired);
        }
        if let Some(session_id) = value.get("session_id").and_then(Value::as_str) {
            session.session_id = session_id.into();
        }
        Ok(account)
    }

    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        let _operation = self.operation.lock().await;
        let user_id = self.configs_response()?;
        let configs = self.request(Method::GET, "/me/configs", None, true).await?;
        parse_private_servers(&configs, &user_id)
    }

    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
        self.private_configs().await
    }

    async fn sessions(&self) -> Result<Vec<Session>, DuneError> {
        let _operation = self.operation.lock().await;
        let value = self
            .request(Method::GET, "/me/sessions", None, true)
            .await?;
        value
            .get("sessions")
            .and_then(Value::as_array)
            .ok_or_else(|| DuneError::InvalidConfig("Mezd sessions list is missing".into()))?
            .iter()
            .map(|session| {
                Ok(Session {
                    id: required_string(session, "id")?,
                    device_name: session
                        .get("device_name")
                        .and_then(Value::as_str)
                        .unwrap_or("Web panel")
                        .into(),
                    current: session
                        .get("current")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    last_active: optional_time(session, "last_active")
                        .or(optional_time(session, "created_at"))
                        .ok_or_else(|| {
                            DuneError::InvalidConfig("Mezd session has no valid timestamp".into())
                        })?,
                })
            })
            .collect()
    }

    async fn revoke_session(&self, id: &str) -> Result<(), DuneError> {
        if Uuid::parse_str(id).is_err() {
            return Err(DuneError::InvalidConfig("invalid session ID".into()));
        }
        let _operation = self.operation.lock().await;
        let current = self
            .session
            .read()
            .current
            .as_ref()
            .is_some_and(|session| session.session_id == id);
        let value = self
            .request(Method::DELETE, &format!("/me/sessions/{id}"), None, true)
            .await?;
        let current = current
            || value
                .get("current_revoked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if current {
            let _ = self.clear_session();
            return Err(DuneError::AuthenticationExpired);
        }
        Ok(())
    }

    async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        self.request(Method::POST, "/me/sessions/revoke-others", None, true)
            .await?;
        Ok(())
    }

    async fn change_password(&self, current: &str, new: &str) -> Result<(), DuneError> {
        let _operation = self.operation.lock().await;
        let result = self
            .request(
                Method::POST,
                "/auth/password",
                Some(json!({"current_password": current, "new_password": new})),
                true,
            )
            .await;
        // The server revokes every session. A lost response must not leave a
        // reusable local token or make the UI appear authenticated.
        let local = self.clear_session();
        match (result, local) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
            (Ok(_), Ok(())) => Ok(()),
        }
    }

    async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
        Err(DuneError::BackendUnavailable("two-factor authentication"))
    }

    async fn subscription_url(&self) -> Result<String, DuneError> {
        let _operation = self.operation.lock().await;
        self.configs_response()?;
        let configs = self.request(Method::GET, "/me/configs", None, true).await?;
        required_string(&configs, "subscription_url")
    }

    async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        Err(DuneError::BackendUnavailable(
            "subscription tokens are immutable and cannot be reset",
        ))
    }
}

fn parse_private_servers(configs: &Value, user_id: &str) -> Result<Vec<ServerConfig>, DuneError> {
    let mut identity = None;
    let mut ids = HashSet::new();
    configs
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| DuneError::InvalidConfig("Mezd server catalog is missing".into()))?
        .iter()
        .map(|item| {
            let uri = required_string(item, "uri")?;
            let protocol = required_string(item, "protocol")?;
            let route = required_string(item, "route")?;
            let name = required_string(item, "name")?;
            let id = Uuid::new_v5(
                &Uuid::NAMESPACE_URL,
                format!("mezd:{user_id}:{protocol}:{route}").as_bytes(),
            );
            if !ids.insert(id) {
                return Err(DuneError::InvalidConfig(
                    "Mezd catalog contains a duplicate protocol/route".into(),
                ));
            }
            if protocol == "masterdnsvpn" {
                if route != "dns" || !uri.starts_with("masterdnsvpn://") {
                    return Err(DuneError::InvalidConfig(
                        "Mezd MasterDnsVPN route or URI is invalid".into(),
                    ));
                }
                let profile = MasterDnsProfile::from_uri(&uri)?;
                let mut metadata = profile.metadata();
                metadata.insert("mezd_route".into(), route);
                metadata.insert("mezd_protocol".into(), protocol);
                metadata.insert("mezd_user_id".into(), user_id.into());
                return Ok(ServerConfig {
                    id,
                    name,
                    country_code: text(item, "country_code", "--"),
                    city_en: text(item, "city_en", "New York"),
                    city_fa: text(item, "city_fa", "نیویورک"),
                    protocol: Protocol::MasterDnsVpn,
                    engine: EngineKind::MasterDnsVpn,
                    visibility: ServerVisibility::Private,
                    source: ServerSource::PrivateBackend,
                    payload: uri,
                    metadata,
                });
            }
            if !matches!(protocol.as_str(), "vless" | "vmess" | "trojan")
                || !matches!(route.as_str(), "direct" | "quick")
            {
                return Err(DuneError::InvalidConfig(
                    "Mezd catalog contains an unsupported protocol or route".into(),
                ));
            }
            let uuid = validate_xray_link(&uri, &protocol, &route)?;
            if let Some(expected) = identity {
                if expected != uuid {
                    return Err(DuneError::InvalidConfig(
                        "Mezd catalog mixes different service UUIDs".into(),
                    ));
                }
            } else {
                identity = Some(uuid);
            }
            let mut server = server_from_payload(
                &uri,
                ServerVisibility::Private,
                ServerSource::PrivateBackend,
            )?;
            server.id = id;
            server.name = name;
            server.country_code = text(item, "country_code", "--");
            server.city_en = text(item, "city_en", "New York");
            server.city_fa = text(item, "city_fa", "نیویورک");
            server.metadata.insert("mezd_route".into(), route);
            server.metadata.insert("mezd_protocol".into(), protocol);
            server
                .metadata
                .insert("mezd_user_id".into(), user_id.into());
            Ok(server)
        })
        .collect()
}

fn validate_xray_link(uri: &str, protocol: &str, route: &str) -> Result<Uuid, DuneError> {
    let parsed = parse_config(uri)?;
    let expected_protocol = match protocol {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        _ => {
            return Err(DuneError::InvalidConfig(
                "unsupported Mezd Xray protocol".into(),
            ))
        }
    };
    if parsed.engine != EngineKind::Xray || parsed.protocol != expected_protocol {
        return Err(DuneError::InvalidConfig(
            "Mezd protocol does not match its URI".into(),
        ));
    }
    let outbound = parsed
        .xray_outbound
        .as_ref()
        .ok_or_else(|| DuneError::InvalidConfig("Mezd Xray outbound is missing".into()))?;
    let credential = if protocol == "trojan" {
        outbound.pointer("/settings/servers/0/password")
    } else {
        outbound.pointer("/settings/vnext/0/users/0/id")
    }
    .and_then(Value::as_str)
    .ok_or_else(|| DuneError::InvalidConfig("Mezd service UUID is missing".into()))?;
    let uuid = Uuid::parse_str(credential)
        .map_err(|_| DuneError::InvalidConfig("Mezd service UUID is invalid".into()))?;
    // The share-link parser always downgrades allowInsecure to false and
    // defaults a missing TLS block to insecure below, so inspect the raw URI
    // too: an explicit allowInsecure request is rejected on every route, not
    // silently rewritten. VMess URIs are opaque base64 here; the stream
    // check below still covers them.
    if let Ok(url) = url::Url::parse(uri) {
        if url.query_pairs().any(|(key, value)| {
            key.eq_ignore_ascii_case("allowInsecure") && !matches!(value.as_ref(), "0" | "false")
        }) {
            return Err(DuneError::InvalidConfig(
                "Mezd config must not request insecure TLS".into(),
            ));
        }
    }
    if protocol == "vless" {
        // Server-issued VLESS over WebSocket uses encryption=none and no
        // TCP flow; anything else cannot work on this transport and would
        // only fail later inside Xray.
        let user = outbound.pointer("/settings/vnext/0/users/0");
        if let Some(encryption) = user
            .and_then(|user| user.get("encryption"))
            .and_then(Value::as_str)
        {
            if encryption != "none" {
                return Err(DuneError::InvalidConfig(
                    "Mezd VLESS config must use encryption=none".into(),
                ));
            }
        }
        if user
            .and_then(|user| user.get("flow"))
            .and_then(Value::as_str)
            .is_some_and(|flow| !flow.is_empty())
        {
            return Err(DuneError::InvalidConfig(
                "Mezd VLESS WebSocket config must not carry a TCP flow".into(),
            ));
        }
    }
    let stream = outbound
        .get("streamSettings")
        .cloned()
        .unwrap_or(Value::Null);
    let tls_name = stream
        .pointer("/tlsSettings/serverName")
        .and_then(Value::as_str);
    let websocket_host = stream
        .pointer("/wsSettings/headers/Host")
        .and_then(Value::as_str);
    let path = stream
        .pointer("/wsSettings/path")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let insecure = stream
        .pointer("/tlsSettings/allowInsecure")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let transport_ok = stream.get("network").and_then(Value::as_str) == Some("ws")
        && stream.get("security").and_then(Value::as_str) == Some("tls")
        && parsed.port == 443
        && path.starts_with('/')
        && path.len() >= 2
        && !insecure;
    if route == "quick" {
        // Client SNI and WebSocket Host are the current random Quick
        // hostname; mapping it to the t.go.mezd.ir upstream is
        // cloudflared's job, never the client's.
        let valid_quick_host = parsed
            .address
            .strip_suffix(".trycloudflare.com")
            .is_some_and(|prefix| {
                !prefix.is_empty()
                    && prefix.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && label
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                    })
            });
        if !valid_quick_host
            || !transport_ok
            || tls_name != Some(parsed.address.as_str())
            || websocket_host != Some(parsed.address.as_str())
        {
            return Err(DuneError::InvalidConfig(
                "Mezd Quick config must use TLS WebSocket with matching quick Host/SNI".into(),
            ));
        }
    } else if !transport_ok
        || tls_name.is_some_and(|name| name != parsed.address)
        || websocket_host.is_some_and(|host| !host.is_empty() && host != parsed.address)
    {
        // Direct: a missing SNI/Host defaults to the dial address in Xray
        // and is accepted, but a present mismatched value is rejected.
        return Err(DuneError::InvalidConfig(
            "Mezd Direct config must use TLS WebSocket on port 443 with matching Host/SNI".into(),
        ));
    }
    Ok(uuid)
}

fn account_from_user(user: &Value) -> Result<Account, DuneError> {
    // Present-but-invalid counters must not degrade into a silent zero or an
    // unlimited quota; an absent field keeps the tolerant default.
    let quota = strict_u64(user, "quota_bytes")?.unwrap_or(0);
    let used = strict_u64(user, "used_bytes")?.unwrap_or(0);
    Ok(Account {
        id: required_string(user, "id")?,
        display_name: required_string(user, "username")?,
        plan_name: "Mezd".into(),
        member_since: optional_time(user, "created_at"),
        expires_at: optional_time(user, "expires_at"),
        quota_bytes: (quota > 0).then_some(quota),
        cycle_usage: Some(UsageTotals::total_only(used)),
    })
}

fn text(value: &Value, key: &str, fallback: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
        .into()
}

fn required_string(value: &Value, key: &str) -> Result<String, DuneError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| DuneError::InvalidConfig(format!("Mezd response is missing {key}")))
}

fn strict_u64(value: &Value, key: &str) -> Result<Option<u64>, DuneError> {
    match value.get(key) {
        None => Ok(None),
        Some(raw) => raw
            .as_u64()
            .map(Some)
            .ok_or_else(|| DuneError::InvalidConfig(format!("Mezd response has invalid {key}"))),
    }
}

fn pointer_string(value: &Value, pointer: &str) -> Result<String, DuneError> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| DuneError::InvalidConfig(format!("Mezd response is missing {pointer}")))
}

fn parse_time(value: &Value, key: &str) -> Result<DateTime<Utc>, DuneError> {
    optional_time(value, key)
        .ok_or_else(|| DuneError::InvalidConfig(format!("Mezd response has invalid {key}")))
}

fn optional_time(value: &Value, key: &str) -> Option<DateTime<Utc>> {
    value
        .get(key)
        .and_then(Value::as_str)
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc))
}

async fn bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, DuneError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE)
    {
        return Err(DuneError::InvalidConfig(
            "Mezd response is too large".into(),
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| DuneError::Engine(error.to_string()))?
    {
        if (bytes.len() as u64).saturating_add(chunk.len() as u64) > MAX_RESPONSE {
            return Err(DuneError::InvalidConfig(
                "Mezd response is too large".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn load_session(path: &Path) -> Result<Option<StoredSession>, DuneError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(DuneError::Storage(
                "stored Mezd session must not be a symbolic link".into(),
            ))
        }
        Ok(_) =>
        {
            #[cfg(unix)]
            if let Some(parent) = path.parent() {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                    .map_err(|error| DuneError::Storage(error.to_string()))?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(DuneError::Storage(error.to_string())),
    }
    match std::fs::read(path) {
        Ok(bytes) => {
            let session: StoredSession = serde_json::from_slice(&bytes)
                .map_err(|error| DuneError::Storage(error.to_string()))?;
            if session.access_token.is_empty()
                || session.session_id.is_empty()
                || session.user_id.is_empty()
            {
                return Err(DuneError::Storage(
                    "stored Mezd session is incomplete".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|error| DuneError::Storage(error.to_string()))?;
            }
            if session.expires_at <= Utc::now() {
                remove_session_file(path)?;
                Ok(None)
            } else {
                Ok(Some(session))
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(DuneError::Storage(error.to_string())),
    }
}

fn remove_session_file(path: &Path) -> Result<(), DuneError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(DuneError::Storage(error.to_string())),
    }
}

fn store_session(path: &Path, session: &StoredSession) -> Result<(), DuneError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| DuneError::Storage(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| DuneError::Storage(error.to_string()))?;
        }
    }
    let temporary = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    let bytes =
        serde_json::to_vec(session).map_err(|error| DuneError::Storage(error.to_string()))?;
    let write = (|| -> Result<(), DuneError> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        std::io::Write::write_all(&mut file, bytes.as_slice())
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        std::io::Write::flush(&mut file).map_err(|error| DuneError::Storage(error.to_string()))?;
        file.sync_all()
            .map_err(|error| DuneError::Storage(error.to_string()))?;
        std::fs::rename(&temporary, path).map_err(|error| DuneError::Storage(error.to_string()))?;
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    write
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use dune_config::MASTERDNSVPN_SCHEMA;

    fn direct(uuid: &str) -> String {
        format!("vless://{uuid}@go.mezd.ir:443?security=tls&type=ws&path=%2Fws&sni=go.mezd.ir&host=go.mezd.ir#direct")
    }

    fn quick(uuid: &str, host: &str) -> String {
        format!("vless://{uuid}@{host}:443?security=tls&type=ws&path=%2Fws&sni={host}&host={host}#quick")
    }

    #[test]
    fn masterdns_is_not_misclassified_as_xray() {
        let payload = json!({
            "schema": MASTERDNSVPN_SCHEMA,
            "domains": ["d.mezd.ir"],
            "resolvers": ["203.0.113.10:23456"],
            "encryption": {"id": 5, "key": "a".repeat(32)}
        });
        let uri = format!(
            "masterdnsvpn://{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string())
        );
        let configs = json!({"servers":[{
            "name":"alice MasterDnsVPN Direct","uri":uri,"protocol":"masterdnsvpn","route":"dns",
            "country_code":"US","city_en":"New York","city_fa":"نیویورک"
        }]});
        let servers = parse_private_servers(&configs, "alice-id").unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].engine, EngineKind::MasterDnsVpn);
        assert_eq!(servers[0].protocol, Protocol::MasterDnsVpn);
        assert_eq!(servers[0].visibility, ServerVisibility::Private);
        assert_eq!(servers[0].metadata["address"], "203.0.113.10");
    }

    #[test]
    fn xray_ids_are_stable_across_quick_hostname_changes() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        let first = json!({"servers":[{
            "name":"alice VLESS Quick","uri":quick(uuid, "old.trycloudflare.com"),
            "protocol":"vless","route":"quick","country_code":"US","city_en":"New York","city_fa":"نیویورک"
        }]});
        let mut second = first.clone();
        second["servers"][0]["uri"] = json!(quick(uuid, "new.trycloudflare.com"));
        let first = parse_private_servers(&first, "alice-id").unwrap();
        let second = parse_private_servers(&second, "alice-id").unwrap();
        assert_eq!(first[0].id, second[0].id);
        assert_eq!(first[0].visibility, ServerVisibility::Private);
    }

    #[test]
    fn quick_requires_matching_tls_and_websocket_hostnames() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        for uri in [
            quick(uuid, "quick.example.com"),
            quick(uuid, "quick.trycloudflare.com").replace("security=tls", "security=none"),
            quick(uuid, "quick.trycloudflare.com").replace("type=ws", "type=tcp"),
            quick(uuid, "quick.trycloudflare.com")
                .replace("sni=quick.trycloudflare.com", "sni=t.go.mezd.ir"),
            quick(uuid, "quick.trycloudflare.com")
                .replace("host=quick.trycloudflare.com", "host=t.go.mezd.ir"),
            quick(uuid, "quick.trycloudflare.com").replace("path=%2Fws", "path="),
            quick(uuid, "quick.trycloudflare.com").replace("#quick", "&allowInsecure=1#quick"),
            quick(uuid, "bad..label.trycloudflare.com"),
        ] {
            let configs =
                json!({"servers":[{"name":"quick","uri":uri,"protocol":"vless","route":"quick"}]});
            assert!(
                parse_private_servers(&configs, "alice-id").is_err(),
                "accepted {uri}"
            );
        }
    }

    #[test]
    fn catalog_rejects_uuid_switches_protocol_mismatches_and_duplicates() {
        let alice = "00000000-0000-0000-0000-000000000001";
        let bob = "00000000-0000-0000-0000-000000000002";
        let mixed = json!({"servers":[
            {"name":"direct","uri":direct(alice),"protocol":"vless","route":"direct"},
            {"name":"other","uri":quick(bob, "quick.trycloudflare.com"),"protocol":"vless","route":"quick"}
        ]});
        assert!(parse_private_servers(&mixed, "alice-id").is_err());

        let mismatch = json!({"servers":[{"name":"bad","uri":direct(alice),"protocol":"trojan","route":"direct"}]});
        assert!(parse_private_servers(&mismatch, "alice-id").is_err());

        let duplicate = json!({"servers":[
            {"name":"one","uri":direct(alice),"protocol":"vless","route":"direct"},
            {"name":"two","uri":direct(alice),"protocol":"vless","route":"direct"}
        ]});
        assert!(parse_private_servers(&duplicate, "alice-id").is_err());
    }

    #[test]
    fn account_exposes_total_without_claiming_directional_counters() {
        let account = account_from_user(&json!({
            "id":"alice-id", "username":"alice", "quota_bytes":1000, "used_bytes":125
        }))
        .unwrap();
        assert_eq!(account.cycle_total_bytes(), 125);
        assert!(account.directional_cycle_usage().is_none());
    }

    fn vmess_uri(uuid: &str, host: &str, path: &str) -> String {
        let payload = json!({
            "v":"2","ps":"test","add":host,"port":"443","id":uuid,"aid":"0",
            "scy":"auto","net":"ws","type":"none","host":host,"path":path,
            "tls":"tls","sni":host
        });
        format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(payload.to_string())
        )
    }

    fn trojan_uri(uuid: &str, host: &str, path: &str) -> String {
        format!("trojan://{uuid}@{host}:443?encryption=none&security=tls&type=ws&path=%2F{path}&sni={host}&host={host}#trojan")
    }

    #[test]
    fn vmess_and_trojan_direct_and_quick_are_accepted() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        let quick_host = "abc123.trycloudflare.com";
        let configs = json!({"servers":[
            {"name":"vmess direct","uri":vmess_uri(uuid, "go.mezd.ir", "/vmess"),"protocol":"vmess","route":"direct"},
            {"name":"vmess quick","uri":vmess_uri(uuid, quick_host, "/vmess"),"protocol":"vmess","route":"quick"},
            {"name":"trojan direct","uri":trojan_uri(uuid, "go.mezd.ir", "trojan"),"protocol":"trojan","route":"direct"},
            {"name":"trojan quick","uri":trojan_uri(uuid, quick_host, "trojan"),"protocol":"trojan","route":"quick"}
        ]});
        let servers = parse_private_servers(&configs, "alice-id").unwrap();
        assert_eq!(servers.len(), 4);
        assert!(servers
            .iter()
            .all(|server| server.engine == EngineKind::Xray));
        assert_eq!(servers[0].protocol, Protocol::Vmess);
        assert_eq!(servers[2].protocol, Protocol::Trojan);
    }

    #[test]
    fn direct_rejects_mismatched_sni_host_port_and_insecure_tls() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        let with_sni_host = format!("vless://{uuid}@go.mezd.ir:443?encryption=none&security=tls&type=ws&path=%2Fws&sni=go.mezd.ir&host=go.mezd.ir#direct");
        for uri in [
            with_sni_host.replace("sni=go.mezd.ir", "sni=other.example.com"),
            with_sni_host.replace("host=go.mezd.ir", "host=t.go.mezd.ir"),
            with_sni_host.replace("@go.mezd.ir:443", "@go.mezd.ir:8443"),
            with_sni_host.replace("security=tls", "security=none"),
            with_sni_host.replace("type=ws", "type=tcp"),
            with_sni_host.replace("#direct", "&allowInsecure=1#direct"),
            with_sni_host.replace("encryption=none", "encryption=aes-128-gcm"),
            with_sni_host.replace("#direct", "&flow=xtls-rprx-vision#direct"),
            // Missing both SNI and Host is only tolerated on Direct.
            quick(uuid, "quick.trycloudflare.com")
                .replace("&sni=quick.trycloudflare.com", "")
                .replace("&host=quick.trycloudflare.com", ""),
        ] {
            let route = if uri.contains("trycloudflare") {
                "quick"
            } else {
                "direct"
            };
            let configs =
                json!({"servers":[{"name":"bad","uri":uri,"protocol":"vless","route":route}]});
            assert!(
                parse_private_servers(&configs, "alice-id").is_err(),
                "accepted {uri}"
            );
        }
        // Direct without SNI/Host still defaults to the dial address in
        // Xray, so the historically issued shape remains usable.
        let configs = json!({"servers":[
            {"name":"direct","uri":direct(uuid),"protocol":"vless","route":"direct"}
        ]});
        assert!(parse_private_servers(&configs, "alice-id").is_ok());
    }

    #[test]
    fn server_ids_are_isolated_per_account() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        let configs = json!({"servers":[
            {"name":"direct","uri":direct(uuid),"protocol":"vless","route":"direct"}
        ]});
        let alice = parse_private_servers(&configs, "alice-id").unwrap();
        let bob = parse_private_servers(&configs, "bob-id").unwrap();
        assert_ne!(alice[0].id, bob[0].id);
    }

    #[test]
    fn account_rejects_present_but_invalid_counters() {
        for user in [
            json!({"id":"alice-id","username":"alice","quota_bytes":-1}),
            json!({"id":"alice-id","username":"alice","used_bytes":"100"}),
        ] {
            assert!(account_from_user(&user).is_err());
        }
    }

    #[test]
    fn session_debug_redacts_bearer_token() {
        let session = StoredSession {
            access_token: "very-secret-token".into(),
            session_id: "session".into(),
            user_id: "user".into(),
            expires_at: Utc::now(),
        };
        let debug = format!("{session:?}");
        assert!(!debug.contains("very-secret-token"));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn stale_401_cannot_clear_a_newer_session() {
        let backend = MezdBackend::with_base_url(
            "http://127.0.0.1:1/",
            std::env::temp_dir().join(format!("dune-test-{}.json", Uuid::new_v4())),
            "test".into(),
        )
        .unwrap();
        backend.session.write().current = Some(StoredSession {
            access_token: "old".into(),
            session_id: "old".into(),
            user_id: "old".into(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        });
        let stale = backend.request_session(true).unwrap().unwrap();
        backend.session.write().current = Some(StoredSession {
            access_token: "new".into(),
            session_id: "new".into(),
            user_id: "new".into(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        });
        backend.session.write().generation = stale.generation + 1;
        assert!(!backend.clear_session_if_current(stale.generation));
        assert_eq!(
            backend
                .session
                .read()
                .current
                .as_ref()
                .unwrap()
                .access_token,
            "new"
        );
    }
}
