use dune_domain::{DuneError, EngineKind, Protocol, ServerConfig, ServerSource, ServerVisibility};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

pub const SCHEMA: &str = "dune.jumpjump.v1";
pub const CHANNELS_ENV: &str = "XVPN_PROXY_NODE_CHANNELS";
pub const SOCKS_PORT_ENV: &str = "XVPN_INBOUNDS_SOCKS_PORT";
const MAX_CHANNELS_ENV_BYTES: usize = 1024 * 1024;
const MAX_RUNTIME_CHANNELS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoreType {
    Xray,
    Singbox,
}

impl std::fmt::Display for CoreType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Xray => "xray",
            Self::Singbox => "singbox",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNodeChannel {
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_attrs: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measure_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    pub server_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_purpose: Option<String>,
    pub tcp_outbound_tag: String,
    pub udp_outbound_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_urls: Option<BTreeMap<String, String>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleMetadata {
    pub address: String,
    pub port: u16,
    pub protocol: String,
    #[serde(rename = "channelIndex")]
    pub channel_index: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JumpJumpBundle {
    pub schema: String,
    pub name: String,
    pub node_id: String,
    pub core_type: CoreType,
    pub core_config: String,
    pub core_runtime_env_vars: BTreeMap<String, String>,
    pub channel: ProxyNodeChannel,
    pub socks_port: u16,
    /// Provenance marker set only when this bundle was constructed by the
    /// JumpJump public provider from an authenticated (TLS-validated,
    /// signature-header-checked, AES-decrypted, freshness-checked) guest API
    /// response. The engine may use provider-anchored certificate pinning for
    /// such bundles; manually imported bundles keep strict CA validation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub provider_anchored_tls: bool,
    pub metadata: BundleMetadata,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

pub fn parse(input: &str) -> Result<JumpJumpBundle, DuneError> {
    let bundle: JumpJumpBundle =
        serde_json::from_str(input).map_err(|_| invalid("invalid JumpJump bundle JSON"))?;
    bundle.validate()?;
    Ok(bundle)
}

impl JumpJumpBundle {
    pub fn parse(input: &str) -> Result<Self, DuneError> {
        parse(input)
    }

    /// Returns the complete core configuration, without reducing or altering its outbounds.
    pub fn core(&self) -> Result<Value, DuneError> {
        let core: Value = serde_json::from_str(&self.core_config)
            .map_err(|_| invalid("coreConfig is not valid JSON"))?;
        let object = core
            .as_object()
            .ok_or_else(|| invalid("coreConfig must be a JSON object"))?;
        let outbounds = object
            .get("outbounds")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("coreConfig.outbounds must be an array"))?;
        if !outbounds.iter().all(Value::is_object) {
            return Err(invalid("every core outbound must be an object"));
        }
        Ok(core)
    }

    /// Number of original local listeners which need replacement ports.
    /// JumpJump's sing-box TUN inbound is deliberately not rebound or retained.
    pub fn original_inbound_count(&self) -> Result<usize, DuneError> {
        let core = self.core()?;
        let Some(inbounds) = core.get("inbounds") else {
            return Ok(0);
        };
        let inbounds = inbounds
            .as_array()
            .ok_or_else(|| invalid("coreConfig.inbounds must be an array"))?;
        Ok(inbounds
            .iter()
            .filter(|inbound| {
                let kind = match self.core_type {
                    CoreType::Xray => inbound.get("protocol"),
                    CoreType::Singbox => inbound.get("type"),
                }
                .and_then(Value::as_str);
                kind != Some("tun")
            })
            .count())
    }

    pub fn from_server(server: &ServerConfig) -> Result<Self, DuneError> {
        if server.engine != EngineKind::JumpJump {
            return Err(invalid("server is not a JumpJump server"));
        }
        parse(&server.payload)
    }

    /// Serializes the complete bundle as the server payload. No core credentials are
    /// copied into the server metadata or into error messages.
    pub fn to_server_config(
        &self,
        name: impl Into<String>,
        visibility: ServerVisibility,
        source: ServerSource,
    ) -> Result<ServerConfig, DuneError> {
        self.validate()?;
        let payload = serde_json::to_string(self)
            .map_err(|_| invalid("JumpJump bundle could not be serialized"))?;
        let mut metadata = BTreeMap::new();
        metadata.insert("address".into(), self.metadata.address.clone());
        metadata.insert("port".into(), self.metadata.port.to_string());
        metadata.insert("protocol".into(), self.metadata.protocol.clone());
        metadata.insert("node_id".into(), self.node_id.clone());
        metadata.insert(
            "channel_index".into(),
            self.metadata.channel_index.to_string(),
        );
        metadata.insert(
            "tcp_outbound_tag".into(),
            self.channel.tcp_outbound_tag.clone(),
        );
        metadata.insert(
            "udp_outbound_tag".into(),
            self.channel.udp_outbound_tag.clone(),
        );
        Ok(ServerConfig {
            id: Uuid::new_v5(&Uuid::NAMESPACE_URL, payload.as_bytes()),
            name: name.into(),
            country_code: "--".into(),
            city_en: String::new(),
            city_fa: String::new(),
            protocol: Protocol::JumpJump,
            engine: EngineKind::JumpJump,
            visibility,
            source,
            payload,
            metadata,
        })
    }

    pub fn validate(&self) -> Result<(), DuneError> {
        if self.schema != SCHEMA {
            return Err(invalid("unsupported JumpJump bundle schema"));
        }
        if self.name.trim().is_empty() || self.node_id.trim().is_empty() {
            return Err(invalid("bundle name and nodeId must be non-empty"));
        }
        if self.socks_port == 0 {
            return Err(invalid("socksPort must be between 1 and 65535"));
        }
        if self.metadata.address.trim().is_empty() || self.metadata.port == 0 {
            return Err(invalid("metadata address and port are invalid"));
        }
        if self.channel.node_id.trim().is_empty()
            || self.channel.server_address.trim().is_empty()
            || self.channel.tcp_outbound_tag.trim().is_empty()
            || self.channel.udp_outbound_tag.trim().is_empty()
        {
            return Err(invalid("selected channel has an empty required field"));
        }
        if self.channel.node_id != self.node_id {
            return Err(invalid(
                "selected channel does not belong to the bundle node",
            ));
        }

        // This map crosses a process/JNI boundary. Never pass provider-controlled
        // loader, path, proxy, certificate, or other process environment overrides
        // to a core. These are the only two variables understood by the JumpJump
        // runtime contract.
        if self.core_runtime_env_vars.len() != 2
            || self
                .core_runtime_env_vars
                .keys()
                .any(|key| !matches!(key.as_str(), CHANNELS_ENV | SOCKS_PORT_ENV))
            || self
                .core_runtime_env_vars
                .values()
                .any(|value| value.contains('\0'))
        {
            return Err(invalid(
                "core runtime environment contains unsupported variables",
            ));
        }

        let channels = self
            .core_runtime_env_vars
            .get(CHANNELS_ENV)
            .ok_or_else(|| invalid("core runtime channels are missing"))?;
        if channels.len() > MAX_CHANNELS_ENV_BYTES {
            return Err(invalid("core runtime channels are too large"));
        }
        let channels: Vec<ProxyNodeChannel> = serde_json::from_str(channels)
            .map_err(|_| invalid("core runtime channels are not valid JSON"))?;
        if channels.is_empty() || channels.len() > MAX_RUNTIME_CHANNELS {
            return Err(invalid("core runtime channels have an invalid size"));
        }
        if channels.iter().any(|channel| {
            channel.node_id.trim().is_empty()
                || channel.server_address.trim().is_empty()
                || channel.tcp_outbound_tag.trim().is_empty()
                || channel.udp_outbound_tag.trim().is_empty()
        }) {
            return Err(invalid("core runtime channels contain an invalid channel"));
        }
        let mut matching_channels = channels.iter().filter(|channel| {
            channel.node_id == self.channel.node_id
                && channel.tcp_outbound_tag == self.channel.tcp_outbound_tag
                && channel.udp_outbound_tag == self.channel.udp_outbound_tag
        });
        if matching_channels.next() != Some(&self.channel) || matching_channels.next().is_some() {
            return Err(invalid(
                "selected channel is not uniquely present in core runtime channels",
            ));
        }

        let socks_port = self
            .core_runtime_env_vars
            .get(SOCKS_PORT_ENV)
            .ok_or_else(|| invalid("core runtime SOCKS port is missing"))?;
        if socks_port.is_empty()
            || socks_port.len() > 5
            || !socks_port.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(invalid("core runtime SOCKS port is invalid"));
        }
        let env_socks_port = socks_port
            .parse::<u16>()
            .map_err(|_| invalid("core runtime SOCKS port is invalid"))?;
        if env_socks_port == 0 || env_socks_port != self.socks_port {
            return Err(invalid("core runtime SOCKS port does not match socksPort"));
        }

        let core = self.core()?;
        let outbounds = core["outbounds"].as_array().expect("validated array");
        if let Some(direct) = find_outbound(outbounds, "direct") {
            let kind = match self.core_type {
                CoreType::Singbox => direct.get("type"),
                CoreType::Xray => direct.get("protocol"),
            }
            .and_then(Value::as_str);
            if !matches!(kind, Some("direct" | "freedom")) {
                return Err(invalid(
                    "the reserved direct outbound tag must have direct semantics",
                ));
            }
        }
        let tcp = find_outbound(outbounds, &self.channel.tcp_outbound_tag)
            .ok_or_else(|| invalid("selected TCP outbound is missing"))?;
        find_outbound(outbounds, &self.channel.udp_outbound_tag)
            .ok_or_else(|| invalid("selected UDP outbound is missing"))?;

        if !is_metadata_free_outbound(self.core_type, tcp) {
            let (address, port) = outbound_address(self.core_type, tcp)
                .ok_or_else(|| invalid("selected TCP outbound has no valid remote endpoint"))?;
            if address != self.metadata.address || port != self.metadata.port {
                return Err(invalid(
                    "metadata does not match the selected TCP outbound endpoint",
                ));
            }
        }
        Ok(())
    }
}

fn find_outbound<'a>(outbounds: &'a [Value], tag: &str) -> Option<&'a Value> {
    outbounds
        .iter()
        .find(|outbound| outbound.get("tag").and_then(Value::as_str) == Some(tag))
}

fn is_metadata_free_outbound(core_type: CoreType, outbound: &Value) -> bool {
    let kind = match core_type {
        CoreType::Singbox => outbound.get("type"),
        CoreType::Xray => outbound.get("protocol"),
    }
    .and_then(Value::as_str)
    .unwrap_or("");
    matches!(kind, "direct" | "freedom" | "block" | "blackhole" | "dns")
}

fn outbound_address(core_type: CoreType, outbound: &Value) -> Option<(String, u16)> {
    match core_type {
        CoreType::Singbox => {
            let address = outbound.get("server")?.as_str()?;
            let port = valid_port(outbound.get("server_port")?.as_u64()?)?;
            Some((address.to_owned(), port))
        }
        CoreType::Xray => {
            let settings = outbound.get("settings")?.as_object()?;
            for key in ["vnext", "servers"] {
                let Some(entries) = settings.get(key).and_then(Value::as_array) else {
                    continue;
                };
                for entry in entries {
                    let Some(address) = entry.get("address").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(port) = entry
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(valid_port)
                    else {
                        continue;
                    };
                    return Some((address.to_owned(), port));
                }
            }
            None
        }
    }
}

fn valid_port(port: u64) -> Option<u16> {
    if (1..=u64::from(u16::MAX)).contains(&port) {
        Some(port as u16)
    } else {
        None
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn invalid(message: impl Into<String>) -> DuneError {
    DuneError::InvalidConfig(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bundle(core_type: CoreType) -> JumpJumpBundle {
        let core = match core_type {
            CoreType::Singbox => json!({
                "inbounds": [
                    {"type":"tun","tag":"tun-in"},
                    {"type":"mixed","tag":"original","listen":"0.0.0.0","listen_port":1080}
                ],
                "outbounds": [
                    {"tag":"tcp","type":"vless","server":"192.0.2.10","server_port":443},
                    {"tag":"udp","type":"vless","server":"192.0.2.11","server_port":8443}
                ]
            }),
            CoreType::Xray => json!({
                "inbounds": [{"tag":"original","listen":"0.0.0.0","port":1080}],
                "outbounds": [
                    {"tag":"tcp","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":443}]}},
                    {"tag":"udp","protocol":"vless","settings":{"servers":[{"address":"192.0.2.11","port":8443}]}}
                ]
            }),
        };
        let channel = json!({
            "nodeId":"node-1",
            "serverAddress":"192.0.2.1",
            "serverName":"test",
            "tcpOutboundTag":"tcp",
            "udpOutboundTag":"udp",
            "customChannelField":{"preserved":true}
        });
        let env = BTreeMap::from([
            (
                CHANNELS_ENV.into(),
                serde_json::to_string(&json!([channel])).unwrap(),
            ),
            (SOCKS_PORT_ENV.into(), "1080".into()),
        ]);
        JumpJumpBundle {
            schema: SCHEMA.into(),
            name: "test".into(),
            node_id: "node-1".into(),
            core_type,
            core_config: serde_json::to_string(&core).unwrap(),
            core_runtime_env_vars: env,
            channel: serde_json::from_value(channel).unwrap(),
            socks_port: 1080,
            provider_anchored_tls: false,
            metadata: BundleMetadata {
                address: "192.0.2.10".into(),
                port: 443,
                protocol: "vless".into(),
                channel_index: 0,
                extra: BTreeMap::new(),
            },
            extra: BTreeMap::from([("futureField".into(), json!({"kept":true}))]),
        }
    }

    fn encoded(bundle: &JumpJumpBundle) -> String {
        serde_json::to_string(bundle).unwrap()
    }

    #[test]
    fn parses_and_preserves_unknown_fields() {
        let original = bundle(CoreType::Singbox);
        let parsed = parse(&encoded(&original)).unwrap();
        assert_eq!(parsed, original);
        let value = serde_json::to_value(parsed).unwrap();
        assert_eq!(value["futureField"]["kept"], true);
        assert_eq!(value["channel"]["customChannelField"]["preserved"], true);
    }

    #[test]
    fn validates_both_core_endpoint_formats() {
        assert!(parse(&encoded(&bundle(CoreType::Singbox))).is_ok());
        assert!(parse(&encoded(&bundle(CoreType::Xray))).is_ok());
    }

    #[test]
    fn rejects_wrong_schema_and_foreign_channel() {
        let mut wrong_schema = bundle(CoreType::Singbox);
        wrong_schema.schema = "dune.jumpjump.v2".into();
        assert!(parse(&encoded(&wrong_schema)).is_err());

        let mut foreign = bundle(CoreType::Singbox);
        foreign.channel.node_id = "other-node".into();
        let error = parse(&encoded(&foreign)).unwrap_err().to_string();
        assert!(error.contains("does not belong"));
        assert!(!error.contains("other-node"));
    }

    #[test]
    fn rejects_channel_not_listed_in_runtime_environment() {
        let mut value = bundle(CoreType::Singbox);
        value.channel.tcp_outbound_tag = "udp".into();
        value.channel.udp_outbound_tag = "tcp".into();
        assert!(parse(&encoded(&value)).is_err());
    }

    #[test]
    fn rejects_untrusted_runtime_environment_and_malformed_values() {
        for name in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "HOME",
            "SSL_CERT_FILE",
            "HTTP_PROXY",
            "XVPN_UNKNOWN",
        ] {
            let mut value = bundle(CoreType::Singbox);
            value
                .core_runtime_env_vars
                .insert(name.into(), "attacker-controlled".into());
            let error = parse(&encoded(&value)).unwrap_err().to_string();
            assert!(error.contains("unsupported variables"));
            assert!(!error.contains("attacker-controlled"));
        }

        let mut malformed_port = bundle(CoreType::Singbox);
        malformed_port
            .core_runtime_env_vars
            .insert(SOCKS_PORT_ENV.into(), " 1080".into());
        assert!(parse(&encoded(&malformed_port)).is_err());

        let mut ambiguous_channel = bundle(CoreType::Singbox);
        let mut different = ambiguous_channel.channel.clone();
        different.server_name = Some("different".into());
        ambiguous_channel.core_runtime_env_vars.insert(
            CHANNELS_ENV.into(),
            serde_json::to_string(&json!([ambiguous_channel.channel.clone(), different])).unwrap(),
        );
        assert!(parse(&encoded(&ambiguous_channel)).is_err());
    }

    #[test]
    fn rejects_missing_outbound_and_bad_socks_port() {
        let mut missing = bundle(CoreType::Singbox);
        missing.channel.udp_outbound_tag = "missing".into();
        missing.core_runtime_env_vars.insert(
            CHANNELS_ENV.into(),
            serde_json::to_string(&json!([missing.channel])).unwrap(),
        );
        assert!(parse(&encoded(&missing)).is_err());

        let mut bad_port = bundle(CoreType::Singbox);
        bad_port
            .core_runtime_env_vars
            .insert(SOCKS_PORT_ENV.into(), "1081".into());
        assert!(parse(&encoded(&bad_port)).is_err());
    }

    #[test]
    fn normal_outbound_must_match_metadata() {
        let mut value = bundle(CoreType::Xray);
        value.metadata.port = 444;
        let error = parse(&encoded(&value)).unwrap_err().to_string();
        assert!(error.contains("does not match"));
    }

    #[test]
    fn test_outbound_does_not_need_remote_metadata() {
        let mut value = bundle(CoreType::Singbox);
        let mut core = value.core().unwrap();
        core["outbounds"][0] = json!({"tag":"tcp","type":"direct"});
        value.core_config = serde_json::to_string(&core).unwrap();
        value.metadata.address = "test-only".into();
        value.metadata.port = 1;
        assert!(parse(&encoded(&value)).is_ok());
    }

    #[test]
    fn counts_only_rebound_original_inbounds() {
        assert_eq!(
            bundle(CoreType::Singbox).original_inbound_count().unwrap(),
            1
        );
        assert_eq!(bundle(CoreType::Xray).original_inbound_count().unwrap(), 1);
    }

    #[test]
    fn server_payload_round_trip_preserves_complete_bundle() {
        let original = bundle(CoreType::Singbox);
        let server = original
            .to_server_config("display", ServerVisibility::Private, ServerSource::Imported)
            .unwrap();
        assert_eq!(server.name, "display");
        assert_eq!(server.engine, EngineKind::JumpJump);
        assert_eq!(server.protocol, Protocol::JumpJump);
        assert_eq!(JumpJumpBundle::from_server(&server).unwrap(), original);
    }
}
