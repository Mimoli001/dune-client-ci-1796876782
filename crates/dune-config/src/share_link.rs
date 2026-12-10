use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use dune_domain::{DuneError, EngineKind, Protocol};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, fmt};
use url::Url;

#[derive(Clone)]
pub struct ParsedConfig {
    pub name: String,
    pub protocol: Protocol,
    pub engine: EngineKind,
    pub address: String,
    pub port: u16,
    pub country_code: Option<String>,
    pub city: String,
    /// Xray outbound object when `engine == Xray`.
    pub xray_outbound: Option<Value>,
}

impl fmt::Debug for ParsedConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedConfig")
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("engine", &self.engine)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("country_code", &self.country_code)
            .field("city", &self.city)
            .field(
                "xray_outbound",
                &self.xray_outbound.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

pub fn parse_config(input: &str) -> Result<ParsedConfig, DuneError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(DuneError::InvalidConfig("empty configuration".into()));
    }
    if input.starts_with('{') {
        return parse_json(input);
    }
    let scheme = input
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless(input),
        "vmess" => parse_vmess(input),
        "trojan" => parse_trojan(input),
        "ss" => parse_shadowsocks(input),
        "socks" | "socks5" => parse_socks(input),
        "http" | "https" => parse_http(input),
        _ => Err(DuneError::InvalidConfig(format!(
            "unsupported scheme: {scheme}"
        ))),
    }
}

fn fragment_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .filter(|s| !s.is_empty())
        .and_then(percent_decode)
        .unwrap_or_else(|| fallback.to_owned())
}

fn params(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

fn required_host(url: &Url) -> Result<String, DuneError> {
    url.host_str()
        .map(str::to_owned)
        .ok_or_else(|| DuneError::InvalidConfig("missing server address".into()))
}

fn required_port(url: &Url) -> Result<u16, DuneError> {
    url.port()
        .or_else(|| match url.scheme() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        })
        .ok_or_else(|| DuneError::InvalidConfig("missing server port".into()))
}

fn parse_vless(input: &str) -> Result<ParsedConfig, DuneError> {
    let url = Url::parse(input).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
    let address = required_host(&url)?;
    let port = required_port(&url)?;
    let id = percent_decode(url.username())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| DuneError::InvalidConfig("VLESS UUID is missing".into()))?;
    let p = params(&url);
    let network = p.get("type").map(String::as_str).unwrap_or("tcp");
    let security = p.get("security").map(String::as_str).unwrap_or("none");
    let mut user =
        json!({"id": id, "encryption": p.get("encryption").map(String::as_str).unwrap_or("none")});
    if let Some(flow) = p.get("flow").filter(|v| !v.is_empty()) {
        user["flow"] = json!(flow);
    }
    let stream = stream_settings(network, security, &p);
    let outbound = json!({
        "protocol": "vless",
        "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
        "streamSettings": stream,
    });
    Ok(parsed(
        fragment_name(&url, &address),
        Protocol::Vless,
        address,
        port,
        outbound,
    ))
}

fn parse_vmess(input: &str) -> Result<ParsedConfig, DuneError> {
    let encoded = input
        .strip_prefix("vmess://")
        .unwrap_or_default()
        .split('#')
        .next()
        .unwrap_or_default();
    let raw = decode_base64(encoded)?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|e| DuneError::InvalidConfig(format!("invalid VMess JSON: {e}")))?;
    let address = string_field(&v, "add")?;
    let port = v
        .get("port")
        .and_then(value_to_u16)
        .ok_or_else(|| DuneError::InvalidConfig("VMess port is missing".into()))?;
    let id = string_field(&v, "id")?;
    let network = v.get("net").and_then(Value::as_str).unwrap_or("tcp");
    let security = match v.get("tls").and_then(Value::as_str).unwrap_or("") {
        "" | "none" => "none",
        _ => "tls",
    };
    let mut p = HashMap::new();
    for key in [
        "host",
        "path",
        "sni",
        "alpn",
        "fp",
        "type",
        "serviceName",
        "authority",
        "mode",
    ] {
        if let Some(value) = v.get(key).and_then(Value::as_str) {
            p.insert(key.into(), value.into());
        }
    }
    p.insert("type".into(), network.into());
    let outbound = json!({
        "protocol": "vmess",
        "settings": {"vnext": [{"address": address, "port": port, "users": [{
            "id": id,
            "alterId": v.get("aid").and_then(value_to_u16).unwrap_or(0),
            "security": v.get("scy").and_then(Value::as_str).unwrap_or("auto")
        }]}]},
        "streamSettings": stream_settings(network, security, &p),
    });
    let name = v
        .get("ps")
        .and_then(Value::as_str)
        .unwrap_or(&address)
        .to_owned();
    Ok(parsed(name, Protocol::Vmess, address, port, outbound))
}

fn parse_trojan(input: &str) -> Result<ParsedConfig, DuneError> {
    let url = Url::parse(input).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
    let address = required_host(&url)?;
    let port = required_port(&url)?;
    let password = percent_decode(url.username())
        .filter(|password| !password.is_empty())
        .ok_or_else(|| DuneError::InvalidConfig("Trojan password is missing".into()))?;
    let p = params(&url);
    let network = p.get("type").map(String::as_str).unwrap_or("tcp");
    let security = p.get("security").map(String::as_str).unwrap_or("tls");
    let outbound = json!({
        "protocol": "trojan",
        "settings": {"servers": [{"address": address, "port": port, "password": password}]},
        "streamSettings": stream_settings(network, security, &p),
    });
    Ok(parsed(
        fragment_name(&url, &address),
        Protocol::Trojan,
        address,
        port,
        outbound,
    ))
}

fn parse_shadowsocks(input: &str) -> Result<ParsedConfig, DuneError> {
    let without_scheme = input
        .strip_prefix("ss://")
        .ok_or_else(|| DuneError::InvalidConfig("invalid Shadowsocks URI".into()))?;
    let (main, fragment) = without_scheme
        .split_once('#')
        .unwrap_or((without_scheme, ""));
    let name = percent_decode(fragment).unwrap_or_else(|| "Shadowsocks".into());
    let (method, password, address, port) = if let Some((userinfo, host)) = main.rsplit_once('@') {
        let decoded = percent_decode(userinfo)
            .and_then(|v| {
                if v.contains(':') {
                    Some(v)
                } else {
                    decode_base64(&v)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                }
            })
            .ok_or_else(|| DuneError::InvalidConfig("invalid Shadowsocks credentials".into()))?;
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| DuneError::InvalidConfig("invalid Shadowsocks method".into()))?;
        let url = Url::parse(&format!("ss://{host}"))
            .map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        (
            m.to_owned(),
            p.to_owned(),
            required_host(&url)?,
            required_port(&url)?,
        )
    } else {
        let decoded = decode_base64(main.trim_end_matches('/')).map_err(|_| {
            DuneError::InvalidConfig("legacy Shadowsocks URI must be base64".into())
        })?;
        let decoded =
            String::from_utf8(decoded).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        let (credentials, host) = decoded
            .rsplit_once('@')
            .ok_or_else(|| DuneError::InvalidConfig("invalid Shadowsocks URI".into()))?;
        let (m, p) = credentials
            .split_once(':')
            .ok_or_else(|| DuneError::InvalidConfig("invalid Shadowsocks method".into()))?;
        let url = Url::parse(&format!("ss://{host}"))
            .map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        (
            m.to_owned(),
            p.to_owned(),
            required_host(&url)?,
            required_port(&url)?,
        )
    };
    if main.contains("/?plugin=") || main.contains("?plugin=") {
        return Err(DuneError::InvalidConfig(
            "Shadowsocks SIP003 plugins require sing-box configuration".into(),
        ));
    }
    let outbound = json!({
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": address, "port": port, "method": method, "password": password}]},
    });
    Ok(parsed(name, Protocol::Shadowsocks, address, port, outbound))
}

fn parse_socks(input: &str) -> Result<ParsedConfig, DuneError> {
    let url = Url::parse(input).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
    let address = required_host(&url)?;
    let port = required_port(&url)?;
    let mut server = json!({"address": address, "port": port});
    if !url.username().is_empty() {
        let user = percent_decode(url.username())
            .ok_or_else(|| DuneError::InvalidConfig("SOCKS username is invalid".into()))?;
        let password = match url.password() {
            Some(password) => percent_decode(password)
                .ok_or_else(|| DuneError::InvalidConfig("SOCKS password is invalid".into()))?,
            None => String::new(),
        };
        server["users"] = json!([{"user": user, "pass": password}]);
    }
    let outbound = json!({"protocol": "socks", "settings": {"servers": [server]}});
    Ok(parsed(
        fragment_name(&url, &address),
        Protocol::Socks,
        address,
        port,
        outbound,
    ))
}

fn parse_http(input: &str) -> Result<ParsedConfig, DuneError> {
    let url = Url::parse(input).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
    let address = required_host(&url)?;
    let port = required_port(&url)?;
    let mut server = json!({"address": address, "port": port});
    if !url.username().is_empty() {
        let user = percent_decode(url.username())
            .ok_or_else(|| DuneError::InvalidConfig("HTTP username is invalid".into()))?;
        let password = match url.password() {
            Some(password) => percent_decode(password)
                .ok_or_else(|| DuneError::InvalidConfig("HTTP password is invalid".into()))?,
            None => String::new(),
        };
        server["users"] = json!([{"user": user, "pass": password}]);
    }
    let security = if url.scheme() == "https" {
        "tls"
    } else {
        "none"
    };
    let outbound = json!({
        "protocol": "http", "settings": {"servers": [server]},
        "streamSettings": stream_settings("tcp", security, &HashMap::new())
    });
    Ok(parsed(
        fragment_name(&url, &address),
        Protocol::Http,
        address,
        port,
        outbound,
    ))
}

fn parse_json(input: &str) -> Result<ParsedConfig, DuneError> {
    let value: Value = serde_json::from_str(input)
        .map_err(|e| DuneError::InvalidConfig(format!("invalid JSON: {e}")))?;
    if value.get("schema").and_then(Value::as_str) == Some(crate::JUMPJUMP_SCHEMA) {
        let bundle = crate::JumpJumpBundle::parse(input)?;
        return Ok(ParsedConfig {
            name: bundle.name.clone(),
            protocol: Protocol::JumpJump,
            engine: EngineKind::JumpJump,
            address: bundle.metadata.address.clone(),
            port: bundle.metadata.port,
            country_code: None,
            city: String::new(),
            xray_outbound: None,
        });
    }
    if let Some(outbounds) = value.get("outbounds").and_then(Value::as_array) {
        // Xray and sing-box both call this array `outbounds`, but Xray uses
        // `protocol` while sing-box uses `type`. Dispatch on the actual shape;
        // treating an Xray freedom outbound as sing-box hides the real proxy.
        for outbound in outbounds {
            let protocol = outbound.get("protocol").and_then(Value::as_str);
            if let Some(protocol) = protocol {
                if !matches!(protocol, "freedom" | "blackhole" | "dns") {
                    return parsed_xray_outbound(outbound);
                }
                continue;
            }
            let kind = outbound.get("type").and_then(Value::as_str);
            if let Some(kind) = kind {
                if !matches!(kind, "direct" | "block" | "dns" | "selector" | "urltest") {
                    return parsed_singbox_outbound(outbound);
                }
            }
        }
        return Err(DuneError::InvalidConfig(
            "JSON contains no usable outbound".into(),
        ));
    }
    if value.get("protocol").is_some() {
        return parsed_xray_outbound(&value);
    }
    if value.get("type").is_some() {
        return parsed_singbox_outbound(&value);
    }
    Err(DuneError::InvalidConfig(
        "unknown JSON configuration shape".into(),
    ))
}

fn parsed_xray_outbound(outbound: &Value) -> Result<ParsedConfig, DuneError> {
    let protocol = outbound["protocol"].as_str().unwrap_or_default();
    let kind = crate::protocol_from_name(protocol);
    if kind == Protocol::Other {
        return Err(DuneError::InvalidConfig(format!(
            "unsupported Xray protocol: {protocol}"
        )));
    }
    let (address, port) = xray_address(outbound)?;
    let name = outbound["tag"].as_str().unwrap_or(&address).to_owned();
    Ok(parsed(name, kind, address, port, outbound.clone()))
}

fn parsed_singbox_outbound(outbound: &Value) -> Result<ParsedConfig, DuneError> {
    let protocol = outbound["type"].as_str().unwrap_or_default();
    let kind = crate::protocol_from_name(protocol);
    let address = outbound["server"].as_str().unwrap_or_default().to_owned();
    let port = outbound["server_port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| DuneError::InvalidConfig("sing-box server/port is missing".into()))?;
    if address.is_empty() {
        return Err(DuneError::InvalidConfig(
            "sing-box server is missing".into(),
        ));
    }
    let name = outbound["tag"].as_str().unwrap_or(&address).to_owned();
    Ok(ParsedConfig {
        name,
        protocol: kind,
        engine: EngineKind::SingBox,
        address,
        port,
        country_code: None,
        city: "Lantern public".into(),
        xray_outbound: None,
    })
}

fn xray_address(outbound: &Value) -> Result<(String, u16), DuneError> {
    let protocol = outbound["protocol"].as_str().unwrap_or_default();
    let settings = &outbound["settings"];
    let endpoint = if protocol == "vless" || protocol == "vmess" {
        &settings["vnext"][0]
    } else {
        &settings["servers"][0]
    };
    let address = endpoint["address"].as_str().unwrap_or_default().to_owned();
    let port = endpoint["port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok());
    match (address.is_empty(), port) {
        (false, Some(port)) => Ok((address, port)),
        _ => Err(DuneError::InvalidConfig(
            "Xray outbound address/port is missing".into(),
        )),
    }
}

fn stream_settings(network: &str, security: &str, p: &HashMap<String, String>) -> Value {
    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));
    stream.insert("security".into(), json!(security));
    if security == "tls" {
        let mut tls = Map::new();
        if let Some(v) = p.get("sni").or_else(|| p.get("host")) {
            tls.insert("serverName".into(), json!(v));
        }
        if let Some(v) = p.get("alpn") {
            tls.insert("alpn".into(), json!(v.split(',').collect::<Vec<_>>()));
        }
        if let Some(v) = p.get("fp") {
            tls.insert("fingerprint".into(), json!(v));
        }
        tls.insert("allowInsecure".into(), json!(false));
        stream.insert("tlsSettings".into(), tls.into());
    } else if security == "reality" {
        let mut reality = Map::new();
        if let Some(v) = p.get("sni") {
            reality.insert("serverName".into(), json!(v));
        }
        if let Some(v) = p.get("fp") {
            reality.insert("fingerprint".into(), json!(v));
        }
        if let Some(v) = p.get("pbk") {
            reality.insert("publicKey".into(), json!(v));
        }
        if let Some(v) = p.get("sid") {
            reality.insert("shortId".into(), json!(v));
        }
        if let Some(v) = p.get("spx") {
            reality.insert("spiderX".into(), json!(v));
        }
        stream.insert("realitySettings".into(), reality.into());
    }
    match network {
        "ws" => {
            stream.insert(
                "wsSettings".into(),
                json!({"path": p.get("path").map(String::as_str).unwrap_or("/"),
                "headers": {"Host": p.get("host").map(String::as_str).unwrap_or("")}}),
            );
        }
        "grpc" | "gun" => {
            stream.insert("network".into(), json!("grpc"));
            stream.insert("grpcSettings".into(), json!({"serviceName": p.get("serviceName").map(String::as_str).unwrap_or(""),
                "authority": p.get("authority").cloned().unwrap_or_default(), "multiMode": p.get("mode").is_some_and(|v| v == "multi")}));
        }
        "xhttp" | "splithttp" => {
            stream.insert("network".into(), json!("xhttp"));
            stream.insert("xhttpSettings".into(), json!({"path": p.get("path").map(String::as_str).unwrap_or("/"),
                "host": p.get("host").cloned().unwrap_or_default(), "mode": p.get("mode").cloned().unwrap_or_else(|| "auto".into())}));
        }
        "tcp" if p.get("headerType").is_some_and(|v| v == "http") => {
            stream.insert(
                "tcpSettings".into(),
                json!({"header": {"type": "http", "request": {
                "path": [p.get("path").map(String::as_str).unwrap_or("/")],
                "headers": {"Host": [p.get("host").map(String::as_str).unwrap_or("")]}}}}),
            );
        }
        "tcp" => {}
        _ => {}
    }
    stream.into()
}

fn parsed(
    name: String,
    protocol: Protocol,
    address: String,
    port: u16,
    outbound: Value,
) -> ParsedConfig {
    ParsedConfig {
        name,
        protocol,
        engine: EngineKind::Xray,
        address,
        port,
        country_code: None,
        city: "Public".into(),
        xray_outbound: Some(outbound),
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>, DuneError> {
    let input = input.trim();
    STANDARD
        .decode(input)
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .or_else(|_| {
            let mut padded = input.to_owned();
            while !padded.len().is_multiple_of(4) {
                padded.push('=');
            }
            base64::engine::general_purpose::URL_SAFE.decode(padded)
        })
        .map_err(|e| DuneError::InvalidConfig(format!("invalid base64: {e}")))
}

fn percent_decode(input: &str) -> Option<String> {
    percent_encoding::percent_decode_str(input)
        .decode_utf8()
        .ok()
        .map(|v| v.into_owned())
}

fn string_field(value: &Value, key: &str) -> Result<String, DuneError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| DuneError::InvalidConfig(format!("missing field: {key}")))
}

fn value_to_u16(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .or_else(|| value.as_str()?.parse().ok())
        .and_then(|v| u16::try_from(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality() {
        let p = parse_config("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=key&sid=ab&sni=example.org#DE").unwrap();
        assert_eq!(p.protocol, Protocol::Vless);
        assert_eq!(
            p.xray_outbound.unwrap()["streamSettings"]["realitySettings"]["publicKey"],
            "key"
        );
    }

    #[test]
    fn parses_modern_shadowsocks() {
        let credentials = URL_SAFE_NO_PAD.encode("aes-256-gcm:secret");
        let p = parse_config(&format!("ss://{credentials}@example.com:8388#Test")).unwrap();
        assert_eq!(
            p.xray_outbound.unwrap()["settings"]["servers"][0]["method"],
            "aes-256-gcm"
        );
    }

    #[test]
    fn rejects_tls_insecure() {
        let p = parse_config("trojan://pw@example.com:443?allowInsecure=1").unwrap();
        assert_eq!(
            p.xray_outbound.unwrap()["streamSettings"]["tlsSettings"]["allowInsecure"],
            false
        );
    }

    #[test]
    fn parses_wireguard_as_singbox() {
        let p = parse_config(
            r#"{"type":"wireguard","tag":"public","server":"example.com","server_port":51820}"#,
        )
        .unwrap();
        assert_eq!(p.engine, EngineKind::SingBox);
        assert_eq!(p.protocol, Protocol::Wireguard);
    }

    #[test]
    fn parses_jumpjump_bundle_before_generic_json() {
        let channel = json!({
            "nodeId":"node",
            "serverAddress":"192.0.2.1",
            "tcpOutboundTag":"tcp",
            "udpOutboundTag":"udp"
        });
        let bundle = json!({
            "schema":"dune.jumpjump.v1",
            "name":"JumpJump test",
            "nodeId":"node",
            "coreType":"singbox",
            "coreConfig":json!({
                "inbounds":[],
                "outbounds":[
                    {"tag":"tcp","type":"vless","server":"192.0.2.10","server_port":443},
                    {"tag":"udp","type":"vless","server":"192.0.2.11","server_port":8443}
                ]
            }).to_string(),
            "coreRuntimeEnvVars":{
                "XVPN_PROXY_NODE_CHANNELS":json!([channel]).to_string(),
                "XVPN_INBOUNDS_SOCKS_PORT":"1080"
            },
            "channel":channel,
            "socksPort":1080,
            "metadata":{"address":"192.0.2.10","port":443,"protocol":"vless","channelIndex":0}
        });
        let parsed = parse_config(&bundle.to_string()).unwrap();
        assert_eq!(parsed.engine, EngineKind::JumpJump);
        assert_eq!(parsed.protocol, Protocol::JumpJump);
        assert_eq!(parsed.address, "192.0.2.10");
        assert_eq!(parsed.port, 443);
    }

    #[test]
    fn detects_full_xray_json_after_freedom_outbound() {
        let config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [],
            "outbounds": [
                {"protocol":"freedom","tag":"direct"},
                {"protocol":"vless","tag":"proxy","settings":{"vnext":[{
                    "address":"go.mezd.ir","port":443,"users":[{
                        "id":"00000000-0000-0000-0000-000000000001","encryption":"none"
                    }]
                }]},"streamSettings":{"network":"ws","security":"tls"}}
            ]
        });
        let parsed = parse_config(&config.to_string()).unwrap();
        assert_eq!(parsed.engine, EngineKind::Xray);
        assert_eq!(parsed.protocol, Protocol::Vless);
        assert_eq!(parsed.name, "proxy");
        assert_eq!(parsed.address, "go.mezd.ir");
    }

    #[test]
    fn percent_decodes_all_uri_credentials() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        let vless = parse_config(&format!(
            "vless://{}@example.com:443?security=tls#A%20name",
            uuid.replace('-', "%2D")
        ))
        .unwrap();
        assert_eq!(
            vless.xray_outbound.unwrap()["settings"]["vnext"][0]["users"][0]["id"],
            uuid
        );
        assert_eq!(vless.name, "A name");

        let trojan = parse_config("trojan://p%40ss%3Aword@example.com:443").unwrap();
        assert_eq!(
            trojan.xray_outbound.unwrap()["settings"]["servers"][0]["password"],
            "p@ss:word"
        );
        let socks = parse_config("socks://user%40realm:p%40ss@example.com:1080").unwrap();
        assert_eq!(
            socks.xray_outbound.unwrap()["settings"]["servers"][0]["users"][0],
            json!({"user":"user@realm","pass":"p@ss"})
        );
        let http = parse_config("http://user%40realm:p%40ss@example.com:8080").unwrap();
        assert_eq!(
            http.xray_outbound.unwrap()["settings"]["servers"][0]["users"][0],
            json!({"user":"user@realm","pass":"p@ss"})
        );
    }

    #[test]
    fn parsed_config_debug_redacts_outbound_credentials() {
        let parsed = parse_config("trojan://very-secret-password@example.com:443").unwrap();
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("very-secret-password"));
        assert!(debug.contains("redacted"));
    }
}
