use dune_domain::{DuneError, EngineKind, RouteRule, ServerConfig};
use dune_routing::RoutePipeline;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const LANTERN_PAYLOAD_SCHEMA: &str = "dune.lantern.singbox.v1";
const SINGBOX_VERSION: &str = "1.11.15";
const SUPPORTED_PROXIES: &[&str] = &[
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
const SUPPORTED_DEPENDENCIES: &[&str] = &["direct", "block", "dns", "selector", "urltest"];

/// Builds a sing-box 1.11.15 configuration. Lantern's selected proxy retains
/// its complete transitive `detour`/selector closure and its 1.11 DNS schema;
/// unrelated provider outbounds are not copied into the runtime config.
pub fn build_singbox_config(
    server: &ServerConfig,
    rules: &[RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
    mixed_port: u16,
    api_port: u16,
) -> Result<Value, DuneError> {
    if server.engine != EngineKind::SingBox {
        return Err(DuneError::InvalidConfig("not a sing-box outbound".into()));
    }
    if mixed_port == 0 || api_port == 0 {
        return Err(DuneError::InvalidConfig(
            "sing-box local ports must be nonzero".into(),
        ));
    }
    let full: Value = serde_json::from_str(&server.payload)
        .map_err(|_| DuneError::InvalidConfig("invalid sing-box JSON".into()))?;
    if let Some(schema) = full.get("schema").and_then(Value::as_str) {
        if schema != LANTERN_PAYLOAD_SCHEMA {
            return Err(DuneError::InvalidConfig(
                "unsupported versioned sing-box payload".into(),
            ));
        }
        if full.get("singbox_version").and_then(Value::as_str) != Some(SINGBOX_VERSION) {
            return Err(DuneError::InvalidConfig(
                "Lantern payload does not target sing-box 1.11.15".into(),
            ));
        }
    }

    let catalog = OutboundCatalog::parse(&full)?;
    let selected_tag = select_tag(server, &full, &catalog)?;
    let selected = catalog
        .entries
        .get(&selected_tag)
        .ok_or_else(|| DuneError::InvalidConfig("selected sing-box outbound not found".into()))?;
    validate_selected(selected)?;

    let dns_plan = full.get("dns").map(DnsPlan::parse).transpose()?;
    let mut pending = vec![selected_tag.clone()];
    if let Some(dns) = &dns_plan {
        pending.extend(dns.outbound_references());
    }
    let required = catalog.transitive_closure(pending)?;
    let outbound_tags = mapped_outbound_tags(&selected_tag, &required);
    let (mut outbounds, endpoints) = catalog.render(&required, &outbound_tags)?;
    outbounds.extend([
        json!({"type":"direct","tag":"direct"}),
        json!({"type":"block","tag":"block"}),
        json!({"type":"dns","tag":"dns-out"}),
    ]);
    let dns = match dns_plan {
        Some(plan) => plan.render(&outbound_tags)?,
        None => default_dns(),
    };

    let mut route_rules = Vec::new();
    if bypass_lan {
        route_rules.push(json!({"ip_cidr":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","fc00::/7","fe80::/10"],"outbound":"direct"}));
        route_rules
            .push(json!({"domain_suffix":["local","internal","localhost"],"outbound":"direct"}));
    }
    // Use the same normalization, specificity ordering, IP-host handling and
    // application semantics as the interactive router and privileged helpers.
    route_rules.extend(RoutePipeline::compile(rules.iter().cloned()).singbox_rules("proxy"));
    let mut result = json!({
        "log": {"level":"warn","timestamp":true},
        "dns": dns,
        "inbounds":[{"type":"mixed","tag":"dune-mixed","listen":"127.0.0.1","listen_port":mixed_port,"sniff":true,"sniff_override_destination":false}],
        "outbounds":outbounds,
        "route":{"rules":route_rules,"final":if default_proxy {"proxy"} else {"direct"},"auto_detect_interface":true,"default_interface":null},
        "experimental":{"v2ray_api":{"listen":format!("127.0.0.1:{api_port}"),"stats":{"enabled":true,"inbounds":["dune-mixed"],"outbounds":["proxy","direct"]}}}
    });
    if !endpoints.is_empty() {
        result["endpoints"] = Value::Array(endpoints);
    }
    Ok(result)
}

#[derive(Clone)]
struct OutboundEntry {
    endpoint: bool,
    value: Value,
}

struct OutboundCatalog {
    entries: BTreeMap<String, OutboundEntry>,
}

impl OutboundCatalog {
    fn parse(full: &Value) -> Result<Self, DuneError> {
        let mut entries = BTreeMap::<String, OutboundEntry>::new();
        let mut conflicts = BTreeSet::new();
        if full.get("type").is_some() {
            let tag = full
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .unwrap_or("selected")
                .to_owned();
            entries.insert(
                tag,
                OutboundEntry {
                    endpoint: false,
                    value: full.clone(),
                },
            );
            return Ok(Self { entries });
        }
        for (field, endpoint) in [("outbounds", false), ("endpoints", true)] {
            for (index, outbound) in full
                .get(field)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if !outbound.is_object() {
                    return Err(DuneError::InvalidConfig(
                        "sing-box outbound entries must be objects".into(),
                    ));
                }
                let tag = outbound
                    .get("tag")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("__dune_{field}_{index}"));
                let entry = OutboundEntry {
                    endpoint,
                    value: outbound.clone(),
                };
                match entries.get(&tag) {
                    None => {
                        entries.insert(tag, entry);
                    }
                    Some(previous)
                        if previous.endpoint == entry.endpoint && previous.value == entry.value => {
                    }
                    Some(_) => {
                        conflicts.insert(tag);
                    }
                }
            }
        }
        if let Some(tag) = conflicts.into_iter().next() {
            return Err(DuneError::InvalidConfig(format!(
                "conflicting duplicate sing-box outbound tag: {}",
                diagnostic_tag(&tag)
            )));
        }
        Ok(Self { entries })
    }

    fn transitive_closure(&self, pending: Vec<String>) -> Result<BTreeSet<String>, DuneError> {
        let mut pending = pending;
        let mut required = BTreeSet::new();
        while let Some(tag) = pending.pop() {
            let Some(entry) = self.entries.get(&tag) else {
                if is_builtin_reference(&tag) {
                    continue;
                }
                return Err(DuneError::InvalidConfig(
                    "sing-box outbound dependency is missing".into(),
                ));
            };
            if !required.insert(tag.clone()) {
                continue;
            }
            let kind = entry
                .value
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DuneError::InvalidConfig("sing-box dependency has no type".into())
                })?;
            if !SUPPORTED_PROXIES.contains(&kind) && !SUPPORTED_DEPENDENCIES.contains(&kind) {
                return Err(DuneError::InvalidConfig(
                    "sing-box 1.11.15 does not support a required outbound type".into(),
                ));
            }
            pending.extend(outbound_references(&entry.value));
        }
        Ok(required)
    }

    fn render(
        &self,
        required: &BTreeSet<String>,
        tags: &BTreeMap<String, String>,
    ) -> Result<(Vec<Value>, Vec<Value>), DuneError> {
        let mut outbounds = Vec::new();
        let mut endpoints = Vec::new();
        for tag in required {
            let entry = self.entries.get(tag).expect("required outbound");
            let mut value = entry.value.clone();
            value["tag"] = json!(tags.get(tag).expect("mapped outbound"));
            rewrite_outbound_references(&mut value, tags)?;
            if entry.endpoint {
                endpoints.push(value);
            } else {
                outbounds.push(value);
            }
        }
        Ok((outbounds, endpoints))
    }
}

fn select_tag(
    server: &ServerConfig,
    full: &Value,
    catalog: &OutboundCatalog,
) -> Result<String, DuneError> {
    if let Some(tag) = server
        .metadata
        .get("selected_tag")
        .map(String::as_str)
        .or_else(|| full.get("selected_tag").and_then(Value::as_str))
    {
        if catalog.entries.contains_key(tag) {
            return Ok(tag.to_owned());
        }
        return Err(DuneError::InvalidConfig(
            "selected sing-box outbound tag not found".into(),
        ));
    }
    let address = server.metadata.get("address").ok_or_else(|| {
        DuneError::InvalidConfig("selected sing-box outbound address is missing".into())
    })?;
    let port = server
        .metadata
        .get("port")
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            DuneError::InvalidConfig("selected sing-box outbound port is invalid".into())
        })?;
    let mut selected = catalog.entries.iter().filter(|(_, entry)| {
        outbound_server_endpoint(&entry.value) == Some((address.clone(), port))
            && !matches!(
                entry
                    .value
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                "direct" | "block" | "dns"
            )
    });
    let (tag, _) = selected
        .next()
        .ok_or_else(|| DuneError::InvalidConfig("selected sing-box outbound not found".into()))?;
    if selected.next().is_some() {
        return Err(DuneError::InvalidConfig(
            "multiple sing-box outbounds match the selected address".into(),
        ));
    }
    Ok(tag.clone())
}

fn validate_selected(selected: &OutboundEntry) -> Result<(), DuneError> {
    let kind = selected
        .value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| DuneError::InvalidConfig("sing-box outbound type is missing".into()))?;
    if !SUPPORTED_PROXIES.contains(&kind) {
        return Err(DuneError::InvalidConfig(
            "sing-box outbound is unsupported by sing-box 1.11.15".into(),
        ));
    }
    // WireGuard endpoints (and peer-based legacy outbounds) carry their dial
    // endpoint on the first peer rather than top-level server fields.
    if outbound_server_endpoint(&selected.value).is_none() {
        return Err(DuneError::InvalidConfig(
            "sing-box server/server_port must be between 1 and 65535".into(),
        ));
    }
    Ok(())
}

/// Dial endpoint of an entry: top-level `server`/`server_port`, or — for
/// WireGuard peer-based forms — the first peer's `address`/`port` (endpoint)
/// or `server`/`server_port` (legacy outbound peer).
fn outbound_server_endpoint(outbound: &Value) -> Option<(String, u16)> {
    let port_of = |value: &Value, fields: &[&str]| {
        fields
            .iter()
            .find_map(|field| value.get(*field))
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
    };
    if let Some(address) = outbound
        .get("server")
        .and_then(Value::as_str)
        .filter(|a| !a.is_empty())
    {
        if let Some(port) = port_of(outbound, &["server_port"]) {
            return Some((address.to_owned(), port));
        }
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
                .filter(|address| !address.is_empty())
        })?;
    let port = port_of(peer, &["port", "server_port"])?;
    Some((address.to_owned(), port))
}

fn outbound_references(outbound: &Value) -> Vec<String> {
    let mut references = Vec::new();
    if let Some(detour) = outbound.get("detour").and_then(Value::as_str) {
        references.push(detour.to_owned());
    }
    if let Some(members) = outbound.get("outbounds").and_then(Value::as_array) {
        references.extend(members.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    if outbound.get("type").and_then(Value::as_str) == Some("selector") {
        if let Some(default) = outbound.get("default").and_then(Value::as_str) {
            references.push(default.to_owned());
        }
    }
    references
}

fn rewrite_outbound_references(
    outbound: &mut Value,
    tags: &BTreeMap<String, String>,
) -> Result<(), DuneError> {
    rewrite_tag_field(outbound, "detour", tags)?;
    if let Some(members) = outbound.get("outbounds").and_then(Value::as_array) {
        let mapped = members
            .iter()
            .map(|member| {
                let tag = member.as_str().ok_or_else(|| {
                    DuneError::InvalidConfig("sing-box selector members must be tags".into())
                })?;
                mapped_reference(tag, tags).map(Value::String)
            })
            .collect::<Result<Vec<_>, _>>()?;
        outbound["outbounds"] = Value::Array(mapped);
    }
    if outbound.get("type").and_then(Value::as_str) == Some("selector")
        && outbound.get("default").and_then(Value::as_str).is_some()
    {
        rewrite_tag_field(outbound, "default", tags)?;
    }
    Ok(())
}

fn mapped_outbound_tags(selected: &str, required: &BTreeSet<String>) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    let mut index = 0;
    for tag in required {
        let mapped = if tag == selected {
            "proxy".into()
        } else {
            index += 1;
            format!("lantern-dependency-{index}")
        };
        result.insert(tag.clone(), mapped);
    }
    result
}

fn mapped_reference(tag: &str, tags: &BTreeMap<String, String>) -> Result<String, DuneError> {
    if let Some(mapped) = tags.get(tag) {
        return Ok(mapped.clone());
    }
    if is_builtin_reference(tag) {
        return Ok(tag.to_owned());
    }
    Err(DuneError::InvalidConfig(
        "sing-box dependency reference is missing".into(),
    ))
}

fn is_builtin_reference(tag: &str) -> bool {
    matches!(tag, "direct" | "block" | "dns-out")
}

/// Converts the newer HTTPS DNS server shape returned by Lantern into the
/// legacy address schema implemented by the pinned sing-box 1.11.15 binary.
/// Only fields with an exact 1.11 equivalent are accepted; newer TLS, header,
/// resolver and transport behavior cannot silently cross the version boundary.
fn normalize_dns_server(server: &Value) -> Result<(Value, Option<Value>), DuneError> {
    let object = server
        .as_object()
        .ok_or_else(|| DuneError::InvalidConfig("Lantern DNS server must be an object".into()))?;
    if object.contains_key("address") {
        if object
            .get("address")
            .and_then(Value::as_str)
            .is_none_or(|address| address.is_empty())
        {
            return Err(DuneError::InvalidConfig(
                "Lantern DNS address is empty or invalid".into(),
            ));
        }
        return Ok((server.clone(), None));
    }
    if object.get("type").and_then(Value::as_str) == Some("fakeip") {
        return normalize_fakeip_dns_server(object);
    }
    if object.get("type").and_then(Value::as_str) != Some("https") {
        return Err(DuneError::InvalidConfig(
            "Lantern DNS type has no validated sing-box 1.11 migration".into(),
        ));
    }
    const HTTPS_FIELDS: &[&str] = &[
        "tag",
        "type",
        "server",
        "server_port",
        "path",
        "detour",
        "domain_resolver",
    ];
    if object
        .keys()
        .any(|field| !HTTPS_FIELDS.contains(&field.as_str()))
    {
        return Err(DuneError::InvalidConfig(
            "Lantern HTTPS DNS contains unsupported sing-box 1.14-only fields".into(),
        ));
    }
    let host = object
        .get("server")
        .and_then(Value::as_str)
        .map(legacy_dns_host)
        .transpose()?
        .ok_or_else(|| DuneError::InvalidConfig("Lantern DNS server is missing".into()))?;
    let port = object
        .get("server_port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            DuneError::InvalidConfig("Lantern DNS server_port must be nonzero and valid".into())
        })?;
    let path = object
        .get("path")
        .and_then(Value::as_str)
        .filter(|path| {
            path.starts_with('/')
                && path.len() <= 2048
                && !path.contains(['?', '#'])
                && path.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(|| DuneError::InvalidConfig("Lantern DNS HTTPS path is invalid".into()))?;
    let mut normalized = Map::new();
    if let Some(tag) = object.get("tag") {
        normalized.insert("tag".into(), tag.clone());
    }
    normalized.insert(
        "address".into(),
        Value::String(format!("https://{host}:{port}{path}")),
    );
    for field in ["detour", "domain_resolver"] {
        if let Some(value) = object.get(field) {
            if value.as_str().is_none_or(|reference| reference.is_empty()) {
                return Err(DuneError::InvalidConfig(
                    "Lantern DNS dependency reference is invalid".into(),
                ));
            }
            let legacy_field = if field == "domain_resolver" {
                "address_resolver"
            } else {
                field
            };
            normalized.insert(legacy_field.into(), value.clone());
        }
    }
    Ok((Value::Object(normalized), None))
}

fn normalize_fakeip_dns_server(
    object: &Map<String, Value>,
) -> Result<(Value, Option<Value>), DuneError> {
    const FAKEIP_FIELDS: &[&str] = &["tag", "type", "inet4_range", "inet6_range"];
    if object
        .keys()
        .any(|field| !FAKEIP_FIELDS.contains(&field.as_str()))
    {
        return Err(DuneError::InvalidConfig(
            "Lantern FakeIP DNS contains unsupported fields".into(),
        ));
    }
    let mut ranges = Map::new();
    ranges.insert("enabled".into(), Value::Bool(true));
    for (field, ipv4) in [("inet4_range", true), ("inet6_range", false)] {
        if let Some(range) = object.get(field) {
            let valid = range.as_str().is_some_and(|range| {
                let Some((address, prefix)) = range.split_once('/') else {
                    return false;
                };
                let Ok(address) = address.parse::<std::net::IpAddr>() else {
                    return false;
                };
                let Ok(prefix) = prefix.parse::<u8>() else {
                    return false;
                };
                (ipv4 && address.is_ipv4() && prefix <= 32)
                    || (!ipv4 && address.is_ipv6() && prefix <= 128)
            });
            if !valid {
                return Err(DuneError::InvalidConfig(
                    "Lantern FakeIP DNS range is invalid".into(),
                ));
            }
            ranges.insert(field.into(), range.clone());
        }
    }
    if ranges.len() == 1 {
        return Err(DuneError::InvalidConfig(
            "Lantern FakeIP DNS has no address range".into(),
        ));
    }
    let mut server = Map::new();
    if let Some(tag) = object.get("tag") {
        server.insert("tag".into(), tag.clone());
    }
    server.insert("address".into(), Value::String("fakeip".into()));
    Ok((Value::Object(server), Some(Value::Object(ranges))))
}

fn legacy_dns_host(host: &str) -> Result<String, DuneError> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(match address {
            std::net::IpAddr::V4(address) => address.to_string(),
            std::net::IpAddr::V6(address) => format!("[{address}]"),
        });
    }
    let valid_domain = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if !valid_domain {
        return Err(DuneError::InvalidConfig(
            "Lantern DNS server host is invalid".into(),
        ));
    }
    Ok(host.to_owned())
}

fn normalize_predefined_rules(
    dns: &mut Map<String, Value>,
    servers: &mut BTreeMap<String, Value>,
) -> Result<(), DuneError> {
    let Some(rules) = dns.get_mut("rules").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for rule in rules {
        let Some(action) = rule.get("action").and_then(Value::as_str) else {
            continue;
        };
        if action != "predefined" {
            if !matches!(action, "route" | "reject" | "route-options") {
                return Err(DuneError::InvalidConfig(
                    "Lantern DNS rule action has no sing-box 1.11 equivalent".into(),
                ));
            }
            continue;
        }
        if rule.get("server").is_some() {
            return Err(DuneError::InvalidConfig(
                "Lantern predefined DNS rule unexpectedly has a server".into(),
            ));
        }
        for field in ["answer", "ns", "extra"] {
            if rule
                .get(field)
                .and_then(Value::as_array)
                .is_some_and(|records| !records.is_empty())
                || (rule.get(field).is_some()
                    && rule.get(field).and_then(Value::as_array).is_none())
            {
                return Err(DuneError::InvalidConfig(
                    "record-bearing predefined DNS rules require a newer sing-box".into(),
                ));
            }
        }
        let rcode = rule
            .get("rcode")
            .and_then(Value::as_str)
            .unwrap_or("NOERROR");
        let legacy_rcode = match rcode {
            "NOERROR" => "success",
            "FORMERR" => "format_error",
            "SERVFAIL" => "server_failure",
            "NXDOMAIN" => "name_error",
            "NOTIMP" => "not_implemented",
            "REFUSED" => "refused",
            _ => {
                return Err(DuneError::InvalidConfig(
                    "Lantern predefined DNS response code is invalid".into(),
                ));
            }
        };
        let base_tag = format!("__dune_predefined_{legacy_rcode}");
        let mut tag = base_tag.clone();
        let mut suffix = 1;
        while servers.contains_key(&tag) {
            tag = format!("{base_tag}_{suffix}");
            suffix += 1;
        }
        servers.insert(
            tag.clone(),
            json!({"tag":tag,"address":format!("rcode://{legacy_rcode}")}),
        );
        let object = rule
            .as_object_mut()
            .ok_or_else(|| DuneError::InvalidConfig("Lantern DNS rule must be an object".into()))?;
        for field in ["action", "rcode", "answer", "ns", "extra"] {
            object.remove(field);
        }
        object.insert("server".into(), Value::String(tag));
    }
    Ok(())
}

struct DnsPlan {
    original: Value,
    servers: BTreeMap<String, Value>,
}

impl DnsPlan {
    fn parse(original: &Value) -> Result<Self, DuneError> {
        let original = original.as_object().ok_or_else(|| {
            DuneError::InvalidConfig("sing-box DNS configuration must be an object".into())
        })?;
        let mut servers = BTreeMap::<String, Value>::new();
        let mut conflicts = BTreeSet::new();
        let mut fakeip = None;
        for server in original
            .get("servers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (server, server_fakeip) = normalize_dns_server(server)?;
            if let Some(server_fakeip) = server_fakeip {
                if fakeip
                    .as_ref()
                    .is_some_and(|previous| previous != &server_fakeip)
                {
                    return Err(DuneError::InvalidConfig(
                        "Lantern FakeIP DNS definitions conflict".into(),
                    ));
                }
                fakeip = Some(server_fakeip);
            }
            let tag = server
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .ok_or_else(|| DuneError::InvalidConfig("Lantern DNS server has no tag".into()))?;
            match servers.get(tag) {
                None => {
                    servers.insert(tag.to_owned(), server);
                }
                Some(previous) if previous == &server => {}
                Some(_) => {
                    conflicts.insert(tag.to_owned());
                }
            }
        }
        if servers.is_empty() || !conflicts.is_empty() {
            return Err(DuneError::InvalidConfig(
                "Lantern DNS servers are empty or have conflicting tags".into(),
            ));
        }
        let mut original = original.clone();
        normalize_predefined_rules(&mut original, &mut servers)?;
        if let Some(fakeip) = fakeip {
            if original
                .get("fakeip")
                .is_some_and(|previous| previous != &fakeip)
            {
                return Err(DuneError::InvalidConfig(
                    "Lantern FakeIP DNS conflicts with the legacy global configuration".into(),
                ));
            }
            original.insert("fakeip".into(), fakeip);
        }
        Ok(Self {
            original: Value::Object(original),
            servers,
        })
    }

    fn outbound_references(&self) -> Vec<String> {
        self.servers
            .values()
            .filter_map(|server| server.get("detour").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    fn render(self, outbound_tags: &BTreeMap<String, String>) -> Result<Value, DuneError> {
        let dns_tags = self
            .servers
            .keys()
            .enumerate()
            .map(|(index, tag)| (tag.clone(), format!("lantern-dns-{}", index + 1)))
            .collect::<BTreeMap<_, _>>();
        let mut servers = Vec::new();
        for (tag, server) in &self.servers {
            let mut server = server.clone();
            server["tag"] = json!(dns_tags.get(tag).expect("mapped DNS server"));
            if server.get("detour").and_then(Value::as_str).is_some() {
                rewrite_tag_field(&mut server, "detour", outbound_tags)?;
            }
            if server
                .get("address_resolver")
                .and_then(Value::as_str)
                .is_some()
            {
                rewrite_tag_field(&mut server, "address_resolver", &dns_tags)?;
            }
            servers.push(server);
        }
        let mut result = self.original.as_object().expect("DNS object").clone();
        result.insert("servers".into(), Value::Array(servers));
        if let Some(rules) = result.get("rules").and_then(Value::as_array) {
            let mut mapped_rules = Vec::new();
            for rule in rules {
                let mut rule = rule.clone();
                if rule.get("server").and_then(Value::as_str).is_some() {
                    rewrite_tag_field(&mut rule, "server", &dns_tags)?;
                }
                mapped_rules.push(rule);
            }
            result.insert("rules".into(), Value::Array(mapped_rules));
        }
        if result.get("final").and_then(Value::as_str).is_some() {
            let mut final_field = json!({"final": result["final"].clone()});
            rewrite_tag_field(&mut final_field, "final", &dns_tags)?;
            result.insert("final".into(), final_field["final"].clone());
        }
        Ok(Value::Object(result))
    }
}

fn rewrite_tag_field(
    value: &mut Value,
    field: &str,
    tags: &BTreeMap<String, String>,
) -> Result<(), DuneError> {
    let Some(tag) = value.get(field).and_then(Value::as_str) else {
        return Ok(());
    };
    let mapped = if let Some(mapped) = tags.get(tag) {
        mapped.clone()
    } else if matches!(field, "detour" | "default") && is_builtin_reference(tag) {
        tag.to_owned()
    } else {
        return Err(DuneError::InvalidConfig(format!(
            "sing-box {field} reference is missing"
        )));
    };
    value[field] = Value::String(mapped);
    Ok(())
}

fn default_dns() -> Value {
    json!({"servers":[{"tag":"remote","address":"https://1.1.1.1/dns-query","detour":"proxy"},{"tag":"local","address":"local","detour":"direct"}],"rules":[],"final":"remote","strategy":"prefer_ipv4"})
}

fn diagnostic_tag(tag: &str) -> String {
    tag.chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dune_domain::{ServerSource, ServerVisibility};

    fn server(payload: Value) -> ServerConfig {
        let mut server = dune_config::server_from_payload(
            "socks://192.0.2.1:1080#test",
            ServerVisibility::Public,
            ServerSource::Lantern,
        )
        .unwrap();
        server.engine = EngineKind::SingBox;
        server.payload = payload.to_string();
        server.metadata = BTreeMap::from([("selected_tag".into(), "selected".into())]);
        server
    }

    #[test]
    fn preserves_transitive_outbounds_endpoints_and_required_dns() {
        let payload = json!({
            "schema":LANTERN_PAYLOAD_SCHEMA,
            "singbox_version":SINGBOX_VERSION,
            "selected_tag":"selected",
            "outbounds":[
                {"type":"vless","tag":"selected","server":"192.0.2.1","server_port":443,"detour":"transport"},
                {"type":"shadowtls","tag":"transport","server":"192.0.2.2","server_port":443,"detour":"foundation"},
                {"type":"direct","tag":"foundation"},
                {"type":"socks","tag":"unrelated","server":"192.0.2.99","server_port":1080},
                {"type":"selector","tag":"dns-dialer","outbounds":["selected","direct"],"default":"selected"}
            ],
            "endpoints":[
                {"type":"wireguard","tag":"wg","server":"192.0.2.3","server_port":51820,"detour":"foundation"}
            ],
            "dns":{
                "servers":[
                    {"tag":"provider","address":"https://1.1.1.1/dns-query","detour":"dns-dialer"},
                    {"tag":"bootstrap","address":"1.1.1.1","detour":"wg"}
                ],
                "rules":[{"domain_suffix":"example.com","server":"bootstrap"}],
                "final":"provider"
            }
        });
        let config = build_singbox_config(&server(payload), &[], true, true, 1080, 9090).unwrap();
        let outbounds = config["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|outbound| outbound["tag"] == "proxy"));
        assert!(!outbounds
            .iter()
            .any(|outbound| outbound["server"] == "192.0.2.99"));
        assert!(config["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|endpoint| endpoint["type"] == "wireguard"));
        let proxy = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == "proxy")
            .unwrap();
        assert!(proxy["detour"]
            .as_str()
            .unwrap()
            .starts_with("lantern-dependency-"));
        assert_eq!(config["dns"]["servers"].as_array().unwrap().len(), 2);
        assert!(config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|server| server["tag"].as_str().unwrap().starts_with("lantern-dns-")));
        assert!(config["dns"]["final"]
            .as_str()
            .unwrap()
            .starts_with("lantern-dns-"));
    }

    #[test]
    fn rejects_conflicting_duplicate_tags_and_port_zero() {
        let duplicate = json!({
            "selected_tag":"selected",
            "outbounds":[
                {"type":"vless","tag":"selected","server":"192.0.2.1","server_port":443},
                {"type":"trojan","tag":"selected","server":"192.0.2.2","server_port":443}
            ]
        });
        assert!(build_singbox_config(&server(duplicate), &[], true, true, 1080, 9090).is_err());
        let zero = json!({
            "selected_tag":"selected",
            "outbounds":[{"type":"vless","tag":"selected","server":"192.0.2.1","server_port":0}]
        });
        assert!(build_singbox_config(&server(zero), &[], true, true, 1080, 9090).is_err());
    }

    #[test]
    fn cached_singbox_11115_accepts_dependency_and_dns_schema() {
        let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../third_party/sing-box/1.11.15/sing-box-v2ray");
        if !binary.exists() {
            return;
        }
        let payload = json!({
            "schema":LANTERN_PAYLOAD_SCHEMA,
            "singbox_version":SINGBOX_VERSION,
            "selected_tag":"selected",
            "outbounds":[
                {"type":"socks","tag":"selected","server":"192.0.2.1","server_port":1080,"detour":"transport"},
                {"type":"socks","tag":"transport","server":"192.0.2.2","server_port":1080,"detour":"direct"}
            ],
            "dns":{
                // Structural fixture matching the live Lantern 1.14 response.
                "servers":[{
                    "tag":"provider","type":"https","server":"1.1.1.1",
                    "server_port":443,"path":"/dns-query","detour":"transport"
                },{
                    "tag":"fake","type":"fakeip",
                    "inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"
                }],
                "rules":[
                    {"query_type":["A","AAAA"],"server":"fake"},
                    {"domain_suffix":["blocked.example"],"action":"predefined","rcode":"NOERROR"}
                ],
                "final":"provider",
                "strategy":"prefer_ipv4"
            }
        });
        let config = build_singbox_config(&server(payload), &[], true, true, 1080, 9090).unwrap();
        let https = config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| {
                server["address"]
                    .as_str()
                    .is_some_and(|address| address.starts_with("https://"))
            })
            .unwrap();
        assert_eq!(https["address"], "https://1.1.1.1:443/dns-query");
        assert!(https.get("type").is_none());
        let fake = config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| server["address"] == "fakeip")
            .unwrap();
        assert!(fake.get("inet4_range").is_none());
        assert_eq!(config["dns"]["fakeip"]["enabled"], true);
        assert_eq!(config["dns"]["fakeip"]["inet4_range"], "198.18.0.0/15");
        assert_eq!(config["dns"]["fakeip"]["inet6_range"], "fc00::/18");
        assert!(config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|server| server["address"] == "rcode://success"));
        assert!(config["dns"]["rules"][1].get("action").is_none());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let output = std::process::Command::new(binary)
            .arg("check")
            .arg("-c")
            .arg(path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "sing-box rejected generated config: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn wireguard_endpoint_and_peer_outbound_are_selectable() {
        // 1.11 endpoint form: endpoint lives under `endpoints`, peer carries
        // address/port, and there are no top-level server fields.
        let endpoint_payload = json!({
            "schema":LANTERN_PAYLOAD_SCHEMA,
            "singbox_version":SINGBOX_VERSION,
            "selected_tag":"selected",
            "outbounds":[],
            "endpoints":[
                {"type":"wireguard","tag":"selected","private_key":"cGFzc3dvcmQ=",
                 "address":["10.0.0.2/32"],
                 "peers":[{"address":"192.0.2.9","port":51820,"public_key":"cGFzc3dvcmQ=",
                           "allowed_ips":["0.0.0.0/0"]}]}
            ]
        });
        let config =
            build_singbox_config(&server(endpoint_payload), &[], true, true, 1080, 9090).unwrap();
        let endpoints = config["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0]["tag"], "proxy");
        assert_eq!(endpoints[0]["peers"][0]["address"], "192.0.2.9");
        assert_eq!(config["route"]["final"], "proxy");

        // Legacy peer outbound form: peers carry server/server_port.
        let peer_payload = json!({
            "schema":LANTERN_PAYLOAD_SCHEMA,
            "singbox_version":SINGBOX_VERSION,
            "selected_tag":"selected",
            "outbounds":[
                {"type":"wireguard","tag":"selected","private_key":"cGFzc3dvcmQ=",
                 "local_address":["10.0.0.2/32"],
                 "peers":[{"server":"192.0.2.9","server_port":51820,"public_key":"cGFzc3dvcmQ="}]}
            ]
        });
        let config =
            build_singbox_config(&server(peer_payload), &[], true, true, 1080, 9090).unwrap();
        let proxy = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["peers"][0]["server"], "192.0.2.9");

        // A peer with port zero is still invalid.
        let zero_peer = json!({
            "selected_tag":"selected",
            "endpoints":[
                {"type":"wireguard","tag":"selected","private_key":"k",
                 "address":["10.0.0.2/32"],
                 "peers":[{"address":"192.0.2.9","port":0,"public_key":"p"}]}
            ]
        });
        assert!(build_singbox_config(&server(zero_peer), &[], true, true, 1080, 9090).is_err());
    }

    #[test]
    fn every_advertised_proxy_type_is_accepted_by_pinned_engine() {
        // SUPPORTED_PROXIES must be exactly what the pinned 1.11.15 binary
        // implements as a selectable outbound; anytls (1.12+) is excluded.
        assert!(!SUPPORTED_PROXIES.contains(&"anytls"));
        let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../third_party/sing-box/1.11.15/sing-box-v2ray");
        if !binary.exists() {
            return;
        }
        let uuid = "00000000-0000-0000-0000-000000000000";
        let tls = json!({"enabled":true,"server_name":"example.com","insecure":true});
        let cases: Vec<Value> = vec![
            json!({"type":"vless","tag":"selected","server":"192.0.2.1","server_port":443,"uuid":uuid}),
            json!({"type":"vmess","tag":"selected","server":"192.0.2.1","server_port":443,"uuid":uuid,"security":"auto"}),
            json!({"type":"trojan","tag":"selected","server":"192.0.2.1","server_port":443,"password":"p"}),
            json!({"type":"shadowsocks","tag":"selected","server":"192.0.2.1","server_port":8388,"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng=="}),
            json!({"type":"hysteria","tag":"selected","server":"192.0.2.1","server_port":443,"auth_str":"p","up_mbps":10,"down_mbps":10,"tls":tls}),
            json!({"type":"hysteria2","tag":"selected","server":"192.0.2.1","server_port":443,"password":"p","tls":tls}),
            json!({"type":"tuic","tag":"selected","server":"192.0.2.1","server_port":443,"uuid":uuid,"password":"p","congestion_control":"bbr","tls":tls}),
            json!({"type":"wireguard","tag":"selected","server":"192.0.2.1","server_port":51820,"private_key":"cGFzc3dvcmQtdGVzdC1rZXktAAAAAAAAAAAAAAAAAAA=","peer_public_key":"cGFzc3dvcmQtdGVzdC1rZXktAAAAAAAAAAAAAAAAAAA=","local_address":["10.0.0.2/32"]}),
            json!({"type":"shadowtls","tag":"selected","server":"192.0.2.1","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"example.com"},"detour":"direct"}),
            json!({"type":"ssh","tag":"selected","server":"192.0.2.1","server_port":22,"user":"u","password":"p"}),
            json!({"type":"socks","tag":"selected","server":"192.0.2.1","server_port":1080,"version":"5","username":"u","password":"p"}),
            json!({"type":"http","tag":"selected","server":"192.0.2.1","server_port":8080,"username":"u","password":"p"}),
        ];
        assert_eq!(cases.len(), SUPPORTED_PROXIES.len());
        for outbound in cases {
            let kind = outbound["type"].as_str().unwrap().to_owned();
            assert!(
                SUPPORTED_PROXIES.contains(&kind.as_str()),
                "fixture type {kind} not advertised"
            );
            let payload = json!({
                "schema":LANTERN_PAYLOAD_SCHEMA,
                "singbox_version":SINGBOX_VERSION,
                "selected_tag":"selected",
                "outbounds":[outbound]
            });
            let config =
                build_singbox_config(&server(payload), &[], true, true, 1080, 9090).unwrap();
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("config.json");
            std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
            let output = std::process::Command::new(&binary)
                .arg("check")
                .arg("-c")
                .arg(path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "sing-box 1.11.15 rejected {kind}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        // anytls must be rejected before the engine is even consulted.
        let anytls = json!({
            "selected_tag":"selected",
            "outbounds":[{"type":"anytls","tag":"selected","server":"192.0.2.1","server_port":443,"password":"p"}]
        });
        assert!(build_singbox_config(&server(anytls), &[], true, true, 1080, 9090).is_err());
    }

    #[test]
    fn https_dns_migration_rejects_unsupported_behavior() {
        let real_shape = json!({
            "tag":"provider","type":"https","server":"1.1.1.1",
            "server_port":443,"path":"/dns-query","detour":"proxy"
        });
        let mut with_headers = real_shape.clone();
        with_headers["headers"] = json!({"x-unsupported":"value"});
        assert!(normalize_dns_server(&with_headers).is_err());
        assert!(normalize_dns_server(&json!({"tag":"local","type":"local"})).is_err());
        assert!(normalize_dns_server(&json!({
            "tag":"fake","type":"fakeip","inet4_range":"198.18.0.0/33"
        }))
        .is_err());
        let mut with_resolver = real_shape;
        with_resolver["domain_resolver"] = json!("bootstrap");
        let (migrated, fakeip) = normalize_dns_server(&with_resolver).unwrap();
        assert!(fakeip.is_none());
        assert_eq!(migrated["address_resolver"], "bootstrap");
        assert!(migrated.get("domain_resolver").is_none());
        let mut dns = json!({"rules":[{
            "domain_suffix":["blocked.example"],"action":"predefined",
            "rcode":"NOERROR","answer":["blocked.example. IN A 192.0.2.1"]
        }]})
        .as_object()
        .unwrap()
        .clone();
        assert!(normalize_predefined_rules(&mut dns, &mut BTreeMap::new()).is_err());
    }

    #[test]
    fn rejects_new_dns_schema_instead_of_claiming_support() {
        let payload = json!({
            "selected_tag":"selected",
            "outbounds":[{"type":"vless","tag":"selected","server":"192.0.2.1","server_port":443}],
            "dns":{"servers":[{"tag":"new","type":"https","server":"1.1.1.1"}]}
        });
        assert!(build_singbox_config(&server(payload), &[], true, true, 1080, 9090).is_err());
    }
}
