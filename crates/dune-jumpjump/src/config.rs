use dune_config::{CoreType, JumpJumpBundle};
use dune_domain::{DuneError, RouteRule, RuleKind};
use dune_routing::RoutePipeline;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPorts {
    pub original: Vec<u16>,
    pub mixed_or_socks: u16,
    /// Unused for sing-box and consequently allowed to be zero for that core.
    pub http: u16,
    pub api: u16,
}

/// Adapts a complete JumpJump core configuration for Dune's local listeners and
/// routing rules while retaining the original DNS, outbounds, and core features.
pub fn build_config(
    bundle: &JumpJumpBundle,
    rules: &[RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
    ports: &LocalPorts,
) -> Result<Value, DuneError> {
    bundle.validate()?;
    validate_original_ports(bundle, ports)?;
    match bundle.core_type {
        CoreType::Singbox => build_singbox(bundle, rules, default_proxy, bypass_lan, ports),
        CoreType::Xray => build_xray(bundle, rules, default_proxy, bypass_lan, ports),
    }
}

fn build_singbox(
    bundle: &JumpJumpBundle,
    rules: &[RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
    ports: &LocalPorts,
) -> Result<Value, DuneError> {
    require_port(ports.mixed_or_socks, "mixed port")?;
    require_port(ports.api, "API port")?;
    let mut core = bundle.core()?;

    let mut migration_rules =
        rebind_original_inbounds(&mut core, CoreType::Singbox, &ports.original)?;
    migrate_singbox_special_outbounds(&mut core, bundle)?;
    migration_rules.push(json!({"inbound":"dune-mixed","action":"sniff"}));
    ensure_new_inbound_tags(&core, &["dune-mixed"])?;
    core["inbounds"]
        .as_array_mut()
        .expect("validated array")
        .push(json!({
            "type":"mixed",
            "tag":"dune-mixed",
            "listen":"127.0.0.1",
            "listen_port":ports.mixed_or_socks
        }));

    add_missing_outbounds(
        &mut core,
        &[("direct", json!({"type":"direct","tag":"direct"}))],
    )?;

    let proxy_tag = bundle.channel.tcp_outbound_tag.as_str();
    let udp_proxy_tag = bundle.channel.udp_outbound_tag.as_str();
    let final_tag = if default_proxy { proxy_tag } else { "direct" };
    let dune_rules = singbox_dune_rules(rules, bypass_lan, proxy_tag, udp_proxy_tag);
    {
        let root = core.as_object_mut().expect("validated core object");
        let route = object_field(root, "route")?;
        let route_rules = array_field(route, "rules")?;
        let mut original_rules = std::mem::take(route_rules);
        original_rules.retain(|rule| !is_singbox_unconditional_catch_all(rule));
        let mut combined = migration_rules;
        combined.extend(dune_rules);
        combined.extend(original_rules);
        if default_proxy && proxy_tag != udp_proxy_tag {
            combined.push(json!({"network":"udp","outbound":udp_proxy_tag}));
        }
        *route_rules = combined;
        route.insert("final".into(), json!(final_tag));
    }

    sanitize_singbox_log(&mut core)?;
    let inbound_tags = tags_at(&core, "inbounds")?;
    let outbound_tags = tags_at(&core, "outbounds")?;
    let root = core.as_object_mut().expect("validated core object");
    let experimental = object_field(root, "experimental")?;
    let v2ray_api = object_field(experimental, "v2ray_api")?;
    v2ray_api.insert("listen".into(), json!(format!("127.0.0.1:{}", ports.api)));
    let stats = object_field(v2ray_api, "stats")?;
    stats.insert("enabled".into(), json!(true));
    stats.insert("inbounds".into(), json!(inbound_tags));
    stats.insert("outbounds".into(), json!(outbound_tags));
    validate_singbox_references(&core)?;
    Ok(core)
}

fn build_xray(
    bundle: &JumpJumpBundle,
    rules: &[RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
    ports: &LocalPorts,
) -> Result<Value, DuneError> {
    require_port(ports.mixed_or_socks, "SOCKS port")?;
    require_port(ports.http, "HTTP port")?;
    require_port(ports.api, "API port")?;
    let mut core = bundle.core()?;

    remove_xray_tun_inbounds(&mut core)?;
    rebind_original_inbounds(&mut core, CoreType::Xray, &ports.original)?;
    ensure_new_inbound_tags(&core, &["dune-socks", "dune-http", "dune-api"])?;
    core["inbounds"]
        .as_array_mut()
        .expect("validated array")
        .extend([
            json!({"tag":"dune-socks","listen":"127.0.0.1","port":ports.mixed_or_socks,"protocol":"socks","settings":{"auth":"noauth","udp":true,"ip":"127.0.0.1"},"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}),
            json!({"tag":"dune-http","listen":"127.0.0.1","port":ports.http,"protocol":"http","settings":{"allowTransparent":false},"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}),
            json!({"tag":"dune-api","listen":"127.0.0.1","port":ports.api,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}),
        ]);

    add_missing_outbounds(
        &mut core,
        &[
            (
                "direct",
                json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}),
            ),
            (
                "block",
                json!({"tag":"block","protocol":"blackhole","settings":{}}),
            ),
            (
                "dns-out",
                json!({"tag":"dns-out","protocol":"dns","settings":{}}),
            ),
        ],
    )?;

    sanitize_xray_log(&mut core)?;
    let api_tag = configure_xray_stats_and_api(&mut core)?;
    let dns_tags = secure_xray_dns(&mut core)?;
    let proxy_tag = bundle.channel.tcp_outbound_tag.as_str();
    let udp_proxy_tag = bundle.channel.udp_outbound_tag.as_str();
    let final_tag = if default_proxy { proxy_tag } else { "direct" };
    let dune_rules = xray_dune_rules(
        rules,
        bypass_lan,
        proxy_tag,
        udp_proxy_tag,
        &api_tag,
        &dns_tags,
        final_tag,
    );
    let root = core.as_object_mut().expect("validated core object");
    let routing = object_field(root, "routing")?;
    let routing_rules = array_field(routing, "rules")?;
    let mut original_rules = std::mem::take(routing_rules);
    original_rules.retain(|rule| !is_unconditional_catch_all(rule));
    let mut combined = dune_rules;
    combined.extend(original_rules);
    if default_proxy && proxy_tag != udp_proxy_tag {
        combined.push(json!({"type":"field","network":"udp","outboundTag":udp_proxy_tag}));
    }
    combined.push(json!({"type":"field","network":"tcp,udp","outboundTag":final_tag}));
    *routing_rules = combined;
    validate_xray_references(&core, &api_tag)?;
    Ok(core)
}

fn validate_original_ports(bundle: &JumpJumpBundle, ports: &LocalPorts) -> Result<(), DuneError> {
    let expected = bundle.original_inbound_count()?;
    if ports.original.len() != expected {
        return Err(invalid(
            "original local port count does not match core inbounds",
        ));
    }
    if ports.original.contains(&0) {
        return Err(invalid("original local ports must be between 1 and 65535"));
    }
    Ok(())
}

fn remove_xray_tun_inbounds(core: &mut Value) -> Result<(), DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let inbounds = array_field(root, "inbounds")?;
    let removed_tags = inbounds
        .iter()
        .filter(|inbound| inbound.get("protocol").and_then(Value::as_str) == Some("tun"))
        .filter_map(|inbound| inbound.get("tag").and_then(Value::as_str))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    inbounds.retain(|inbound| inbound.get("protocol").and_then(Value::as_str) != Some("tun"));
    if removed_tags.is_empty() {
        return Ok(());
    }
    if root
        .get("routing")
        .and_then(|routing| routing.get("rules"))
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            rules.iter().any(|rule| {
                rule.get("inboundTag").is_some_and(|tags| match tags {
                    Value::String(tag) => removed_tags.contains(tag),
                    Value::Array(tags) => tags
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|tag| removed_tags.iter().any(|removed| removed == tag)),
                    _ => false,
                })
            })
        })
    {
        return Err(invalid(
            "routing rules dependent on an original Xray TUN inbound are unsupported",
        ));
    }
    Ok(())
}

fn rebind_original_inbounds(
    core: &mut Value,
    core_type: CoreType,
    ports: &[u16],
) -> Result<Vec<Value>, DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let inbounds = array_field(root, "inbounds")?;
    if core_type == CoreType::Singbox {
        inbounds.retain(|inbound| inbound.get("type").and_then(Value::as_str) != Some("tun"));
    }
    if inbounds.len() != ports.len() {
        return Err(invalid(
            "original local port count does not match core inbounds",
        ));
    }
    let mut migration_rules = Vec::new();
    for (inbound, port) in inbounds.iter_mut().zip(ports) {
        let inbound = inbound
            .as_object_mut()
            .ok_or_else(|| invalid("every original inbound must be an object"))?;
        inbound.insert("listen".into(), json!("127.0.0.1"));
        inbound.insert(
            match core_type {
                CoreType::Singbox => "listen_port",
                CoreType::Xray => "port",
            }
            .into(),
            json!(port),
        );
        if core_type == CoreType::Singbox {
            let tag = inbound
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if let Some(strategy) = inbound.remove("domain_strategy") {
                if tag.is_empty() || strategy.as_str().is_none() {
                    return Err(invalid("legacy inbound domain_strategy is invalid"));
                }
                migration_rules.push(json!({"inbound":tag,"action":"resolve","strategy":strategy}));
            }
            let sniff = inbound
                .remove("sniff")
                .and_then(|value| value.as_bool())
                .unwrap_or(false);
            let timeout = inbound.remove("sniff_timeout");
            let override_destination = inbound
                .remove("sniff_override_destination")
                .and_then(|value| value.as_bool())
                .unwrap_or(false);
            if override_destination {
                return Err(invalid(
                    "sniff_override_destination was removed by sing-box 1.13 and cannot be preserved",
                ));
            }
            if sniff {
                if tag.is_empty() {
                    return Err(invalid("a sniffing original inbound requires a tag"));
                }
                let mut action = json!({"inbound":tag,"action":"sniff"});
                if let Some(timeout) = timeout {
                    action["timeout"] = timeout;
                }
                migration_rules.push(action);
            }
        }
    }
    Ok(migration_rules)
}

fn ensure_new_inbound_tags(core: &Value, dune_tags: &[&str]) -> Result<(), DuneError> {
    let inbounds = core["inbounds"].as_array().expect("validated array");
    if inbounds.iter().any(|inbound| {
        inbound
            .get("tag")
            .and_then(Value::as_str)
            .is_some_and(|tag| dune_tags.contains(&tag))
    }) {
        return Err(invalid("an original inbound uses a reserved Dune tag"));
    }
    Ok(())
}

fn migrate_singbox_special_outbounds(
    core: &mut Value,
    bundle: &JumpJumpBundle,
) -> Result<(), DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let outbounds = array_field(root, "outbounds")?;
    let mut block_tags = Vec::new();
    let mut dns_tags = Vec::new();
    for outbound in outbounds.iter() {
        let tag = outbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match outbound.get("type").and_then(Value::as_str) {
            Some("block") => block_tags.push(tag.to_owned()),
            Some("dns") => dns_tags.push(tag.to_owned()),
            _ => {}
        }
    }
    if [
        &bundle.channel.tcp_outbound_tag,
        &bundle.channel.udp_outbound_tag,
    ]
    .iter()
    .any(|tag| block_tags.contains(tag) || dns_tags.contains(tag))
    {
        return Err(invalid(
            "a selected channel uses a deprecated block or DNS outbound",
        ));
    }
    outbounds.retain(|outbound| {
        !matches!(
            outbound.get("type").and_then(Value::as_str),
            Some("block" | "dns")
        )
    });
    if block_tags.is_empty() && dns_tags.is_empty() {
        return Ok(());
    }
    let route = object_field(root, "route")?;
    let rules = array_field(route, "rules")?;
    for rule in rules {
        let Some(rule) = rule.as_object_mut() else {
            continue;
        };
        let Some(outbound) = rule.get("outbound").and_then(Value::as_str) else {
            continue;
        };
        if block_tags.iter().any(|tag| tag == outbound) {
            rule.remove("outbound");
            rule.insert("action".into(), json!("reject"));
        } else if dns_tags.iter().any(|tag| tag == outbound) {
            rule.remove("outbound");
            rule.insert("action".into(), json!("hijack-dns"));
        }
    }
    Ok(())
}

fn add_missing_outbounds(core: &mut Value, defaults: &[(&str, Value)]) -> Result<(), DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let outbounds = array_field(root, "outbounds")?;
    let mut tags: Vec<String> = outbounds
        .iter()
        .filter_map(|outbound| outbound.get("tag").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    for (tag, outbound) in defaults {
        if !tags.iter().any(|existing| existing == tag) {
            outbounds.push(outbound.clone());
            tags.push((*tag).to_owned());
        }
    }
    Ok(())
}

fn tags_at(core: &Value, key: &str) -> Result<Vec<String>, DuneError> {
    let values = core
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("core listener or outbound list is invalid"))?;
    let mut tags = Vec::new();
    for value in values {
        if let Some(tag) = value.get("tag").and_then(Value::as_str) {
            if !tags.iter().any(|existing| existing == tag) {
                tags.push(tag.to_owned());
            }
        }
    }
    Ok(tags)
}

fn singbox_dune_rules(
    rules: &[RouteRule],
    bypass_lan: bool,
    proxy_tag: &str,
    udp_proxy_tag: &str,
) -> Vec<Value> {
    let mut result = Vec::new();
    if bypass_lan {
        result.push(json!({"ip_cidr":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","fc00::/7","fe80::/10"],"outbound":"direct"}));
        result.push(json!({"domain_suffix":["local","internal","localhost"],"outbound":"direct"}));
    }
    let pipeline = RoutePipeline::compile(rules.to_vec());
    for (compiled, mut route) in pipeline
        .routes()
        .iter()
        .zip(pipeline.singbox_rules(proxy_tag))
    {
        if compiled.rule().kind == RuleKind::Application {
            let value = compiled.rule().value.as_str();
            let lower = value.to_ascii_lowercase();
            if route.get("process_name").is_some()
                && !lower.ends_with(".exe")
                && value.contains('.')
            {
                // Android libbox attributes packages rather than desktop process
                // names. Paths and executable names retain shared semantics.
                route
                    .as_object_mut()
                    .expect("route object")
                    .remove("process_name");
                route["package_name"] = json!([value]);
            }
        }
        if compiled.rule().action.is_proxy() && proxy_tag != udp_proxy_tag {
            let mut udp_route = route.clone();
            udp_route["network"] = json!("udp");
            udp_route["outbound"] = json!(udp_proxy_tag);
            result.push(udp_route);
        }
        result.push(route);
    }
    result
}

fn xray_dune_rules(
    rules: &[RouteRule],
    bypass_lan: bool,
    proxy_tag: &str,
    udp_proxy_tag: &str,
    api_tag: &str,
    dns_tags: &[String],
    final_tag: &str,
) -> Vec<Value> {
    let mut result = vec![json!({
        "type":"field",
        "inboundTag":["dune-api"],
        "outboundTag":api_tag
    })];
    result.extend(
        dns_tags
            .iter()
            .map(|tag| json!({"type":"field","inboundTag":[tag],"outboundTag":final_tag})),
    );
    if bypass_lan {
        result.push(json!({"type":"field","ip":["geoip:private"],"outboundTag":"direct"}));
        result.push(json!({"type":"field","domain":["localhost","domain:local","domain:internal"],"outboundTag":"direct"}));
    }
    let pipeline = RoutePipeline::compile(rules.to_vec());
    for (compiled, route) in pipeline
        .routes()
        .iter()
        .zip(pipeline.singbox_rules(proxy_tag))
    {
        let outbound = route["outbound"].as_str().expect("compiled outbound");
        let route = if let Some(domain) = route["domain_suffix"][0].as_str() {
            json!({"type":"field","domain":[format!("domain:{domain}")],"outboundTag":outbound})
        } else if let Some(network) = route["ip_cidr"][0].as_str() {
            json!({"type":"field","ip":[network],"outboundTag":outbound})
        } else {
            // Application attribution remains the responsibility of the
            // platform router, as in the existing dune-xray builder.
            continue;
        };
        if compiled.rule().action.is_proxy() && proxy_tag != udp_proxy_tag {
            let mut udp_route = route.clone();
            udp_route["network"] = json!("udp");
            udp_route["outboundTag"] = json!(udp_proxy_tag);
            result.push(udp_route);
        }
        result.push(route);
    }
    result
}

fn is_singbox_unconditional_catch_all(rule: &Value) -> bool {
    rule.as_object().is_some_and(|rule| {
        rule.contains_key("outbound")
            && rule
                .get("action")
                .is_none_or(|action| action.as_str() == Some("route"))
            && rule
                .keys()
                .all(|key| matches!(key.as_str(), "outbound" | "action"))
    })
}

fn is_unconditional_catch_all(rule: &Value) -> bool {
    let Some(rule) = rule.as_object() else {
        return false;
    };
    let has_target = rule.contains_key("outboundTag") || rule.contains_key("balancerTag");
    has_target
        && rule
            .get("network")
            .is_none_or(|network| network.as_str() == Some("tcp,udp"))
        && rule.keys().all(|key| {
            matches!(
                key.as_str(),
                "type" | "outboundTag" | "balancerTag" | "network"
            )
        })
}

fn sanitize_singbox_log(core: &mut Value) -> Result<(), DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let log = object_field(root, "log")?;
    log.insert("level".into(), json!("warn"));
    Ok(())
}

fn sanitize_xray_log(core: &mut Value) -> Result<(), DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let log = object_field(root, "log")?;
    log.insert("loglevel".into(), json!("warning"));
    Ok(())
}

fn configure_xray_stats_and_api(core: &mut Value) -> Result<String, DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    if !root.contains_key("stats") {
        root.insert("stats".into(), json!({}));
    }
    if !root.get("stats").and_then(Value::as_object).is_some() {
        return Err(invalid("Xray stats must be an object"));
    }

    let policy = object_field(root, "policy")?;
    let system = object_field(policy, "system")?;
    for key in [
        "statsInboundUplink",
        "statsInboundDownlink",
        "statsOutboundUplink",
        "statsOutboundDownlink",
    ] {
        system.insert(key.into(), json!(true));
    }

    let api = object_field(root, "api")?;
    let api_tag = match api.get("tag") {
        Some(Value::String(tag)) if !tag.is_empty() => tag.clone(),
        Some(Value::String(_)) | None => {
            api.insert("tag".into(), json!("api"));
            "api".into()
        }
        Some(_) => return Err(invalid("Xray API tag must be a string")),
    };
    let services = array_field(api, "services")?;
    // The loopback API is unauthenticated. Exposing HandlerService or any
    // provider-supplied service would permit configuration/control operations.
    *services = vec![json!("StatsService")];
    Ok(api_tag)
}

fn secure_xray_dns(core: &mut Value) -> Result<Vec<String>, DuneError> {
    let root = core.as_object_mut().expect("validated core object");
    let dns = object_field(root, "dns")?;
    let global_tag = match dns.get("tag") {
        Some(Value::String(tag)) if !tag.is_empty() => tag.clone(),
        Some(Value::String(_)) | None => {
            dns.insert("tag".into(), json!("dune-dns"));
            "dune-dns".into()
        }
        Some(_) => return Err(invalid("Xray DNS tag must be a string")),
    };
    let servers = array_field(dns, "servers")?;
    for server in servers.iter_mut() {
        match server {
            Value::String(address) => {
                if let Some(safe) = leak_safe_dns_address(address) {
                    *address = safe;
                } else {
                    *server = Value::Null;
                }
            }
            Value::Object(object) => {
                let Some(address) = object.get("address") else {
                    continue;
                };
                let address = address
                    .as_str()
                    .ok_or_else(|| invalid("Xray DNS server address must be text"))?;
                if let Some(safe) = leak_safe_dns_address(address) {
                    object.insert("address".into(), json!(safe));
                } else {
                    *server = Value::Null;
                }
            }
            _ => return Err(invalid("Xray DNS servers must contain text or objects")),
        }
    }
    servers.retain(|server| !server.is_null());
    if servers.is_empty() {
        servers.push(json!({"address":"https://1.1.1.1/dns-query","skipFallback":true}));
    }
    let mut tags = vec![global_tag];
    for tag in servers
        .iter()
        .filter_map(|server| server.get("tag"))
        .filter_map(Value::as_str)
        .filter(|tag| !tag.is_empty())
    {
        if !tags.iter().any(|existing| existing == tag) {
            tags.push(tag.to_owned());
        }
    }
    Ok(tags)
}

fn leak_safe_dns_address(address: &str) -> Option<String> {
    let address = address.trim();
    if address.is_empty()
        || address == "localhost"
        || address.starts_with("dhcp://")
        || address.starts_with("dhcp+")
    {
        return None;
    }
    for scheme in ["https", "quic", "tcp"] {
        let local = format!("{scheme}+local://");
        if let Some(rest) = address.strip_prefix(&local) {
            return Some(format!("{scheme}://{rest}"));
        }
    }
    if let Some(rest) = address.strip_prefix("udp://") {
        return Some(format!("tcp://{rest}"));
    }
    if address == "fakedns" || address.contains("://") {
        return Some(address.to_owned());
    }
    // Plain UDP resolvers and the localhost resolver are local-only in Xray.
    // TCP is non-local and therefore follows the explicitly tagged DNS route.
    Some(format!("tcp://{address}"))
}

fn validate_singbox_references(core: &Value) -> Result<(), DuneError> {
    let outbounds = core["outbounds"].as_array().expect("validated array");
    let tags = outbounds
        .iter()
        .filter_map(|outbound| outbound.get("tag"))
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    let require_outbound = |tag: &str| {
        if tags.contains(&tag) {
            Ok(())
        } else {
            Err(invalid(
                "core configuration contains a dangling outbound reference",
            ))
        }
    };
    if let Some(tag) = core
        .get("route")
        .and_then(|route| route.get("final"))
        .and_then(Value::as_str)
    {
        require_outbound(tag)?;
    }
    for rule in core
        .get("route")
        .and_then(|route| route.get("rules"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(tag) = rule.get("outbound").and_then(Value::as_str) {
            require_outbound(tag)?;
        }
    }
    for outbound in outbounds {
        if let Some(tag) = outbound.get("detour").and_then(Value::as_str) {
            require_outbound(tag)?;
        }
        if let Some(dependencies) = outbound.get("outbounds").and_then(Value::as_array) {
            for tag in dependencies.iter().filter_map(Value::as_str) {
                require_outbound(tag)?;
            }
        }
    }
    for server in core
        .get("dns")
        .and_then(|dns| dns.get("servers"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(tag) = server.get("detour").and_then(Value::as_str) {
            require_outbound(tag)?;
        }
    }
    for rule in core
        .get("dns")
        .and_then(|dns| dns.get("rules"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(tag) = rule.get("outbound").and_then(Value::as_str) {
            require_outbound(tag)?;
        }
    }
    validate_singbox_detours(core, &tags)?;
    Ok(())
}

fn validate_singbox_detours(value: &Value, tags: &[&str]) -> Result<(), DuneError> {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if key == "detour" && value.as_str().is_some_and(|tag| !tags.contains(&tag)) {
                    return Err(invalid(
                        "core configuration contains a dangling detour reference",
                    ));
                }
                validate_singbox_detours(value, tags)?;
            }
        }
        Value::Array(array) => {
            for value in array {
                validate_singbox_detours(value, tags)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_xray_references(core: &Value, api_tag: &str) -> Result<(), DuneError> {
    let outbounds = core["outbounds"].as_array().expect("validated array");
    let mut tags = outbounds
        .iter()
        .filter_map(|outbound| outbound.get("tag"))
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    tags.push(api_tag);
    let require_outbound = |tag: &str| {
        if tags.contains(&tag) {
            Ok(())
        } else {
            Err(invalid(
                "core configuration contains a dangling outbound reference",
            ))
        }
    };
    let balancers = core
        .get("routing")
        .and_then(|routing| routing.get("balancers"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|balancer| balancer.get("tag"))
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    for rule in core
        .get("routing")
        .and_then(|routing| routing.get("rules"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(tag) = rule.get("outboundTag").and_then(Value::as_str) {
            require_outbound(tag)?;
        }
        if let Some(tag) = rule.get("balancerTag").and_then(Value::as_str) {
            if !balancers.contains(&tag) {
                return Err(invalid(
                    "core configuration contains a dangling balancer reference",
                ));
            }
        }
    }
    for outbound in outbounds {
        for reference in [
            outbound.pointer("/proxySettings/tag"),
            outbound.pointer("/settings/proxySettings/tag"),
            outbound.pointer("/streamSettings/sockopt/dialerProxy"),
        ]
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        {
            require_outbound(reference)?;
        }
    }
    Ok(())
}

fn object_field<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>, DuneError> {
    let value = parent.entry(key.to_owned()).or_insert_with(|| json!({}));
    value
        .as_object_mut()
        .ok_or_else(|| invalid("core configuration object field has the wrong type"))
}

fn array_field<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Vec<Value>, DuneError> {
    let value = parent.entry(key.to_owned()).or_insert_with(|| json!([]));
    value
        .as_array_mut()
        .ok_or_else(|| invalid("core configuration array field has the wrong type"))
}

fn require_port(port: u16, name: &str) -> Result<(), DuneError> {
    if port == 0 {
        Err(invalid(format!("{name} must be between 1 and 65535")))
    } else {
        Ok(())
    }
}

fn invalid(message: impl Into<String>) -> DuneError {
    DuneError::InvalidConfig(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dune_config::{BundleMetadata, CHANNELS_ENV, JUMPJUMP_SCHEMA, SOCKS_PORT_ENV};
    use dune_domain::RouteAction;
    use std::collections::BTreeMap;

    fn make_bundle(core_type: CoreType, core: Value) -> JumpJumpBundle {
        let channel = json!({
            "nodeId":"node",
            "serverAddress":"192.0.2.1",
            "tcpOutboundTag":"selected-tcp",
            "udpOutboundTag":"selected-udp"
        });
        JumpJumpBundle {
            schema: JUMPJUMP_SCHEMA.into(),
            name: "test".into(),
            node_id: "node".into(),
            core_type,
            core_config: core.to_string(),
            core_runtime_env_vars: BTreeMap::from([
                (CHANNELS_ENV.into(), json!([channel]).to_string()),
                (SOCKS_PORT_ENV.into(), "1080".into()),
            ]),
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
            extra: BTreeMap::new(),
        }
    }

    fn ports() -> LocalPorts {
        LocalPorts {
            original: vec![12000],
            mixed_or_socks: 12001,
            http: 12002,
            api: 12003,
        }
    }

    fn proxy_rule() -> RouteRule {
        RouteRule::new("*.example.com".into(), RuleKind::Domain, RouteAction::Proxy)
    }

    fn singbox_bundle() -> JumpJumpBundle {
        make_bundle(
            CoreType::Singbox,
            json!({
                "customTopLevel":{"preserved":true},
                "log":{"level":"debug","timestamp":false},
                "dns":{"servers":[{"tag":"original-dns"}]},
                "inbounds":[
                    {"type":"tun","tag":"original-tun","listen":"::","listen_port":9999},
                    {"type":"mixed","tag":"original-in","listen":"0.0.0.0","listen_port":1080,"custom":true}
                ],
                "outbounds":[
                    {"tag":"selected-tcp","type":"vless","server":"192.0.2.10","server_port":443,"custom":true},
                    {"tag":"selected-udp","type":"vless","server":"192.0.2.11","server_port":8443},
                    {"tag":"direct","type":"direct","custom":"preserved"}
                ],
                "route":{"rules":[{"domain_suffix":["original.test"],"outbound":"selected-tcp"},{"outbound":"old"}],"final":"old","auto_detect_interface":false},
                "experimental":{"custom":true,"v2ray_api":{"custom":true,"stats":{"custom":true}}}
            }),
        )
    }

    #[test]
    fn singbox_preserves_core_and_prepends_dune_routes() {
        let bundle = singbox_bundle();
        let config = build_config(&bundle, &[proxy_rule()], true, false, &ports()).unwrap();
        assert_eq!(config["customTopLevel"]["preserved"], true);
        assert_eq!(config["dns"]["servers"][0]["tag"], "original-dns");
        assert_eq!(config["log"]["level"], "warn");
        assert_eq!(config["log"]["timestamp"], false);
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(config["inbounds"][0]["listen_port"], 12000);
        assert_eq!(config["inbounds"][0]["custom"], true);
        assert_eq!(config["inbounds"][1]["tag"], "dune-mixed");
        assert_eq!(config["route"]["final"], "selected-tcp");
        assert_eq!(config["route"]["auto_detect_interface"], false);
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["domain_suffix"][0], "example.com");
        assert_eq!(rules[1]["network"], "udp");
        assert_eq!(rules[1]["outbound"], "selected-udp");
        assert_eq!(rules[2]["domain_suffix"][0], "example.com");
        assert_eq!(rules[2]["outbound"], "selected-tcp");
        assert_eq!(rules[3]["domain_suffix"][0], "original.test");
        assert!(rules.iter().all(|rule| rule["outbound"] != "old"));
        assert_eq!(rules.last().unwrap()["network"], "udp");
        assert_eq!(rules.last().unwrap()["outbound"], "selected-udp");
        assert_eq!(config["outbounds"][0]["tag"], "selected-tcp");
        assert_eq!(config["outbounds"][0]["custom"], true);
        assert_eq!(config["outbounds"][1]["tag"], "selected-udp");
        assert_eq!(config["outbounds"][1]["server_port"], 8443);
        assert_eq!(config["outbounds"][2]["custom"], "preserved");
    }

    #[test]
    fn singbox_stats_cover_every_listener_and_do_not_duplicate_defaults() {
        let bundle = singbox_bundle();
        let mut local_ports = ports();
        local_ports.http = 0;
        let config = build_config(&bundle, &[], false, true, &local_ports).unwrap();
        assert_eq!(config["route"]["final"], "direct");
        assert_eq!(config["experimental"]["custom"], true);
        assert_eq!(config["experimental"]["v2ray_api"]["custom"], true);
        assert_eq!(
            config["experimental"]["v2ray_api"]["listen"],
            "127.0.0.1:12003"
        );
        let stats = &config["experimental"]["v2ray_api"]["stats"];
        assert_eq!(stats["custom"], true);
        assert_eq!(stats["enabled"], true);
        assert_eq!(stats["inbounds"], json!(["original-in", "dune-mixed"]));
        let outbound_stats = stats["outbounds"].as_array().unwrap();
        for tag in ["selected-tcp", "selected-udp", "direct"] {
            assert!(outbound_stats.iter().any(|value| value == tag));
        }
        let direct_count = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|outbound| outbound["tag"] == "direct")
            .count();
        assert_eq!(direct_count, 1);
        assert_eq!(config["route"]["rules"][1]["outbound"], "direct");
    }

    #[test]
    fn singbox_converts_applications_and_rejects_dune_tag_collisions() {
        let bundle = singbox_bundle();
        let app = RouteRule::new(
            "org.example.app".into(),
            RuleKind::Application,
            RouteAction::Proxy,
        );
        let config = build_config(&bundle, &[app], true, false, &ports()).unwrap();
        assert_eq!(
            config["route"]["rules"][1]["package_name"][0],
            "org.example.app"
        );
        assert_eq!(config["route"]["rules"][1]["network"], "udp");
        assert_eq!(config["route"]["rules"][1]["outbound"], "selected-udp");
        assert_eq!(config["route"]["rules"][2]["outbound"], "selected-tcp");

        let mut collision = singbox_bundle();
        let mut core = collision.core().unwrap();
        core["inbounds"][1]["tag"] = json!("dune-mixed");
        collision.core_config = core.to_string();
        assert!(build_config(&collision, &[], true, false, &ports()).is_err());
    }

    fn xray_bundle() -> JumpJumpBundle {
        make_bundle(
            CoreType::Xray,
            json!({
                "customTopLevel":{"preserved":true},
                "log":{"loglevel":"debug","access":"none"},
                "dns":{"servers":["original-dns"]},
                "inbounds":[{"tag":"original-in","listen":"0.0.0.0","port":1080,"custom":true}],
                "outbounds":[
                    {"tag":"selected-tcp","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":443}]},"custom":true},
                    {"tag":"selected-udp","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.11","port":8443}]}},
                    {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"AsIs"}}
                ],
                "api":{"tag":"original-api","services":["StatsService","HandlerService"],"custom":true},
                "stats":{"custom":true},
                "policy":{"custom":true,"system":{"custom":true}},
                "routing":{
                    "domainStrategy":"IPIfNonMatch",
                    "balancers":[{"tag":"original-balancer","selector":[]}],
                    "rules":[
                        {"type":"field","domain":["original.test"],"outboundTag":"selected-tcp"},
                        {"type":"field","outboundTag":"direct"},
                        {"type":"field","outboundTag":"selected-tcp"}
                    ]
                }
            }),
        )
    }

    #[test]
    fn xray_preserves_core_routes_balancers_and_selected_udp() {
        let bundle = xray_bundle();
        let config = build_config(&bundle, &[proxy_rule()], true, false, &ports()).unwrap();
        assert_eq!(config["customTopLevel"]["preserved"], true);
        assert_eq!(config["dns"]["servers"][0], "tcp://original-dns");
        assert_eq!(config["log"]["loglevel"], "warning");
        assert_eq!(config["log"]["access"], "none");
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(config["inbounds"][0]["port"], 12000);
        assert_eq!(config["inbounds"][0]["custom"], true);
        assert_eq!(config["inbounds"][1]["tag"], "dune-socks");
        assert_eq!(config["inbounds"][2]["tag"], "dune-http");
        assert_eq!(config["inbounds"][3]["tag"], "dune-api");
        assert_eq!(config["outbounds"][0]["tag"], "selected-tcp");
        assert_eq!(config["outbounds"][0]["custom"], true);
        assert_eq!(config["outbounds"][1]["tag"], "selected-udp");
        assert_eq!(config["outbounds"][2]["settings"]["domainStrategy"], "AsIs");
        assert_eq!(config["routing"]["domainStrategy"], "IPIfNonMatch");
        assert_eq!(
            config["routing"]["balancers"][0]["tag"],
            "original-balancer"
        );
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "original-api");
        assert_eq!(rules[1]["inboundTag"], json!(["dune-dns"]));
        assert_eq!(rules[1]["outboundTag"], "selected-tcp");
        assert_eq!(rules[2]["domain"][0], "domain:example.com");
        assert_eq!(rules[2]["network"], "udp");
        assert_eq!(rules[2]["outboundTag"], "selected-udp");
        assert_eq!(rules[3]["domain"][0], "domain:example.com");
        assert_eq!(rules[3]["outboundTag"], "selected-tcp");
        assert_eq!(rules[4]["domain"][0], "original.test");
        assert_eq!(rules[5]["network"], "udp");
        assert_eq!(rules[5]["outboundTag"], "selected-udp");
        assert_eq!(rules.last().unwrap()["outboundTag"], "selected-tcp");
        assert_eq!(
            rules
                .iter()
                .filter(|rule| is_unconditional_catch_all(rule))
                .count(),
            1
        );
    }

    #[test]
    fn xray_stats_api_and_direct_default_are_idempotent() {
        let bundle = xray_bundle();
        let config = build_config(&bundle, &[], false, true, &ports()).unwrap();
        assert_eq!(config["stats"]["custom"], true);
        assert_eq!(config["policy"]["custom"], true);
        assert_eq!(config["policy"]["system"]["custom"], true);
        for key in [
            "statsInboundUplink",
            "statsInboundDownlink",
            "statsOutboundUplink",
            "statsOutboundDownlink",
        ] {
            assert_eq!(config["policy"]["system"][key], true);
        }
        assert_eq!(config["api"]["custom"], true);
        assert_eq!(config["api"]["services"], json!(["StatsService"]));
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["outboundTag"], "direct");
        let direct_count = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|outbound| outbound["tag"] == "direct")
            .count();
        assert_eq!(direct_count, 1);
        assert_eq!(config["route"], Value::Null);
    }

    fn conformance_rules() -> Vec<RouteRule> {
        vec![
            RouteRule::new("0.0.0.0/0".into(), RuleKind::IpCidr, RouteAction::Proxy),
            RouteRule::new("example.com".into(), RuleKind::Domain, RouteAction::Proxy),
            RouteRule::new(
                "bank.example.com".into(),
                RuleKind::Domain,
                RouteAction::Direct,
            ),
            RouteRule::new("192.0.2.8".into(), RuleKind::Domain, RouteAction::Direct),
            RouteRule::new("2001:db8::8".into(), RuleKind::Domain, RouteAction::Direct),
        ]
    }

    #[test]
    fn shared_route_pipeline_cross_engine_conformance_corpus() {
        let rules = conformance_rules();
        let pipeline = RoutePipeline::compile(rules.clone());
        let expected_singbox = pipeline
            .routes()
            .iter()
            .zip(pipeline.singbox_rules("selected-tcp"))
            .flat_map(|(compiled, route)| {
                let mut routes = Vec::new();
                if compiled.rule().action.is_proxy() {
                    let mut udp = route.clone();
                    udp["network"] = json!("udp");
                    udp["outbound"] = json!("selected-udp");
                    routes.push(udp);
                }
                routes.push(route);
                routes
            })
            .collect::<Vec<_>>();
        let singbox = build_config(&singbox_bundle(), &rules, true, false, &ports()).unwrap();
        let singbox_rules = singbox["route"]["rules"].as_array().unwrap();
        assert_eq!(
            &singbox_rules[1..1 + expected_singbox.len()],
            expected_singbox
        );
        assert!(singbox_rules[1 + expected_singbox.len()..]
            .iter()
            .any(|rule| rule["domain_suffix"][0] == "original.test"));

        let expected_xray = pipeline
            .singbox_rules("selected-tcp")
            .into_iter()
            .flat_map(|route| {
                let outbound = route["outbound"].as_str().unwrap();
                let converted = if let Some(domain) = route["domain_suffix"][0].as_str() {
                    json!({"type":"field","domain":[format!("domain:{domain}")],"outboundTag":outbound})
                } else {
                    json!({"type":"field","ip":[route["ip_cidr"][0]],"outboundTag":outbound})
                };
                let mut routes = Vec::new();
                if outbound == "selected-tcp" {
                    let mut udp = converted.clone();
                    udp["network"] = json!("udp");
                    udp["outboundTag"] = json!("selected-udp");
                    routes.push(udp);
                }
                routes.push(converted);
                routes
            })
            .collect::<Vec<_>>();
        let xray = build_config(&xray_bundle(), &rules, true, false, &ports()).unwrap();
        let xray_rules = xray["routing"]["rules"].as_array().unwrap();
        assert_eq!(&xray_rules[2..2 + expected_xray.len()], expected_xray);
        assert!(xray_rules[2 + expected_xray.len()..]
            .iter()
            .any(|rule| rule["domain"][0] == "original.test"));
        assert_eq!(xray["routing"]["balancers"][0]["tag"], "original-balancer");
    }

    #[test]
    fn shared_application_semantics_preserve_paths_names_and_android_packages() {
        let rules = vec![
            RouteRule::new(
                r"C:\Safe\Telegram.exe".into(),
                RuleKind::Application,
                RouteAction::Direct,
            ),
            RouteRule::new("firefox".into(), RuleKind::Application, RouteAction::Proxy),
            RouteRule::new(
                "org.telegram.messenger".into(),
                RuleKind::Application,
                RouteAction::Proxy,
            ),
        ];
        let config = build_config(&singbox_bundle(), &rules, true, false, &ports()).unwrap();
        let routes = config["route"]["rules"].as_array().unwrap();
        assert!(routes.iter().any(|route| {
            route["process_path"][0] == r"C:\Safe\Telegram.exe" && route["outbound"] == "direct"
        }));
        assert!(routes.iter().any(|route| {
            route["process_name"][0] == "firefox" && route["outbound"] == "selected-tcp"
        }));
        assert!(routes.iter().any(|route| {
            route["package_name"][0] == "org.telegram.messenger"
                && route["outbound"] == "selected-tcp"
        }));
        let path = routes
            .iter()
            .position(|route| route.get("process_path").is_some())
            .unwrap();
        let name = routes
            .iter()
            .position(|route| route["process_name"][0] == "firefox")
            .unwrap();
        assert!(path < name);

        let xray = build_config(&xray_bundle(), &rules, true, false, &ports()).unwrap();
        assert!(xray["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("process_name").is_none()
                && rule.get("process_path").is_none()
                && rule.get("package_name").is_none()));
    }

    #[test]
    fn ip_valued_domain_rules_use_host_prefixes_and_xray_ip_matchers() {
        let rules = vec![
            RouteRule::new("192.0.2.8".into(), RuleKind::Domain, RouteAction::Direct),
            RouteRule::new("2001:db8::8".into(), RuleKind::Domain, RouteAction::Direct),
        ];
        let singbox = build_config(&singbox_bundle(), &rules, false, false, &ports()).unwrap();
        let singbox_rules = singbox["route"]["rules"].as_array().unwrap();
        assert!(singbox_rules
            .iter()
            .any(|rule| rule["ip_cidr"][0] == "192.0.2.8/32"));
        assert!(singbox_rules
            .iter()
            .any(|rule| rule["ip_cidr"][0] == "2001:db8::8/128"));

        let xray = build_config(&xray_bundle(), &rules, false, false, &ports()).unwrap();
        let xray_rules = xray["routing"]["rules"].as_array().unwrap();
        assert!(xray_rules
            .iter()
            .any(|rule| rule["ip"][0] == "192.0.2.8/32"));
        assert!(xray_rules
            .iter()
            .any(|rule| rule["ip"][0] == "2001:db8::8/128"));
    }

    #[test]
    fn singbox_removes_modern_unconditional_catch_all_only() {
        let mut bundle = singbox_bundle();
        let mut core = bundle.core().unwrap();
        core["route"]["rules"] = json!([
            {"action":"route","outbound":"old"},
            {"action":"route","domain_suffix":["kept.test"],"outbound":"selected-tcp"}
        ]);
        bundle.core_config = core.to_string();
        let config = build_config(&bundle, &[], false, false, &ports()).unwrap();
        let rules = config["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|rule| rule["outbound"] != "old"));
        assert!(rules
            .iter()
            .any(|rule| rule["domain_suffix"][0] == "kept.test"));
    }

    #[test]
    fn xray_drops_unreferenced_original_tun_and_rejects_tun_dependencies() {
        let mut bundle = xray_bundle();
        let mut core = bundle.core().unwrap();
        core["inbounds"].as_array_mut().unwrap().insert(
            0,
            json!({"tag":"provider-tun","protocol":"tun","port":9999}),
        );
        bundle.core_config = core.to_string();
        assert_eq!(bundle.original_inbound_count().unwrap(), 1);
        let config = build_config(&bundle, &[], true, false, &ports()).unwrap();
        assert!(config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|inbound| inbound["protocol"] != "tun"));

        let mut dependent = bundle;
        let mut core = dependent.core().unwrap();
        core["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"field","inboundTag":["provider-tun"],"outboundTag":"direct"}));
        dependent.core_config = core.to_string();
        assert!(build_config(&dependent, &[], true, false, &ports()).is_err());
    }

    #[test]
    fn migration_rejects_every_dangling_outbound_dependency() {
        let mut singbox = singbox_bundle();
        let mut core = singbox.core().unwrap();
        core["outbounds"].as_array_mut().unwrap().extend([
            json!({"tag":"legacy-block","type":"block"}),
            json!({"tag":"selector","type":"selector","outbounds":["legacy-block"]}),
        ]);
        core["dns"]["servers"][0]["detour"] = json!("legacy-block");
        singbox.core_config = core.to_string();
        assert!(build_config(&singbox, &[], true, false, &ports()).is_err());

        let mut xray = xray_bundle();
        let mut core = xray.core().unwrap();
        core["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"field","domain":["dangling.test"],"outboundTag":"removed"}));
        xray.core_config = core.to_string();
        assert!(build_config(&xray, &[], true, false, &ports()).is_err());
    }

    #[test]
    fn xray_dns_never_uses_local_resolver_mode_and_follows_default_route() {
        let mut bundle = xray_bundle();
        let mut core = bundle.core().unwrap();
        core["dns"] = json!({"servers":[
            "https+local://1.1.1.1/dns-query",
            "localhost",
            "8.8.8.8",
            "udp://4.4.4.4",
            {"tag":"provider-dns","address":"tcp+local://9.9.9.9"}
        ]});
        bundle.core_config = core.to_string();
        let config = build_config(&bundle, &[], true, false, &ports()).unwrap();
        let addresses = config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|server| {
                server
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| server["address"].as_str().map(str::to_owned))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            addresses,
            [
                "https://1.1.1.1/dns-query",
                "tcp://8.8.8.8",
                "tcp://4.4.4.4",
                "tcp://9.9.9.9"
            ]
        );
        let rules = config["routing"]["rules"].as_array().unwrap();
        for tag in ["dune-dns", "provider-dns"] {
            assert!(rules.iter().any(|rule| {
                rule["inboundTag"] == json!([tag]) && rule["outboundTag"] == "selected-tcp"
            }));
        }
    }

    #[test]
    fn singbox_migrates_legacy_special_outbounds_to_rule_actions() {
        let mut bundle = singbox_bundle();
        let mut core = bundle.core().unwrap();
        core["outbounds"].as_array_mut().unwrap().extend([
            json!({"tag":"legacy-block","type":"block"}),
            json!({"tag":"legacy-dns","type":"dns"}),
        ]);
        core["route"]["rules"] = json!([
            {"domain_suffix":["blocked.test"],"outbound":"legacy-block"},
            {"protocol":"dns","outbound":"legacy-dns"}
        ]);
        bundle.core_config = core.to_string();
        let config = build_config(&bundle, &[], true, false, &ports()).unwrap();
        assert!(config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|outbound| { !matches!(outbound["type"].as_str(), Some("block" | "dns")) }));
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[1]["action"], "reject");
        assert_eq!(rules[2]["action"], "hijack-dns");
    }
}
