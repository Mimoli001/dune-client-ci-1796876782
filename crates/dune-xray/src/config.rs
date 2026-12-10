use dune_config::parse_config;
use dune_domain::{DuneError, EngineKind, RouteAction, RouteRule, RuleKind, ServerConfig};
use dune_routing::SmartRouter;
use serde_json::{json, Value};

pub fn build_xray_config(
    server: &ServerConfig,
    rules: &[RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
    socks_port: u16,
    http_port: u16,
    api_port: u16,
) -> Result<Value, DuneError> {
    if server.engine != EngineKind::Xray {
        return Err(DuneError::InvalidConfig(
            "this server requires the sing-box engine".into(),
        ));
    }
    let parsed = parse_config(&server.payload)?;
    let mut outbound = parsed
        .xray_outbound
        .ok_or_else(|| DuneError::InvalidConfig("missing Xray outbound".into()))?;
    outbound["tag"] = json!("proxy");
    let router = SmartRouter::new(
        rules.to_vec(),
        if default_proxy {
            RouteAction::Proxy
        } else {
            RouteAction::Direct
        },
    );
    let mut routing_rules = vec![
        json!({"type":"field","inboundTag":["dune-api"],"outboundTag":"api"}),
        // Non-local DNS requests carry this tag through Xray routing. Without
        // it, the resolver can bypass the selected default and leak locally.
        json!({"type":"field","inboundTag":["dune-dns"],"outboundTag":tag(router.default_action())}),
    ];
    if bypass_lan {
        routing_rules.push(json!({"type":"field","ip":["geoip:private"],"outboundTag":"direct"}));
        routing_rules.push(json!({"type":"field","domain":["localhost","domain:local","domain:internal"],"outboundTag":"direct"}));
    }
    for rule in router.rules() {
        match rule.kind {
            RuleKind::Domain => {
                let domain = rule.value.trim_start_matches("*.").trim_end_matches('.');
                if domain.parse::<std::net::IpAddr>().is_ok() {
                    continue;
                }
                routing_rules.push(json!({"type":"field","domain":[format!("domain:{domain}")],"outboundTag":tag(rule.action)}));
            }
            RuleKind::IpCidr => routing_rules
                .push(json!({"type":"field","ip":[rule.value],"outboundTag":tag(rule.action)})),
            RuleKind::Application => {
                // Application attribution is enforced by Android VpnService or
                // the desktop privileged helper, never by pretending it is a domain.
            }
        }
    }
    Ok(json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "policy": {"system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}},
        "api": {"tag": "api", "services": ["StatsService"]},
        "dns": {"tag":"dune-dns", "servers": [{"address":"https://1.1.1.1/dns-query","skipFallback":true}], "queryStrategy": "UseIP"},
        "inbounds": [
            {"tag":"dune-socks","listen":"127.0.0.1","port":socks_port,"protocol":"socks","settings":{"auth":"noauth","udp":true,"ip":"127.0.0.1"},"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}},
            {"tag":"dune-http","listen":"127.0.0.1","port":http_port,"protocol":"http","settings":{"allowTransparent":false},"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}},
            {"tag":"dune-api","listen":"127.0.0.1","port":api_port,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}
        ],
        "outbounds": [outbound,
            {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP"}},
            {"tag":"block","protocol":"blackhole","settings":{}},
            {"tag":"dns-out","protocol":"dns","settings":{}}
        ],
        "routing": {"domainStrategy":"IPIfNonMatch","rules":routing_rules,
            "balancers":[]},
        "_dune": {"defaultOutbound": tag(router.default_action())}
    }))
}

fn tag(action: RouteAction) -> &'static str {
    match action {
        RouteAction::Proxy => "proxy",
        RouteAction::Direct => "direct",
    }
}

/// Removes Dune's informational key before handing the JSON to Xray.
pub fn finalize(mut config: Value, default_proxy: bool) -> Value {
    config.as_object_mut().map(|v| v.remove("_dune"));
    config["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"field","network":"udp","port":"53","outboundTag":"dns-out"
        }));
    if !default_proxy {
        config["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"field","outboundTag":"direct"}));
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use dune_config::server_from_payload;
    use dune_domain::{ServerSource, ServerVisibility};

    #[test]
    fn generates_loopback_api_and_routes() {
        let server = server_from_payload(
            "trojan://pw@example.com:443#Test",
            ServerVisibility::Public,
            ServerSource::Imported,
        )
        .unwrap();
        let config = build_xray_config(&server, &[], true, true, 1080, 1081, 1082).unwrap();
        assert_eq!(config["inbounds"][2]["listen"], "127.0.0.1");
        assert_eq!(config["outbounds"][0]["tag"], "proxy");
        assert_eq!(config["api"]["services"], json!(["StatsService"]));
        assert_eq!(config["dns"]["tag"], "dune-dns");
        assert_eq!(
            config["dns"]["servers"][0]["address"],
            "https://1.1.1.1/dns-query"
        );
        assert!(config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|server| server["address"]
                .as_str()
                .is_some_and(|address| !address.contains("+local://") && address != "localhost")));
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|rule| {
            rule["inboundTag"] == json!(["dune-dns"]) && rule["outboundTag"] == "proxy"
        }));
        assert!(rules.len() >= 3);
    }
}
