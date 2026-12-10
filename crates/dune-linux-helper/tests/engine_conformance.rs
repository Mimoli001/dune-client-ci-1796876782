use dune_config::server_from_payload;
use dune_domain::{RouteAction, RouteRule, RuleKind, ServerSource, ServerVisibility};
use dune_routing::RoutePipeline;

fn rules() -> Vec<RouteRule> {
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
fn unchanged_singbox_engine_uses_shared_order_and_host_semantics() {
    let server = server_from_payload(
        r#"{"type":"trojan","server":"example.net","server_port":443,"password":"secret"}"#,
        ServerVisibility::Private,
        ServerSource::Imported,
    )
    .unwrap();
    let config =
        dune_singbox::build_singbox_config(&server, &rules(), true, false, 1080, 1081).unwrap();
    let actual = config["route"]["rules"].as_array().unwrap();
    let expected = RoutePipeline::compile(rules()).singbox_rules("proxy");
    assert_eq!(actual, &expected);
}

#[test]
fn unchanged_xray_engine_receives_compiled_ip_hosts_and_specificity() {
    let server = server_from_payload(
        "trojan://pw@example.net:443#Test",
        ServerVisibility::Private,
        ServerSource::Imported,
    )
    .unwrap();
    let config =
        dune_xray::build_xray_config(&server, &rules(), true, false, 1080, 1081, 1082).unwrap();
    let routes = config["routing"]["rules"].as_array().unwrap();
    assert!(routes.iter().any(|route| route["ip"]
        .as_array()
        .is_some_and(|values| values.iter().any(|value| value == "192.0.2.8/32"))));
    assert!(routes.iter().any(|route| route["ip"]
        .as_array()
        .is_some_and(|values| values.iter().any(|value| value == "2001:db8::8/128"))));
    let bank = routes
        .iter()
        .position(|route| route["domain"][0] == "domain:bank.example.com")
        .unwrap();
    let broad = routes
        .iter()
        .position(|route| route["domain"][0] == "domain:example.com")
        .unwrap();
    let default_ip = routes
        .iter()
        .position(|route| route["ip"][0] == "0.0.0.0/0")
        .unwrap();
    assert!(bank < broad);
    assert!(broad < default_ip);
}
