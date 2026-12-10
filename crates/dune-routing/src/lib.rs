mod normalize;
mod pipeline;
mod presets;

pub use normalize::{normalize_application, normalize_domain, normalize_rule_value};
pub use pipeline::{ApplicationMatcher, CompiledRoute, RoutePipeline};
pub use presets::{apply_preset, Preset, PRESETS};

use dune_domain::{RouteAction, RouteDecision, RouteRule, RouteTarget, RuleKind};
use std::net::IpAddr;

/// Lantern-style deterministic smart-routing matcher. Domain suffixes match the
/// domain itself and its subdomains; the shared compiled order selects the
/// narrowest applicable route before considering the default action.
#[derive(Debug, Clone)]
pub struct SmartRouter {
    pipeline: RoutePipeline,
    rules: Vec<RouteRule>,
    default_action: RouteAction,
}

impl SmartRouter {
    pub fn new(rules: Vec<RouteRule>, default_action: RouteAction) -> Self {
        let pipeline = RoutePipeline::compile(rules);
        let rules = pipeline
            .routes()
            .iter()
            .map(|route| route.rule().clone())
            .collect();
        Self {
            pipeline,
            rules,
            default_action,
        }
    }

    pub fn decide(&self, target: &RouteTarget) -> RouteDecision {
        let matched = self.pipeline.first_match(target);
        RouteDecision {
            action: matched.map(|r| r.action).unwrap_or(self.default_action),
            matched_rule: matched.map(|r| r.id),
        }
    }

    pub fn rules(&self) -> &[RouteRule] {
        &self.rules
    }

    pub fn default_action(&self) -> RouteAction {
        self.default_action
    }

    pub fn xray_domain_rules(&self) -> Vec<(RouteAction, String)> {
        self.rules
            .iter()
            .filter(|r| r.kind == RuleKind::Domain)
            .map(|r| (r.action, format!("domain:{}", r.value)))
            .collect()
    }

    pub fn application_rules(&self) -> impl Iterator<Item = &RouteRule> {
        self.rules
            .iter()
            .filter(|r| r.kind == RuleKind::Application)
    }

    /// Generates user routes in exactly the same order used by `decide`.
    /// Platform-specific bootstrap rules (DNS and LAN bypass) remain the
    /// caller's responsibility.
    pub fn singbox_rules(&self, proxy_outbound: &str) -> Vec<serde_json::Value> {
        self.pipeline.singbox_rules(proxy_outbound)
    }
}

/// These routes stay outside the tunnel in smart mode, mirroring the purpose of
/// Lantern's private/LAN bypass rather than routing local services through Xray.
pub fn is_local_or_private(input: &str) -> bool {
    if input.eq_ignore_ascii_case("localhost")
        || input.ends_with(".local")
        || input.ends_with(".internal")
    {
        return true;
    }
    input.parse::<IpAddr>().is_ok_and(|ip| match ip {
        IpAddr::V4(ip) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn rule(value: &str, kind: RuleKind, action: RouteAction) -> RouteRule {
        RouteRule {
            id: Uuid::new_v4(),
            value: value.into(),
            kind,
            action,
            enabled: true,
        }
    }

    #[test]
    fn subdomains_and_apex_match_but_lookalikes_do_not() {
        let router = SmartRouter::new(
            vec![rule("example.com", RuleKind::Domain, RouteAction::Direct)],
            RouteAction::Proxy,
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Domain("api.example.com".into()))
                .action,
            RouteAction::Direct
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Domain("example.com".into()))
                .action,
            RouteAction::Direct
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Domain("notexample.com".into()))
                .action,
            RouteAction::Proxy
        );
    }

    #[test]
    fn more_specific_rule_wins() {
        let router = SmartRouter::new(
            vec![
                rule("example.com", RuleKind::Domain, RouteAction::Proxy),
                rule("bank.example.com", RuleKind::Domain, RouteAction::Direct),
                rule("0.0.0.0/0", RuleKind::IpCidr, RouteAction::Proxy),
                rule("192.0.2.0/24", RuleKind::IpCidr, RouteAction::Proxy),
                rule("192.0.2.8/32", RuleKind::IpCidr, RouteAction::Direct),
            ],
            RouteAction::Proxy,
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Domain("login.bank.example.com".into()))
                .action,
            RouteAction::Direct
        );
        assert_eq!(
            router.decide(&RouteTarget::Ip("192.0.2.8".into())).action,
            RouteAction::Direct
        );
    }

    #[test]
    fn android_packages_and_windows_paths_match() {
        let router = SmartRouter::new(
            vec![
                rule(
                    "org.telegram.messenger",
                    RuleKind::Application,
                    RouteAction::Proxy,
                ),
                rule(
                    r"C:\Program Files\Telegram\Telegram.exe",
                    RuleKind::Application,
                    RouteAction::Direct,
                ),
            ],
            RouteAction::Direct,
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Application("org.telegram.messenger".into()))
                .action,
            RouteAction::Proxy
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Application(
                    r"c:\program files\telegram\telegram.exe".into()
                ))
                .action,
            RouteAction::Direct
        );
        assert_eq!(
            router
                .decide(&RouteTarget::Application(r"C:\Other\Telegram.exe".into()))
                .matched_rule,
            None
        );
    }

    #[test]
    fn domain_ip_literals_are_exposed_as_cidrs_to_existing_engines() {
        let router = SmartRouter::new(
            vec![rule("2001:db8::1", RuleKind::Domain, RouteAction::Direct)],
            RouteAction::Proxy,
        );
        assert_eq!(router.rules()[0].kind, RuleKind::IpCidr);
        assert_eq!(router.rules()[0].value, "2001:db8::1/128");
        assert!(router.xray_domain_rules().is_empty());
    }
}
