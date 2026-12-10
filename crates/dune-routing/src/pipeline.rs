use crate::{normalize_application, normalize_domain, normalize_rule_value};
use dune_domain::{RouteAction, RouteRule, RouteTarget, RuleKind};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::{cmp::Ordering, net::IpAddr};

/// A normalized application matcher. A path rule only matches that path; it
/// must not turn into a basename rule when it reaches a platform router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationMatcher {
    Any,
    Name(String),
    Path(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Matcher {
    Domain(String),
    Ip(IpNet),
    Application(ApplicationMatcher),
}

/// One validated route in the single order used by matching and sing-box
/// generation. Invalid and disabled routes are excluded during compilation.
#[derive(Debug, Clone)]
pub struct CompiledRoute {
    rule: RouteRule,
    matcher: Matcher,
}

impl CompiledRoute {
    pub fn rule(&self) -> &RouteRule {
        &self.rule
    }

    fn compile(mut rule: RouteRule) -> Option<Self> {
        if !rule.enabled || rule.value.trim().is_empty() {
            return None;
        }
        let matcher = match rule.kind {
            RuleKind::Domain => {
                let value = normalize_domain(&rule.value).ok()?;
                if let Ok(ip) = value.parse::<IpAddr>() {
                    // Domain UI entries historically accepted IP literals. Give
                    // them real host-IP semantics instead of domain suffix or
                    // IPv4-only /32 behavior.
                    rule.kind = RuleKind::IpCidr;
                    rule.value = IpNet::from(ip).to_string();
                    Matcher::Ip(IpNet::from(ip))
                } else {
                    rule.value = value.clone();
                    Matcher::Domain(value)
                }
            }
            RuleKind::IpCidr => {
                let value = normalize_rule_value(&rule.value, RuleKind::IpCidr).ok()?;
                let network = value.parse::<IpNet>().ok()?;
                rule.value = value;
                Matcher::Ip(network)
            }
            RuleKind::Application => {
                rule.value = rule.value.trim().to_owned();
                let value = rule.value.as_str();
                let application = if value == "*" {
                    ApplicationMatcher::Any
                } else if is_process_path(value) {
                    ApplicationMatcher::Path(normalize_process_path(value))
                } else {
                    ApplicationMatcher::Name(normalize_application(value))
                };
                Matcher::Application(application)
            }
        };
        Some(Self { rule, matcher })
    }

    fn matches(&self, target: &RouteTarget) -> bool {
        match (&self.matcher, target) {
            (Matcher::Domain(suffix), RouteTarget::Domain(input)) => {
                if input.trim().trim_end_matches('.').parse::<IpAddr>().is_ok() {
                    return false;
                }
                let Ok(domain) = normalize_domain(input) else {
                    return false;
                };
                domain == *suffix
                    || domain
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.') && !prefix.is_empty())
            }
            (Matcher::Ip(network), RouteTarget::Ip(input)) => input
                .trim()
                .parse::<IpAddr>()
                .is_ok_and(|ip| network.contains(&ip)),
            (Matcher::Ip(network), RouteTarget::Domain(input)) => input
                .trim()
                .trim_end_matches('.')
                .parse::<IpAddr>()
                .is_ok_and(|ip| network.contains(&ip)),
            (Matcher::Application(pattern), RouteTarget::Application(input)) => {
                let input = input.trim();
                match pattern {
                    ApplicationMatcher::Any => !input.is_empty(),
                    ApplicationMatcher::Name(name) => normalize_application(input) == *name,
                    ApplicationMatcher::Path(path) => {
                        is_process_path(input) && normalize_process_path(input) == *path
                    }
                }
            }
            _ => false,
        }
    }

    fn singbox_rule(&self, proxy_outbound: &str) -> Value {
        let outbound = if self.rule.action == RouteAction::Proxy {
            proxy_outbound
        } else {
            "direct"
        };
        match &self.matcher {
            Matcher::Domain(domain) => {
                json!({"domain_suffix":[domain],"outbound":outbound})
            }
            Matcher::Ip(network) => json!({"ip_cidr":[network.to_string()],"outbound":outbound}),
            Matcher::Application(ApplicationMatcher::Any) => {
                json!({"process_name":["*"],"outbound":outbound})
            }
            Matcher::Application(ApplicationMatcher::Name(name)) => {
                json!({"process_name":[name],"outbound":outbound})
            }
            Matcher::Application(ApplicationMatcher::Path(_)) => {
                // Keep the original spelling and separators for the operating
                // system. Matching uses normalize_process_path, while sing-box
                // receives an actual process_path rather than process_name.
                json!({"process_path":[self.rule.value],"outbound":outbound})
            }
        }
    }
}

/// Ordered route compilation shared by the interactive matcher and privileged
/// platform routers. Exact host IPs precede suffix/network rules; within each
/// matcher family the narrowest route always wins.
#[derive(Debug, Clone, Default)]
pub struct RoutePipeline {
    routes: Vec<CompiledRoute>,
}

impl RoutePipeline {
    pub fn compile(rules: impl IntoIterator<Item = RouteRule>) -> Self {
        let mut routes = rules
            .into_iter()
            .filter_map(CompiledRoute::compile)
            .collect::<Vec<_>>();
        routes.sort_by(|a, b| {
            compare_matchers(&a.matcher, &b.matcher).then_with(|| a.rule.id.cmp(&b.rule.id))
        });
        Self { routes }
    }

    pub fn first_match(&self, target: &RouteTarget) -> Option<&RouteRule> {
        self.routes
            .iter()
            .find(|route| route.matches(target))
            .map(|route| &route.rule)
    }

    pub fn routes(&self) -> &[CompiledRoute] {
        &self.routes
    }

    pub fn singbox_rules(&self, proxy_outbound: &str) -> Vec<Value> {
        self.routes
            .iter()
            .map(|route| route.singbox_rule(proxy_outbound))
            .collect()
    }
}

fn compare_matchers(a: &Matcher, b: &Matcher) -> Ordering {
    matcher_rank(b)
        .cmp(&matcher_rank(a))
        .then_with(|| match (a, b) {
            (Matcher::Domain(a), Matcher::Domain(b)) => domain_specificity(b)
                .cmp(&domain_specificity(a))
                .then_with(|| a.cmp(b)),
            (Matcher::Ip(a), Matcher::Ip(b)) => b
                .prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.to_string().cmp(&b.to_string())),
            (Matcher::Application(a), Matcher::Application(b)) => {
                application_rank(b).cmp(&application_rank(a))
            }
            _ => Ordering::Equal,
        })
}

// Domain routes are evaluated before non-host CIDRs so a default or broad IP
// route cannot hide a specific domain. Exact host IPs remain the narrowest IP
// routes. Application routes only participate when process data is available.
fn matcher_rank(matcher: &Matcher) -> u8 {
    match matcher {
        Matcher::Ip(network) if network.prefix_len() == network.max_prefix_len() => 4,
        Matcher::Application(_) => 3,
        Matcher::Domain(_) => 2,
        Matcher::Ip(_) => 1,
    }
}

fn domain_specificity(domain: &str) -> (usize, usize) {
    (domain.split('.').count(), domain.len())
}

fn application_rank(application: &ApplicationMatcher) -> u8 {
    match application {
        ApplicationMatcher::Path(_) => 3,
        ApplicationMatcher::Name(_) => 2,
        ApplicationMatcher::Any => 1,
    }
}

fn is_process_path(value: &str) -> bool {
    value.contains('/') || value.contains('\\')
}

fn normalize_process_path(value: &str) -> String {
    let value = value.trim();
    let windows_path = value.contains('\\')
        || value
            .as_bytes()
            .get(1)
            .is_some_and(|separator| *separator == b':');
    let value = value.replace('\\', "/");
    if windows_path {
        value.to_ascii_lowercase()
    } else {
        value
    }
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
    fn narrow_domains_and_networks_precede_broad_routes() {
        let pipeline = RoutePipeline::compile(vec![
            rule("0.0.0.0/0", RuleKind::IpCidr, RouteAction::Proxy),
            rule("example.com", RuleKind::Domain, RouteAction::Proxy),
            rule("10.0.0.0/8", RuleKind::IpCidr, RouteAction::Proxy),
            rule("bank.example.com", RuleKind::Domain, RouteAction::Direct),
            rule("10.1.0.0/16", RuleKind::IpCidr, RouteAction::Direct),
        ]);
        let generated = pipeline.singbox_rules("xray");
        assert_eq!(generated[0]["domain_suffix"][0], "bank.example.com");
        assert_eq!(generated[1]["domain_suffix"][0], "example.com");
        assert_eq!(generated[2]["ip_cidr"][0], "10.1.0.0/16");
        assert_eq!(generated[3]["ip_cidr"][0], "10.0.0.0/8");
        assert_eq!(generated[4]["ip_cidr"][0], "0.0.0.0/0");
    }

    #[test]
    fn ip_literals_have_exact_v4_and_v6_host_semantics() {
        let pipeline = RoutePipeline::compile(vec![
            rule("192.0.2.8", RuleKind::Domain, RouteAction::Direct),
            rule("2001:db8::8", RuleKind::Domain, RouteAction::Direct),
        ]);
        let generated = pipeline.singbox_rules("xray");
        assert!(generated
            .iter()
            .any(|route| route["ip_cidr"][0] == "192.0.2.8/32"));
        assert!(generated
            .iter()
            .any(|route| route["ip_cidr"][0] == "2001:db8::8/128"));
        assert!(generated
            .iter()
            .all(|route| route.get("domain_suffix").is_none()));
        assert!(pipeline
            .first_match(&RouteTarget::Domain("192.0.2.8".into()))
            .is_some());
        assert!(pipeline
            .first_match(&RouteTarget::Ip("2001:db8::8".into()))
            .is_some());
        assert!(pipeline
            .first_match(&RouteTarget::Ip("192.0.2.9".into()))
            .is_none());
    }

    #[test]
    fn domain_suffixes_never_match_ip_text() {
        let pipeline =
            RoutePipeline::compile(vec![rule("0.2.8", RuleKind::Domain, RouteAction::Direct)]);
        assert!(pipeline
            .first_match(&RouteTarget::Ip("192.0.2.8".into()))
            .is_none());
    }

    #[test]
    fn unix_process_paths_remain_case_sensitive() {
        let pipeline = RoutePipeline::compile(vec![rule(
            "/opt/Safe/App",
            RuleKind::Application,
            RouteAction::Direct,
        )]);
        assert!(pipeline
            .first_match(&RouteTarget::Application("/opt/Safe/App".into()))
            .is_some());
        assert!(pipeline
            .first_match(&RouteTarget::Application("/opt/safe/app".into()))
            .is_none());
    }

    #[test]
    fn process_paths_do_not_degenerate_to_process_names() {
        let pipeline = RoutePipeline::compile(vec![
            rule(
                r"C:\Safe\Telegram.exe",
                RuleKind::Application,
                RouteAction::Direct,
            ),
            rule("firefox", RuleKind::Application, RouteAction::Proxy),
        ]);
        assert_eq!(
            pipeline
                .first_match(&RouteTarget::Application(r"C:\Safe\Telegram.exe".into()))
                .map(|rule| rule.action),
            Some(RouteAction::Direct)
        );
        assert!(pipeline
            .first_match(&RouteTarget::Application(
                r"C:\Unrelated\Telegram.exe".into()
            ))
            .is_none());
        let generated = pipeline.singbox_rules("xray");
        assert!(generated
            .iter()
            .any(|route| route.get("process_path").is_some()));
        assert!(generated
            .iter()
            .any(|route| route["process_name"][0] == "firefox"));
    }
}
