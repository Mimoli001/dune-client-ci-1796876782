use dune_domain::{DuneError, RuleKind};
use std::path::Path;
use url::{Host, Url};

pub fn normalize_domain(input: &str) -> Result<String, DuneError> {
    let mut value = input.trim().trim_end_matches('.').to_owned();
    if value.is_empty() {
        return Err(DuneError::InvalidConfig("site name is empty".into()));
    }
    let wildcard = value.starts_with("*.");
    if wildcard {
        value = value[2..].to_owned();
    }
    if value.contains("://") {
        let url = Url::parse(&value).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        value = url.host_str().unwrap_or_default().to_owned();
    } else {
        value = value.split('/').next().unwrap_or_default().to_owned();
        value = value.strip_prefix("www.").unwrap_or(&value).to_owned();
    }
    if let Ok(ip) = value
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
    {
        return Ok(ip.to_string());
    }
    let host =
        Host::parse(&value).map_err(|_| DuneError::InvalidConfig("invalid domain".into()))?;
    let domain = match host {
        Host::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            domain.strip_prefix("www.").unwrap_or(&domain).to_owned()
        }
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    if domain.is_empty() || domain.chars().any(char::is_whitespace) {
        return Err(DuneError::InvalidConfig("invalid domain".into()));
    }
    Ok(domain)
}

pub fn normalize_application(input: &str) -> String {
    let value = input.trim().replace('\\', "/");
    Path::new(&value)
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or(&value)
        .to_ascii_lowercase()
}

pub fn normalize_rule_value(input: &str, kind: RuleKind) -> Result<String, DuneError> {
    match kind {
        RuleKind::Domain => normalize_domain(input),
        RuleKind::Application => {
            let value = input.trim();
            if value.is_empty() {
                Err(DuneError::InvalidConfig("application name is empty".into()))
            } else {
                Ok(value.chars().take(160).collect())
            }
        }
        RuleKind::IpCidr => {
            let value = input.trim();
            if let Ok(ip) = value.parse::<std::net::IpAddr>() {
                return Ok(ipnet::IpNet::from(ip).to_string());
            }
            value
                .parse::<ipnet::IpNet>()
                .map(|v| v.to_string())
                .map_err(|_| DuneError::InvalidConfig("invalid IP/CIDR".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_unicode_domains() {
        assert_eq!(
            normalize_domain("https://WWW.Example.com/path?q=1").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_domain("https://مثال.ir/").unwrap(),
            "xn--mgbh0fb.ir"
        );
    }

    #[test]
    fn normalizes_process_paths() {
        assert_eq!(
            normalize_application(r"C:\Program Files\Telegram\Telegram.exe"),
            "telegram.exe"
        );
    }

    #[test]
    fn bare_ip_rules_use_the_address_family_host_prefix() {
        assert_eq!(
            normalize_rule_value("192.0.2.8", RuleKind::IpCidr).unwrap(),
            "192.0.2.8/32"
        );
        assert_eq!(
            normalize_rule_value("2001:db8::8", RuleKind::IpCidr).unwrap(),
            "2001:db8::8/128"
        );
    }
}
