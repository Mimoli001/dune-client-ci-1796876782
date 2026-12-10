use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use dune_domain::DuneError;
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeMap, net::SocketAddr};

pub const MASTERDNSVPN_SCHEMA: &str = "dune.masterdnsvpn.v1";
const MAX_PROFILE_BYTES: usize = 64 * 1024;
// Unpadded base64url expands input to ceil(8n/6) bytes. Check this bound
// before asking the decoder to allocate for an untrusted profile.
const MAX_PROFILE_ENCODED_BYTES: usize = (MAX_PROFILE_BYTES * 4).div_ceil(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterDnsProfile {
    pub domains: Vec<String>,
    pub resolver: SocketAddr,
    pub key: String,
}

#[derive(Deserialize)]
struct Encryption {
    id: u8,
    key: String,
}

impl MasterDnsProfile {
    pub fn from_uri(input: &str) -> Result<Self, DuneError> {
        let encoded = input
            .strip_prefix("masterdnsvpn://")
            .ok_or_else(|| invalid("not a MasterDnsVPN profile"))?;
        if encoded.len() > MAX_PROFILE_ENCODED_BYTES {
            return Err(invalid("MasterDnsVPN profile is too large"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| invalid("MasterDnsVPN profile is not valid base64url"))?;
        if bytes.len() > MAX_PROFILE_BYTES {
            return Err(invalid("MasterDnsVPN profile is too large"));
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("MasterDnsVPN profile is not valid JSON"))?;
        if value.get("schema").and_then(Value::as_str) != Some(MASTERDNSVPN_SCHEMA) {
            return Err(invalid("unsupported MasterDnsVPN schema"));
        }
        let domains = value
            .get("domains")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("MasterDnsVPN domains are missing"))?
            .iter()
            .map(|domain| {
                let domain = domain
                    .as_str()
                    .ok_or_else(|| invalid("MasterDnsVPN domain is not text"))?
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !valid_domain(&domain) {
                    return Err(invalid("MasterDnsVPN domain is invalid"));
                }
                Ok(domain)
            })
            .collect::<Result<Vec<_>, DuneError>>()?;
        if domains.is_empty() {
            return Err(invalid("MasterDnsVPN needs at least one domain"));
        }
        let mut unique_domains: Vec<String> = Vec::with_capacity(domains.len());
        for domain in domains {
            if !unique_domains.contains(&domain) {
                unique_domains.push(domain);
            }
        }
        let domains = unique_domains;
        // The server profile records how the client must listen; the engine
        // always serves loopback SOCKS5, so a profile asking for anything
        // else is not the contract this client implements.
        if let Some(mode) = value.get("mode") {
            if mode
                .as_str()
                .is_none_or(|mode| !mode.eq_ignore_ascii_case("socks5"))
            {
                return Err(invalid("MasterDnsVPN mode must be socks5"));
            }
        }
        if let Some(listen) = value.get("listen") {
            let listen = listen
                .as_object()
                .ok_or_else(|| invalid("MasterDnsVPN listen must be an object"))?;
            if let Some(ip) = listen.get("ip") {
                if ip.as_str() != Some("127.0.0.1") {
                    return Err(invalid("MasterDnsVPN listen IP must be 127.0.0.1"));
                }
            }
            if let Some(port) = listen.get("port") {
                let valid = port
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .is_some_and(|port| port != 0);
                if !valid {
                    return Err(invalid("MasterDnsVPN listen port is invalid"));
                }
            }
        }
        let resolver = value
            .get("resolvers")
            .and_then(Value::as_array)
            .and_then(|values| values.first())
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("MasterDnsVPN resolver is missing"))?
            .parse::<SocketAddr>()
            .map_err(|_| invalid("MasterDnsVPN resolver must be an IP:port literal"))?;
        if resolver.port() == 0
            || resolver.ip().is_unspecified()
            || resolver.ip().is_multicast()
            || resolver.ip().is_loopback()
        {
            return Err(invalid(
                "MasterDnsVPN resolver address is not remotely usable",
            ));
        }
        if value
            .get("resolvers")
            .and_then(Value::as_array)
            .is_some_and(|values| values.len() != 1)
        {
            return Err(invalid(
                "exactly one direct MasterDnsVPN resolver is supported",
            ));
        }
        let encryption: Encryption = serde_json::from_value(
            value
                .get("encryption")
                .cloned()
                .ok_or_else(|| invalid("MasterDnsVPN encryption is missing"))?,
        )
        .map_err(|_| invalid("MasterDnsVPN encryption is invalid"))?;
        if encryption.id != 5
            || encryption.key.len() != 32
            || !encryption
                .key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid(
                "MasterDnsVPN requires an AES-256-GCM 32-character key",
            ));
        }
        Ok(Self {
            domains,
            resolver,
            key: encryption.key,
        })
    }

    pub fn metadata(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("address".into(), self.resolver.ip().to_string()),
            ("port".into(), self.resolver.port().to_string()),
            ("protocol".into(), "masterdnsvpn".into()),
        ])
    }
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && label
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .last()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
        })
}

fn invalid(message: impl Into<String>) -> DuneError {
    DuneError::InvalidConfig(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn uri() -> String {
        let value = json!({
            "schema": MASTERDNSVPN_SCHEMA,
            "domains": ["d.mezd.ir"],
            "resolvers": ["203.0.113.10:23456"],
            "encryption": {"id": 5, "name": "aes-256-gcm", "key": "a".repeat(32)},
            "mode": "socks5",
            "listen": {"ip": "127.0.0.1", "port": 18000}
        });
        format!(
            "masterdnsvpn://{}",
            URL_SAFE_NO_PAD.encode(value.to_string())
        )
    }

    #[test]
    fn parses_private_direct_profile() {
        let profile = MasterDnsProfile::from_uri(&uri()).unwrap();
        assert_eq!(profile.domains, ["d.mezd.ir"]);
        assert_eq!(profile.resolver.to_string(), "203.0.113.10:23456");
        assert_eq!(profile.key.len(), 32);
    }

    #[test]
    fn rejects_oversized_encoding_before_decoding() {
        let oversized = format!(
            "masterdnsvpn://{}",
            "A".repeat(MAX_PROFILE_ENCODED_BYTES + 1)
        );
        let error = MasterDnsProfile::from_uri(&oversized)
            .unwrap_err()
            .to_string();
        assert!(error.contains("too large"));
    }

    #[test]
    fn dedupes_domains_and_rejects_non_socks_or_non_loopback_listen() {
        let build = |extra: Value| {
            let mut value = json!({
                "schema": MASTERDNSVPN_SCHEMA,
                "domains": ["D.Mezd.ir.", "d.mezd.ir"],
                "resolvers": ["203.0.113.10:23456"],
                "encryption": {"id": 5, "key": "a".repeat(32)}
            });
            value
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            format!(
                "masterdnsvpn://{}",
                URL_SAFE_NO_PAD.encode(value.to_string())
            )
        };
        let profile = MasterDnsProfile::from_uri(&build(json!({
            "mode": "socks5",
            "listen": {"ip": "127.0.0.1", "port": 18000}
        })))
        .unwrap();
        assert_eq!(profile.domains, ["d.mezd.ir"]);
        for extra in [
            json!({"mode": "http"}),
            json!({"listen": {"ip": "0.0.0.0", "port": 18000}}),
            json!({"listen": {"ip": "127.0.0.1", "port": 0}}),
            json!({"listen": "127.0.0.1:18000"}),
        ] {
            assert!(MasterDnsProfile::from_uri(&build(extra)).is_err());
        }
    }

    #[test]
    fn rejects_wrong_key_and_non_remote_resolver() {
        for (key, resolver) in [
            ("short", "203.0.113.10:23456"),
            (&"a".repeat(32), "127.0.0.1:23456"),
        ] {
            let value = json!({
                "schema": MASTERDNSVPN_SCHEMA,
                "domains": ["d.mezd.ir"],
                "resolvers": [resolver],
                "encryption": {"id": 5, "key": key}
            });
            let invalid_uri = format!(
                "masterdnsvpn://{}",
                URL_SAFE_NO_PAD.encode(value.to_string())
            );
            assert!(MasterDnsProfile::from_uri(&invalid_uri).is_err());
        }
    }
}
