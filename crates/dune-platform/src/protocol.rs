use serde::{Deserialize, Serialize};

pub const HELPER_PROTOCOL_VERSION: u16 = 1;
pub const MAX_HELPER_FRAME: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum HelperRequest {
    Attach {
        version: u16,
        socks: String,
        server_address: String,
        server_port: u16,
        kill_switch: bool,
        bypass_lan: bool,
        rules: Vec<dune_domain::RouteRule>,
        default_proxy: bool,
    },
    Detach {
        version: u16,
        intentional: bool,
    },
    Status {
        version: u16,
    },
}

impl HelperRequest {
    pub fn validate(&self) -> Result<(), String> {
        let version = match self {
            Self::Attach { version, .. }
            | Self::Detach { version, .. }
            | Self::Status { version } => *version,
        };
        if version != HELPER_PROTOCOL_VERSION {
            return Err("helper protocol mismatch".into());
        }
        if let Self::Attach {
            socks,
            server_address,
            server_port,
            rules,
            ..
        } = self
        {
            let socket = socks
                .parse::<std::net::SocketAddr>()
                .map_err(|_| "invalid loopback SOCKS address")?;
            if !socket.ip().is_loopback() || socket.port() == 0 || *server_port == 0 {
                return Err("only a loopback Xray endpoint is accepted".into());
            }
            if server_address.trim().is_empty()
                || server_address.len() > 253
                || server_address.chars().any(char::is_whitespace)
            {
                return Err("invalid server address".into());
            }
            if rules.len() > 4096 {
                return Err("too many route rules".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperResponse {
    pub ok: bool,
    pub attached: bool,
    pub message: Option<String>,
}

impl HelperResponse {
    pub fn ok(attached: bool) -> Self {
        Self {
            ok: true,
            attached,
            message: None,
        }
    }
    pub fn error(error: impl ToString) -> Self {
        Self {
            ok: false,
            attached: false,
            message: Some(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_requires_live_loopback_ports_and_bounded_rules() {
        let request = |socks: &str, rules| HelperRequest::Attach {
            version: HELPER_PROTOCOL_VERSION,
            socks: socks.into(),
            server_address: "example.com".into(),
            server_port: 443,
            kill_switch: true,
            bypass_lan: false,
            rules,
            default_proxy: true,
        };
        assert!(request("127.0.0.1:1080", Vec::new()).validate().is_ok());
        assert!(request("127.0.0.1:0", Vec::new()).validate().is_err());
        assert!(request("0.0.0.0:1080", Vec::new()).validate().is_err());
        assert!(request(
            "127.0.0.1:1080",
            vec![
                dune_domain::RouteRule::new(
                    "example.com".into(),
                    dune_domain::RuleKind::Domain,
                    dune_domain::RouteAction::Direct,
                );
                4097
            ],
        )
        .validate()
        .is_err());
    }
}
