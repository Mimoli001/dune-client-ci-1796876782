use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Auto,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Wireguard,
    Hysteria,
    Hysteria2,
    Tuic,
    ShadowTls,
    Ssh,
    AnyTls,
    Socks,
    Http,
    JumpJump,
    MasterDnsVpn,
    Other,
}

impl Protocol {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "Shadowsocks",
            Self::Wireguard => "WireGuard",
            Self::Hysteria => "Hysteria",
            Self::Hysteria2 => "Hysteria2",
            Self::Tuic => "TUIC",
            Self::ShadowTls => "ShadowTLS",
            Self::Ssh => "SSH",
            Self::AnyTls => "AnyTLS",
            Self::Socks => "SOCKS",
            Self::Http => "HTTP",
            Self::JumpJump => "JumpJump",
            Self::MasterDnsVpn => "MasterDnsVPN · Emergency",
            Self::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Xray,
    SingBox,
    JumpJump,
    MasterDnsVpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerVisibility {
    Public,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerSource {
    Lantern,
    JumpJump,
    LocalFixture,
    Imported,
    PrivateBackend,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub id: Uuid,
    pub name: String,
    pub country_code: String,
    pub city_en: String,
    pub city_fa: String,
    pub protocol: Protocol,
    pub engine: EngineKind,
    pub visibility: ServerVisibility,
    pub source: ServerSource,
    /// Share URI or complete engine-specific JSON. Secrets are redacted in logs.
    pub payload: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("country_code", &self.country_code)
            .field("city_en", &self.city_en)
            .field("city_fa", &self.city_fa)
            .field("protocol", &self.protocol)
            .field("engine", &self.engine)
            .field("visibility", &self.visibility)
            .field("source", &self.source)
            .field("payload", &"<redacted>")
            .field("metadata", &"<redacted>")
            .finish()
    }
}

impl ServerConfig {
    pub fn private_owner(&self) -> Option<&str> {
        (self.visibility == ServerVisibility::Private)
            .then(|| self.metadata.get("mezd_user_id").map(String::as_str))
            .flatten()
    }

    pub fn city(&self, persian: bool) -> &str {
        if persian && !self.city_fa.is_empty() {
            &self.city_fa
        } else {
            &self.city_en
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ServerHealth {
    pub latency_ms: Option<u32>,
    pub load_percent: Option<u8>,
    pub reachable: bool,
}

impl ServerHealth {
    /// Lower is better. Unknown latency and load sort after healthy measurements.
    pub fn score(self) -> u64 {
        let latency = self.latency_ms.map(u64::from).unwrap_or(30_000);
        let load = self.load_percent.map(u64::from).unwrap_or(50);
        latency.saturating_mul(100 + load)
    }
}
