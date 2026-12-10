mod jumpjump;
mod masterdns;
mod share_link;

pub use jumpjump::{
    BundleMetadata, CoreType, JumpJumpBundle, ProxyNodeChannel, CHANNELS_ENV,
    SCHEMA as JUMPJUMP_SCHEMA, SOCKS_PORT_ENV,
};
pub use masterdns::{MasterDnsProfile, MASTERDNSVPN_SCHEMA};
pub use share_link::{parse_config, ParsedConfig};

use dune_domain::{EngineKind, Protocol, ServerConfig, ServerSource, ServerVisibility};
use uuid::Uuid;

pub fn server_from_payload(
    payload: &str,
    visibility: ServerVisibility,
    source: ServerSource,
) -> Result<ServerConfig, dune_domain::DuneError> {
    let parsed = parse_config(payload)?;
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert("address".into(), parsed.address.clone());
    metadata.insert("port".into(), parsed.port.to_string());
    Ok(ServerConfig {
        id: Uuid::new_v5(&Uuid::NAMESPACE_URL, payload.trim().as_bytes()),
        name: parsed.name,
        country_code: parsed.country_code.unwrap_or_else(|| "--".into()),
        city_en: parsed.city.clone(),
        city_fa: parsed.city,
        protocol: parsed.protocol,
        engine: match parsed.engine {
            EngineKind::Xray => EngineKind::Xray,
            EngineKind::SingBox => EngineKind::SingBox,
            EngineKind::JumpJump => EngineKind::JumpJump,
            EngineKind::MasterDnsVpn => EngineKind::MasterDnsVpn,
        },
        visibility,
        source,
        payload: payload.trim().to_owned(),
        metadata,
    })
}

#[allow(dead_code)]
fn protocol_from_name(name: &str) -> Protocol {
    match name.to_ascii_lowercase().as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" | "ss" => Protocol::Shadowsocks,
        "wireguard" => Protocol::Wireguard,
        "hysteria" => Protocol::Hysteria,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "shadowtls" => Protocol::ShadowTls,
        "ssh" => Protocol::Ssh,
        "anytls" => Protocol::AnyTls,
        "socks" => Protocol::Socks,
        "http" => Protocol::Http,
        _ => Protocol::Other,
    }
}
