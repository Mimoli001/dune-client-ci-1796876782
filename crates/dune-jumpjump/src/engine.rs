use crate::{build_config, CoreType, JumpJumpBundle, LocalPorts};
use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, ServerConfig, TrafficSample};
use dune_xray::{ProxyEngine, ProxySession};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::UnixTime,
    DigitallySignedStruct, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    time::sleep,
};
use tonic::transport::{Channel, Endpoint};

use dune_xray::stats::{
    stats_service_client::StatsServiceClient as XrayStatsClient, QueryStatsRequest as XrayQuery,
};
use dune_xray::stats_singbox::{
    stats_service_client::StatsServiceClient as SingBoxStatsClient,
    QueryStatsRequest as SingBoxQuery,
};

const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PREFLIGHT_STREAM_BYTES: usize = 16 * 1024;
const MAX_DIAGNOSTIC_BYTES: usize = 2048;

#[derive(Debug, Clone)]
pub struct JumpJumpEngine {
    xray_binary: PathBuf,
    singbox_binary: PathBuf,
    naive_singbox_binary: PathBuf,
    probe_url: String,
}

impl JumpJumpEngine {
    pub fn new(xray: impl Into<PathBuf>, singbox: impl Into<PathBuf>) -> Self {
        let singbox = singbox.into();
        #[cfg(target_os = "macos")]
        let naive_singbox_binary = sidecar_path("sing-box-naive");
        #[cfg(not(target_os = "macos"))]
        let naive_singbox_binary = singbox.clone();
        Self {
            xray_binary: xray.into(),
            singbox_binary: singbox,
            naive_singbox_binary,
            probe_url: "https://cp.cloudflare.com/generate_204".into(),
        }
    }

    pub fn from_environment() -> Self {
        let engine = Self::new(
            std::env::var_os("DUNE_JUMPJUMP_XRAY_PATH")
                .or_else(|| std::env::var_os("DUNE_XRAY_PATH"))
                .map(PathBuf::from)
                .unwrap_or_else(|| sidecar_path("xray")),
            std::env::var_os("DUNE_JUMPJUMP_SINGBOX_PATH")
                .or_else(|| std::env::var_os("DUNE_SINGBOX_PATH"))
                .map(PathBuf::from)
                .unwrap_or_else(|| sidecar_path("sing-box")),
        );
        if let Some(path) = std::env::var_os("DUNE_JUMPJUMP_NAIVE_SINGBOX_PATH") {
            engine.with_naive_singbox(PathBuf::from(path))
        } else {
            engine
        }
    }

    pub fn with_probe_url(mut self, url: impl Into<String>) -> Self {
        self.probe_url = url.into();
        self
    }

    pub fn with_naive_singbox(mut self, path: impl Into<PathBuf>) -> Self {
        self.naive_singbox_binary = path.into();
        self
    }

    fn binary(&self, core: CoreType) -> &Path {
        match core {
            CoreType::Xray => &self.xray_binary,
            CoreType::Singbox => &self.singbox_binary,
        }
    }

    fn binary_for(&self, bundle: &JumpJumpBundle) -> Result<PathBuf, DuneError> {
        if bundle.core_type == CoreType::Singbox {
            let core = bundle.core()?;
            let selected_naive = core["outbounds"].as_array().is_some_and(|outbounds| {
                outbounds.iter().any(|outbound| {
                    matches!(outbound["tag"].as_str(), Some(tag) if tag == bundle.channel.tcp_outbound_tag || tag == bundle.channel.udp_outbound_tag)
                        && outbound["type"].as_str() == Some("naive")
                })
            });
            if selected_naive {
                return Ok(self.naive_singbox_binary.clone());
            }
        }
        Ok(self.binary(bundle.core_type).to_owned())
    }

    async fn prepare(
        &self,
        bundle: &JumpJumpBundle,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
        online: bool,
    ) -> Result<Prepared, DuneError> {
        let binary = self.binary_for(bundle)?;
        if !binary.is_file() {
            return Err(DuneError::Engine(format!(
                "{} sidecar was not found at {}",
                bundle.core_type,
                binary.display()
            )));
        }
        bundle.validate()?;
        let mut bundle = bundle.clone();
        if online {
            migrate_jumpjump_tls_pins(&mut bundle).await?;
        } else {
            reject_insecure_without_online_preparation(&bundle)?;
        }
        let sensitive_values = sensitive_values(&bundle);
        let original_count = bundle.original_inbound_count()?;
        // One additional reservation is intentional: it keeps allocation identical
        // for both cores and leaves room for a future second local proxy inbound.
        let reservations = reserve(original_count + 3)?;
        let numbers = reservations
            .iter()
            .map(|listener| {
                listener
                    .local_addr()
                    .map(|address| address.port())
                    .map_err(engine_io)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let original = numbers[..original_count].to_vec();
        let ports = LocalPorts {
            original,
            mixed_or_socks: numbers[original_count],
            http: if bundle.core_type == CoreType::Xray {
                numbers[original_count + 1]
            } else {
                0
            },
            api: numbers[original_count + 2],
        };
        let config = build_config(&bundle, rules, default_proxy, bypass_lan, &ports)?;
        let bytes = serde_json::to_vec_pretty(&config)
            .map_err(|error| DuneError::InvalidConfig(error.to_string()))?;
        let mut file = tempfile::Builder::new()
            .suffix(".json")
            .tempfile()
            .map_err(engine_io)?;
        file.write_all(&bytes).map_err(engine_io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
                .map_err(engine_io)?;
        }
        Ok(Prepared {
            config_file: file,
            reservations,
            ports,
            core_type: bundle.core_type,
            runtime_env: bundle.core_runtime_env_vars.clone(),
            sensitive_values,
            binary,
        })
    }

    /// Runs the selected sidecar's parser without opening a VPN or contacting a node.
    pub async fn validate_config(&self, bundle: &JumpJumpBundle) -> Result<(), DuneError> {
        let prepared = self.prepare(bundle, &[], true, true, false).await?;
        preflight(&prepared, &prepared.binary).await
    }
}

fn reject_insecure_without_online_preparation(bundle: &JumpJumpBundle) -> Result<(), DuneError> {
    if bundle.core_type == CoreType::Xray && bundle.core().is_ok_and(has_allow_insecure) {
        return Err(DuneError::InvalidConfig(
            "allowInsecure requires online CA and hostname validation before startup".into(),
        ));
    }
    Ok(())
}

fn has_allow_insecure(core: serde_json::Value) -> bool {
    core["outbounds"].as_array().is_some_and(|outbounds| {
        outbounds.iter().any(|outbound| {
            ["tlsSettings", "realitySettings"].iter().any(|settings| {
                outbound["streamSettings"][settings]["allowInsecure"].as_bool() == Some(true)
            })
        })
    })
}

fn tls_client_config() -> Result<Arc<rustls::ClientConfig>, DuneError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// Online TLS preparation shared by the desktop sidecar engine and the
/// Android libbox path.
///
/// Trust basis (verified against real JumpJump nodes, Dec 2026): every real
/// node serves a single self-signed leaf certificate with a decoy identity
/// (random fake organisations, CN/SAN such as `*.google.com`, `*.apple.com`,
/// `*.cloudflare.com` or `*.infowave.site`), a validity span of decades and
/// no chain. Several nodes' SANs do not even match the SNI the provider
/// configures (`www.google.com`). The provider payload carries no CA
/// certificate and no expected fingerprint either: its `tlsSettings` contain
/// only `allowInsecure`, `alpn`, a uTLS `fingerprint: "random"` marker and
/// `serverName`. Public-CA validation against webpki roots therefore can
/// never succeed for these nodes, and Xray 26.x rejects a leftover
/// `allowInsecure` key outright.
///
/// Consequently, for provider-anchored bundles (see
/// `JumpJumpBundle::provider_anchored_tls`, set only from the authenticated
/// guest API response in dune-api) migration proceeds in strict order:
/// 1. a fully CA- and hostname-validated handshake (webpki roots); a leaf
///    that passes it is pinned with `verifyPeerCertByName` enforcement;
/// 2. only if that fails, leaf capture from the exact provider-specified
///    (address, port, SNI) triple, pinned by SHA-256 in the generated Xray
///    config. The capture handshake still verifies handshake signatures
///    against the presented leaf; it does not trust the network path beyond
///    the provider-authenticated endpoint identity. Residual risk: an
///    on-path attacker racing the first capture to that endpoint could get
///    a substituted leaf pinned for that session. This is an explicit,
///    documented provider-anchored first-contact pin, never a silent
///    `allowInsecure`/`InsecureSkipVerify` passthrough: the generated core
///    config always enforces the pin and never contains `allowInsecure`.
///
/// Bundles without provider anchoring never reach step 2; they must pass
/// step 1 or carried-pin comparison, otherwise startup fails closed.
pub async fn migrate_jumpjump_tls_pins(bundle: &mut JumpJumpBundle) -> Result<(), DuneError> {
    match bundle.core_type {
        CoreType::Xray => migrate_xray_tls_pins(bundle).await,
        CoreType::Singbox => {
            migrate_singbox_tls_pins(bundle).await;
            Ok(())
        }
    }
}

async fn migrate_xray_tls_pins(bundle: &mut JumpJumpBundle) -> Result<(), DuneError> {
    if bundle.core_type != CoreType::Xray {
        return Ok(());
    }
    let config = tls_client_config()?;
    migrate_xray_tls_pins_with_connector(bundle, &config).await
}

async fn migrate_xray_tls_pins_with_connector(
    bundle: &mut JumpJumpBundle,
    config: &Arc<rustls::ClientConfig>,
) -> Result<(), DuneError> {
    let mut core = bundle.core()?;
    let outbounds = core["outbounds"]
        .as_array()
        .ok_or_else(|| DuneError::InvalidConfig("coreConfig.outbounds must be an array".into()))?;
    let selected = [
        bundle.channel.tcp_outbound_tag.clone(),
        bundle.channel.udp_outbound_tag.clone(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    let mut owned = selected.clone();
    loop {
        let mut changed = false;
        for outbound in outbounds {
            let Some(tag) = outbound.get("tag").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if !owned.contains(tag) {
                continue;
            }
            for dependency in [
                outbound.pointer("/proxySettings/tag"),
                outbound.pointer("/settings/proxySettings/tag"),
                outbound.pointer("/streamSettings/sockopt/dialerProxy"),
            ]
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            {
                changed |= owned.insert(dependency.to_owned());
            }
        }
        if !changed {
            break;
        }
    }
    if outbounds.iter().any(|outbound| {
        let unowned = outbound
            .get("tag")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|tag| !owned.contains(tag));
        unowned
            && ["tlsSettings", "realitySettings"].iter().any(|settings| {
                outbound["streamSettings"][settings]["allowInsecure"].as_bool() == Some(true)
            })
    }) {
        return Err(DuneError::InvalidConfig(
            "an unselected outbound still requires insecure TLS".into(),
        ));
    }

    let outbounds = core["outbounds"]
        .as_array_mut()
        .expect("validated outbound array");
    for outbound in outbounds {
        let tag = outbound.get("tag").and_then(serde_json::Value::as_str);
        if !tag.is_some_and(|tag| owned.contains(tag)) {
            continue;
        }
        if outbound["streamSettings"]["realitySettings"]["allowInsecure"].as_bool() == Some(true) {
            return Err(DuneError::InvalidConfig(
                "REALITY allowInsecure cannot be migrated with ordinary CA validation".into(),
            ));
        }
        let needs_migration =
            outbound["streamSettings"]["tlsSettings"]["allowInsecure"].as_bool() == Some(true);
        if !needs_migration {
            continue;
        }
        let endpoints = xray_endpoints(outbound)?;
        let directly_selected = tag.is_some_and(|tag| selected.contains(tag));
        let server_name = xray_tls_server_name(outbound, &endpoints, bundle, directly_selected)?;
        let existing_pins = match outbound["streamSettings"]["tlsSettings"]
            .get("pinnedPeerCertSha256")
        {
            Some(serde_json::Value::String(existing)) => Some(parse_certificate_pins(existing)?),
            Some(_) => {
                return Err(DuneError::InvalidConfig(
                    "Xray certificate pins must be SHA-256 hex digests".into(),
                ));
            }
            None => None,
        };
        // Pin provenance, in strict order (see migrate_jumpjump_tls_pins):
        // carried pin > CA-validated leaf > provider-anchored captured leaf.
        // `ca_validated` additionally enables verifyPeerCertByName in Xray.
        let (pins, ca_validated) = if let Some(existing) = &existing_pins {
            // The bundle itself carries the expected pin. Capture the leaf
            // presented by the provider-specified endpoint and require an
            // exact match; this path never trusts a fresh capture blindly.
            let mut pins = BTreeSet::new();
            for (address, port) in &endpoints {
                pins.insert(
                    certificate_sha256_unverified_capture(address, *port, &server_name).await?,
                );
            }
            if !pins.is_subset(existing) {
                return Err(DuneError::Engine(
                    "JumpJump certificate does not match the configured pin".into(),
                ));
            }
            (pins, false)
        } else {
            let mut validated = BTreeSet::new();
            let mut validation_failed = false;
            for (address, port) in &endpoints {
                match certificate_sha256_with_connector(config, address, *port, &server_name).await
                {
                    Ok(pin) => {
                        validated.insert(pin);
                    }
                    Err(_) => {
                        validation_failed = true;
                        break;
                    }
                }
            }
            if !validation_failed {
                (validated, true)
            } else if bundle.provider_anchored_tls {
                // Real JumpJump nodes: self-signed decoy leaf, no public CA
                // chain and often a SAN unrelated to the configured SNI, so
                // step 1 cannot succeed. Capture the leaf from the exact
                // provider-authenticated (address, port, SNI) triple and pin
                // it for this session; see the trust-basis documentation on
                // migrate_jumpjump_tls_pins for the residual first-contact
                // risk. Xray enforces the pin on the real connection and the
                // generated config never retains allowInsecure.
                let mut pins = BTreeSet::new();
                for (address, port) in &endpoints {
                    pins.insert(
                        certificate_sha256_unverified_capture(address, *port, &server_name).await?,
                    );
                }
                (pins, false)
            } else {
                // Not provider-anchored: fail closed with the original
                // CA/hostname validation error instead of trusting capture.
                return Err(DuneError::Engine(
                    "JumpJump TLS certificate or hostname validation failed".into(),
                ));
            }
        };
        let tls = outbound["streamSettings"]["tlsSettings"]
            .as_object_mut()
            .ok_or_else(|| DuneError::InvalidConfig("Xray tlsSettings must be an object".into()))?;
        tls.remove("allowInsecure");
        tls.insert("serverName".into(), server_name.clone().into());
        if ca_validated {
            tls.entry("verifyPeerCertByName")
                .or_insert_with(|| server_name.into());
        } else {
            // Pin-only verification: real provider leaves frequently carry
            // decoy SANs that do not match the configured SNI, so a
            // verifyPeerCertByName check would reject the very certificate
            // the provider-authenticated endpoint presented. The SHA-256 pin
            // above is the verifier for this path.
            tls.remove("verifyPeerCertByName");
        }
        tls.insert(
            "pinnedPeerCertSha256".into(),
            pins.into_iter().collect::<Vec<_>>().join(",").into(),
        );
    }
    if has_allow_insecure(core.clone()) {
        return Err(DuneError::InvalidConfig(
            "an unselected outbound still requires insecure TLS".into(),
        ));
    }
    bundle.core_config = core.to_string();
    Ok(())
}

fn xray_endpoints(outbound: &serde_json::Value) -> Result<Vec<(String, u16)>, DuneError> {
    let settings = outbound["settings"].as_object().ok_or_else(|| {
        DuneError::InvalidConfig("selected Xray outbound settings are invalid".into())
    })?;
    let mut endpoints = Vec::new();
    for key in ["vnext", "servers"] {
        if let Some(entries) = settings.get(key).and_then(|value| value.as_array()) {
            for entry in entries {
                let address = entry["address"]
                    .as_str()
                    .filter(|address| !address.trim().is_empty())
                    .ok_or_else(|| {
                        DuneError::InvalidConfig("selected Xray endpoint address is invalid".into())
                    })?;
                let port = entry["port"]
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port > 0)
                    .ok_or_else(|| {
                        DuneError::InvalidConfig("selected Xray endpoint port is invalid".into())
                    })?;
                endpoints.push((address.to_owned(), port));
            }
        }
    }
    if endpoints.is_empty() || endpoints.len() > 16 {
        return Err(DuneError::InvalidConfig(
            "selected Xray outbound must have between 1 and 16 endpoints".into(),
        ));
    }
    Ok(endpoints)
}

fn xray_tls_server_name(
    outbound: &serde_json::Value,
    endpoints: &[(String, u16)],
    bundle: &JumpJumpBundle,
    directly_selected: bool,
) -> Result<String, DuneError> {
    let tls = &outbound["streamSettings"]["tlsSettings"];
    let configured_name = match tls.get("serverName") {
        Some(serde_json::Value::String(name)) if !name.trim().is_empty() => Some(name.clone()),
        Some(_) => {
            return Err(DuneError::InvalidConfig(
                "selected Xray TLS serverName is invalid".into(),
            ));
        }
        None => None,
    };
    if let Some(server_name) = configured_name {
        match tls.get("verifyPeerCertByName") {
            Some(serde_json::Value::String(names))
                if !names.trim().is_empty()
                    && names
                        .split(',')
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .all(|name| name == server_name) => {}
            Some(_) => {
                return Err(DuneError::InvalidConfig(
                    "certificate migration requires verifyPeerCertByName to match serverName"
                        .into(),
                ));
            }
            None => {}
        }
        return Ok(server_name);
    }
    let endpoint_names = endpoints
        .iter()
        .map(|(address, _)| address.trim_end_matches('.').to_owned())
        .filter(|address| address.parse::<std::net::IpAddr>().is_err())
        .collect::<BTreeSet<_>>();
    if endpoint_names.len() == 1 {
        return Ok(endpoint_names
            .into_iter()
            .next()
            .expect("one endpoint name"));
    }
    if directly_selected {
        if let Some(server_name) = bundle
            .channel
            .server_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
        {
            return Ok(server_name.to_owned());
        }
    }
    if endpoint_names.is_empty() {
        let addresses = endpoints
            .iter()
            .map(|(address, _)| address)
            .collect::<BTreeSet<_>>();
        if addresses.len() == 1 {
            return Ok((*addresses.into_iter().next().expect("one address")).to_owned());
        }
    }
    Err(DuneError::InvalidConfig(
        "selected Xray TLS outbound needs an explicit per-outbound serverName".into(),
    ))
}

fn parse_certificate_pins(value: &str) -> Result<BTreeSet<String>, DuneError> {
    let pins = value
        .split(',')
        .map(|pin| pin.trim().replace(':', "").to_ascii_lowercase())
        .filter(|pin| !pin.is_empty())
        .collect::<BTreeSet<_>>();
    if pins.is_empty()
        || pins
            .iter()
            .any(|pin| pin.len() != 64 || !pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(DuneError::InvalidConfig(
            "Xray certificate pins must be SHA-256 hex digests".into(),
        ));
    }
    Ok(pins)
}

async fn certificate_sha256_with_connector(
    config: &Arc<rustls::ClientConfig>,
    address: &str,
    port: u16,
    server_name: &str,
) -> Result<String, DuneError> {
    let server_name_pki = rustls_pki_types::ServerName::try_from(server_name.to_owned())
        .map_err(|_| DuneError::Engine("JumpJump TLS server name is invalid".into()))?;
    let connector = tokio_rustls::TlsConnector::from(config.clone());
    let handshake = async {
        let tcp = tokio::net::TcpStream::connect((address, port))
            .await
            .map_err(|_| DuneError::Engine("JumpJump TLS endpoint connection failed".into()))?;
        // rustls performs both CA-chain and hostname/IP validation here.
        let stream = connector.connect(server_name_pki, tcp).await.map_err(|_| {
            DuneError::Engine("JumpJump TLS certificate or hostname validation failed".into())
        })?;
        let certificates = stream
            .get_ref()
            .1
            .peer_certificates()
            .ok_or_else(|| DuneError::Engine("JumpJump server sent no certificate".into()))?;
        let certificate = certificates
            .first()
            .ok_or_else(|| DuneError::Engine("JumpJump server sent no certificate".into()))?;
        Ok::<Vec<u8>, DuneError>(certificate.as_ref().to_vec())
    };
    let der = tokio::time::timeout(Duration::from_secs(10), handshake)
        .await
        .map_err(|_| DuneError::Engine("JumpJump certificate fetch timed out".into()))??;
    Ok(sha256_hex(&der))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// rustls verifier used *only* to capture the leaf a provider-specified
/// endpoint presents. It accepts the certificate for capture purposes but
/// still verifies TLS 1.2/1.3 handshake signatures against the presented
/// leaf key via the ring provider. Callers must compare the captured leaf
/// against an authenticated expectation (carried pin) or, for
/// provider-anchored bundles, pin it explicitly in the generated core
/// config; this verifier never silently authorizes a core connection.
#[derive(Debug)]
struct LeafCaptureVerifier {
    captured: Arc<Mutex<Option<Vec<u8>>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl LeafCaptureVerifier {
    fn new(captured: Arc<Mutex<Option<Vec<u8>>>>) -> Self {
        Self {
            captured,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for LeafCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut slot) = self.captured.lock() {
            *slot = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        digitally_signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            digitally_signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        digitally_signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            digitally_signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Connects to the exact provider-specified endpoint with the configured
/// SNI and returns the leaf certificate DER it presents (see
/// `LeafCaptureVerifier`). Bounded and used only inside the pinning paths
/// documented on `migrate_jumpjump_tls_pins`.
async fn fetch_leaf_cert_unverified(
    address: &str,
    port: u16,
    server_name: &str,
) -> Result<Vec<u8>, DuneError> {
    let captured: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LeafCaptureVerifier::new(captured.clone())))
            .with_no_client_auth(),
    );
    let server_name_pki = rustls_pki_types::ServerName::try_from(server_name.to_owned())
        .map_err(|_| DuneError::Engine("JumpJump TLS server name is invalid".into()))?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let captured_for_task = captured.clone();
    let handshake = async move {
        let tcp = tokio::net::TcpStream::connect((address, port))
            .await
            .map_err(|_| DuneError::Engine("JumpJump TLS endpoint connection failed".into()))?;
        let stream = connector.connect(server_name_pki, tcp).await.map_err(|_| {
            DuneError::Engine("JumpJump provider-anchored TLS leaf capture failed".into())
        })?;
        if let Ok(Some(der)) = captured_for_task.lock().map(|slot| slot.clone()) {
            return Ok::<Vec<u8>, DuneError>(der);
        }
        let certificates = stream
            .get_ref()
            .1
            .peer_certificates()
            .ok_or_else(|| DuneError::Engine("JumpJump server sent no certificate".into()))?;
        Ok(certificates
            .first()
            .ok_or_else(|| DuneError::Engine("JumpJump server sent no certificate".into()))?
            .as_ref()
            .to_vec())
    };
    tokio::time::timeout(Duration::from_secs(10), handshake)
        .await
        .map_err(|_| DuneError::Engine("JumpJump certificate fetch timed out".into()))?
}

async fn certificate_sha256_unverified_capture(
    address: &str,
    port: u16,
    server_name: &str,
) -> Result<String, DuneError> {
    let der = fetch_leaf_cert_unverified(address, port, server_name).await?;
    Ok(sha256_hex(&der))
}

/// Validates a captured leaf as its own trust anchor plus hostname: succeeds
/// only when the leaf's SAN matches `server_name`. Used for sing-box, whose
/// 1.11 TLS options have no pin-only mode (no `certificate_sha256` field);
/// embedding the validated leaf as `tls.certificate` is the strongest
/// anchoring that core supports.
async fn leaf_as_anchor_validated(der: &[u8], address: &str, port: u16, server_name: &str) -> bool {
    let mut roots = rustls::RootCertStore::empty();
    if roots
        .add(rustls_pki_types::CertificateDer::from(der.to_vec()))
        .is_err()
    {
        return false;
    }
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let Ok(server_name_pki) = rustls_pki_types::ServerName::try_from(server_name.to_owned()) else {
        return false;
    };
    let connector = tokio_rustls::TlsConnector::from(config);
    let handshake = async {
        let tcp = tokio::net::TcpStream::connect((address, port))
            .await
            .map_err(|_| DuneError::Engine("endpoint connection failed".into()))?;
        connector
            .connect(server_name_pki, tcp)
            .await
            .map_err(|_| DuneError::Engine("validation failed".into()))?;
        Ok::<(), DuneError>(())
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(10), handshake).await,
        Ok(Ok(()))
    )
}

fn pem_encode_certificate(der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        encoded.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        encoded.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    let mut index = 0;
    while index < encoded.len() {
        let end = (index + 64).min(encoded.len());
        pem.push_str(&encoded[index..end]);
        pem.push('\n');
        index = end;
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// Best-effort sing-box counterpart of the Xray pinning migration. Only
/// provider-anchored bundles are touched, and only outbounds whose captured
/// leaf validates as its own anchor for the configured server name get the
/// leaf embedded (`tls.certificate`, `insecure: false`). Outbounds whose
/// decoy SAN cannot match the SNI are left exactly as the provider issued
/// them: sing-box 1.11 offers no pin-only verification mode, so rewriting
/// them would only break connectivity without adding authentication.
async fn migrate_singbox_tls_pins(bundle: &mut JumpJumpBundle) {
    if !bundle.provider_anchored_tls {
        return;
    }
    let Ok(mut core) = bundle.core() else {
        return;
    };
    let Some(outbounds) = core["outbounds"].as_array_mut() else {
        return;
    };
    let mut owned: BTreeSet<String> = [
        bundle.channel.tcp_outbound_tag.clone(),
        bundle.channel.udp_outbound_tag.clone(),
    ]
    .into_iter()
    .collect();
    loop {
        let mut changed = false;
        for outbound in outbounds.iter() {
            let Some(tag) = outbound.get("tag").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if !owned.contains(tag) {
                continue;
            }
            if let Some(dependency) = outbound["detour"].as_str() {
                if owned.insert(dependency.to_owned()) {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut rewritten = false;
    for outbound in outbounds.iter_mut() {
        let Some(tag) = outbound.get("tag").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if !owned.contains(tag) {
            continue;
        }
        if outbound["tls"]["enabled"].as_bool() != Some(true)
            || outbound["tls"]["insecure"].as_bool() != Some(true)
            || !outbound["tls"]
                .as_object()
                .is_some_and(|tls| tls.get("certificate").is_none())
        {
            continue;
        }
        let Some(server) = outbound["server"].as_str().map(str::to_owned) else {
            continue;
        };
        let Some(port) = outbound["server_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0)
        else {
            continue;
        };
        let directly_selected =
            tag == bundle.channel.tcp_outbound_tag || tag == bundle.channel.udp_outbound_tag;
        let server_name = outbound["tls"]["server_name"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| {
                if directly_selected {
                    bundle.channel.server_name.clone()
                } else {
                    None
                }
            })
            .or_else(|| {
                if server.parse::<std::net::IpAddr>().is_err() {
                    Some(server.clone())
                } else {
                    None
                }
            });
        let Some(server_name) = server_name.filter(|name| !name.trim().is_empty()) else {
            continue;
        };
        let Ok(der) = fetch_leaf_cert_unverified(&server, port, &server_name).await else {
            continue;
        };
        if !leaf_as_anchor_validated(&der, &server, port, &server_name).await {
            continue;
        }
        let tls = outbound["tls"].as_object_mut().expect("checked object");
        tls.insert("certificate".into(), pem_encode_certificate(&der).into());
        tls.insert("insecure".into(), false.into());
        tls.entry("server_name")
            .or_insert_with(|| server_name.into());
        rewritten = true;
    }
    if rewritten {
        bundle.core_config = core.to_string();
    }
}

struct Prepared {
    config_file: NamedTempFile,
    reservations: Vec<TcpListener>,
    ports: LocalPorts,
    core_type: CoreType,
    runtime_env: BTreeMap<String, String>,
    sensitive_values: Vec<String>,
    binary: PathBuf,
}

#[async_trait]
impl ProxyEngine for JumpJumpEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        let bundle = JumpJumpBundle::from_server(server)?;
        let prepared = self
            .prepare(&bundle, rules, default_proxy, bypass_lan, true)
            .await?;
        let binary = &prepared.binary;
        preflight(&prepared, binary).await?;
        let mut command = match prepared.core_type {
            CoreType::Xray => {
                let mut command = Command::new(binary);
                command
                    .arg("run")
                    .arg("-config")
                    .arg(prepared.config_file.path());
                command
            }
            CoreType::Singbox => {
                let mut command = Command::new(binary);
                command
                    .arg("run")
                    .arg("-c")
                    .arg(prepared.config_file.path());
                command
            }
        };
        minimal_child_environment(&mut command, &prepared.runtime_env);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        // Keep every selected port reserved through preflight and release the
        // complete set immediately before the real core binds its listeners.
        drop(prepared.reservations);
        let child = command.spawn().map_err(|error| {
            DuneError::Engine(format!(
                "cannot start {} sidecar: {error}",
                prepared.core_type
            ))
        })?;
        let mut session = JumpJumpSession {
            child: Some(child),
            core_type: prepared.core_type,
            socks_port: prepared.ports.mixed_or_socks,
            http_port: prepared.ports.http,
            api_port: prepared.ports.api,
            probe_url: self.probe_url.clone(),
            _config_file: Some(prepared.config_file),
        };
        // Deadline-based readiness: sidecar startup latency varies
        // from milliseconds on desktop to tens of seconds under
        // emulated/slow CPUs; a fixed 40x125ms budget misreported
        // slow-but-healthy starts as failures.
        let mut last_error = None;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            sleep(Duration::from_millis(200)).await;
            if let Some(status) = session
                .child
                .as_mut()
                .expect("child present")
                .try_wait()
                .map_err(engine_io)?
            {
                let _ = session.stop().await;
                return Err(DuneError::Engine(format!(
                    "{} exited during startup ({status})",
                    prepared.core_type
                )));
            }
            match session.traffic().await {
                Ok(_) if session.local_listeners_ready().await => return Ok(Box::new(session)),
                Ok(_) => {
                    last_error = Some(DuneError::Engine(
                        "JumpJump local proxy listeners did not become ready".into(),
                    ));
                }
                Err(error) => last_error = Some(error),
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        let _ = session.stop().await;
        Err(last_error.unwrap_or_else(|| {
            DuneError::Engine(format!(
                "{} statistics API did not become ready",
                prepared.core_type
            ))
        }))
    }
}

pub struct JumpJumpSession {
    child: Option<Child>,
    core_type: CoreType,
    socks_port: u16,
    http_port: u16,
    api_port: u16,
    probe_url: String,
    _config_file: Option<NamedTempFile>,
}

impl JumpJumpSession {
    async fn channel(&self) -> Result<Channel, DuneError> {
        Endpoint::from_shared(format!("http://127.0.0.1:{}", self.api_port))
            .map_err(|error| DuneError::Engine(error.to_string()))?
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2))
            .connect()
            .await
            .map_err(|error| DuneError::Engine(error.to_string()))
    }

    async fn local_listeners_ready(&self) -> bool {
        let ports: &[u16] = match self.core_type {
            CoreType::Xray => &[self.socks_port, self.http_port],
            CoreType::Singbox => &[self.socks_port],
        };
        for port in ports {
            let connected = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(("127.0.0.1", *port)),
            )
            .await;
            if !matches!(connected, Ok(Ok(_))) {
                return false;
            }
        }
        true
    }
}

#[async_trait]
impl ProxySession for JumpJumpSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        let mut sample = TrafficSample::default();
        match self.core_type {
            CoreType::Xray => {
                let response = XrayStatsClient::new(self.channel().await?)
                    .query_stats(XrayQuery {
                        pattern: "inbound>>>".into(),
                        reset: false,
                    })
                    .await
                    .map_err(|error| DuneError::Engine(error.to_string()))?
                    .into_inner();
                for stat in response.stat {
                    if !(stat.name.starts_with("inbound>>>dune-socks>>>")
                        || stat.name.starts_with("inbound>>>dune-http>>>"))
                    {
                        continue;
                    }
                    let value = u64::try_from(stat.value).unwrap_or(0);
                    if stat.name.ends_with(">>>uplink") {
                        sample.upload_bytes = sample.upload_bytes.saturating_add(value);
                    } else if stat.name.ends_with(">>>downlink") {
                        sample.download_bytes = sample.download_bytes.saturating_add(value);
                    }
                }
            }
            CoreType::Singbox => {
                let response = SingBoxStatsClient::new(self.channel().await?)
                    .query_stats(SingBoxQuery {
                        pattern: "inbound>>>".into(),
                        reset: false,
                    })
                    .await
                    .map_err(|error| DuneError::Engine(error.to_string()))?
                    .into_inner();
                for stat in response.stat {
                    if !stat.name.starts_with("inbound>>>dune-mixed>>>") {
                        continue;
                    }
                    let value = u64::try_from(stat.value).unwrap_or(0);
                    if stat.name.ends_with(">>>uplink") {
                        sample.upload_bytes = sample.upload_bytes.saturating_add(value);
                    } else if stat.name.ends_with(">>>downlink") {
                        sample.download_bytes = sample.download_bytes.saturating_add(value);
                    }
                }
            }
        }
        Ok(sample)
    }

    async fn probe(&self) -> Result<u32, DuneError> {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.socks_port))
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        let started = Instant::now();
        let status = client
            .get(&self.probe_url)
            .send()
            .await
            .map_err(|error| {
                DuneError::Engine(format!("JumpJump connectivity check failed: {error}"))
            })?
            .status();
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "JumpJump connectivity check returned HTTP {status}"
            )));
        }
        Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }

    async fn stop(&mut self) -> Result<(), DuneError> {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().map_err(engine_io)?.is_none() {
                kill_sidecar(&mut child).await;
            } else {
                let _ = child.wait().await;
            }
        }
        self._config_file.take();
        Ok(())
    }

    fn socks_address(&self) -> String {
        format!("127.0.0.1:{}", self.socks_port)
    }

    fn http_address(&self) -> String {
        match self.core_type {
            CoreType::Xray => format!("127.0.0.1:{}", self.http_port),
            CoreType::Singbox => self.socks_address(),
        }
    }
}

impl Drop for JumpJumpSession {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            #[cfg(unix)]
            if let Some(process_id) = child.id() {
                let _ = std::process::Command::new("/bin/kill")
                    .arg("-KILL")
                    .arg(format!("-{process_id}"))
                    .status();
            }
            let _ = child.start_kill();
        }
    }
}

async fn preflight(prepared: &Prepared, binary: &Path) -> Result<(), DuneError> {
    preflight_with_timeout(prepared, binary, PREFLIGHT_TIMEOUT).await
}

async fn preflight_with_timeout(
    prepared: &Prepared,
    binary: &Path,
    timeout_duration: Duration,
) -> Result<(), DuneError> {
    let mut command = Command::new(binary);
    match prepared.core_type {
        CoreType::Xray => {
            command
                .arg("run")
                .arg("-test")
                .arg("-config")
                .arg(prepared.config_file.path());
        }
        CoreType::Singbox => {
            command
                .arg("check")
                .arg("-c")
                .arg(prepared.config_file.path());
        }
    }
    minimal_child_environment(&mut command, &prepared.runtime_env);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command.spawn().map_err(|error| {
        DuneError::Engine(format!("cannot validate sidecar configuration: {error}"))
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| DuneError::Engine("cannot capture sidecar diagnostics".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| DuneError::Engine("cannot capture sidecar diagnostics".into()))?;
    let stdout_task = tokio::spawn(read_bounded(stdout));
    let stderr_task = tokio::spawn(read_bounded(stderr));
    let status = match tokio::time::timeout(timeout_duration, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => {
            kill_sidecar(&mut child).await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(engine_io(error));
        }
        Err(_) => {
            kill_sidecar(&mut child).await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(DuneError::Engine(format!(
                "{} configuration validation timed out",
                prepared.core_type
            )));
        }
    };
    let stdout = stdout_task
        .await
        .map_err(|_| DuneError::Engine("cannot read sidecar diagnostics".into()))?
        .map_err(engine_io)?;
    let stderr = stderr_task
        .await
        .map_err(|_| DuneError::Engine("cannot read sidecar diagnostics".into()))?
        .map_err(engine_io)?;
    if status.success() {
        return Ok(());
    }
    let mut detail = redacted_diagnostic(&stderr, &prepared.sensitive_values);
    if detail.is_empty() {
        detail = redacted_diagnostic(&stdout, &prepared.sensitive_values);
    }
    Err(DuneError::InvalidConfig(if detail.is_empty() {
        format!(
            "{} rejected the generated configuration",
            prepared.core_type
        )
    } else {
        format!(
            "{} rejected the generated configuration: {detail}",
            prepared.core_type
        )
    }))
}

async fn kill_sidecar(child: &mut Child) {
    #[cfg(unix)]
    if let Some(process_id) = child.id() {
        // The sidecar is its own process-group leader. Killing the group also
        // prevents a timed-out wrapper/descendant from holding pipes or ports.
        let _ = Command::new("/bin/kill")
            .arg("-KILL")
            .arg(format!("-{process_id}"))
            .status()
            .await;
    }
    // Child::kill/wait can wait for piped EOF held open by a descendant. Use a
    // non-blocking signal and reap only the direct child with try_wait.
    let _ = child.start_kill();
    for _ in 0..100 {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        sleep(Duration::from_millis(5)).await;
    }
}

async fn read_bounded(mut reader: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(captured);
        }
        let remaining = MAX_PREFLIGHT_STREAM_BYTES.saturating_sub(captured.len());
        captured.extend_from_slice(&buffer[..count.min(remaining)]);
        // Continue draining after the capture limit so a noisy child cannot
        // block forever on a full stdout/stderr pipe.
    }
}

fn redacted_diagnostic(bytes: &[u8], secrets: &[String]) -> String {
    let mut detail = String::from_utf8_lossy(bytes)
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
        .collect::<String>();
    let mut secrets = secrets
        .iter()
        .filter(|secret| !secret.is_empty())
        .collect::<Vec<_>>();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for secret in secrets {
        detail = detail.replace(secret, "[redacted]");
    }
    let detail = detail.trim();
    let mut end = detail.len().min(MAX_DIAGNOSTIC_BYTES);
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    detail[..end].trim_end().to_owned()
}

fn sensitive_values(bundle: &JumpJumpBundle) -> Vec<String> {
    let mut values = BTreeSet::new();
    if let Ok(core) = bundle.core() {
        collect_sensitive_values(&core, None, &mut values);
    }
    if let Some(channels) = bundle.core_runtime_env_vars.get(dune_config::CHANNELS_ENV) {
        if let Ok(channels) = serde_json::from_str::<serde_json::Value>(channels) {
            collect_sensitive_values(&channels, None, &mut values);
        }
    }
    values.into_iter().collect()
}

fn collect_sensitive_values(
    value: &serde_json::Value,
    key: Option<&str>,
    values: &mut BTreeSet<String>,
) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                collect_sensitive_values(value, Some(key), values);
            }
        }
        serde_json::Value::Array(array) => {
            for value in array {
                collect_sensitive_values(value, key, values);
            }
        }
        serde_json::Value::String(value)
            if key.is_some_and(is_sensitive_key) && !value.is_empty() =>
        {
            values.insert(value.clone());
        }
        _ => {}
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let key = key
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect::<String>();
    matches!(
        key.as_str(),
        "password"
            | "passwd"
            | "pass"
            | "username"
            | "user"
            | "uuid"
            | "id"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "sessiontoken"
            | "secret"
            | "key"
            | "privatekey"
            | "encryptionkey"
            | "auth"
            | "email"
            | "shortid"
    ) || key.ends_with("password")
        || key.ends_with("privatekey")
        || key.ends_with("secretkey")
        || key.ends_with("token")
        || key.ends_with("url")
}

fn minimal_child_environment(command: &mut Command, runtime_env: &BTreeMap<String, String>) {
    command.env_clear();
    #[cfg(any(unix, target_os = "android"))]
    command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    #[cfg(target_os = "android")]
    for name in ["ANDROID_DATA", "ANDROID_ROOT", "LD_LIBRARY_PATH"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("PATH", PathBuf::from(&root).join("System32"));
        command.env("SystemRoot", root);
    }
    // bundle.validate() restricts this map to the two JumpJump protocol values.
    command.envs(runtime_env);
}

fn reserve(count: usize) -> Result<Vec<TcpListener>, DuneError> {
    (0..count)
        .map(|_| TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io))
        .collect()
}

fn engine_io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

fn sidecar_path(name: &str) -> PathBuf {
    let name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.parent()
                .map(|parent| parent.join("sidecar").join(&name))
        })
        .unwrap_or_else(|| PathBuf::from(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "starts the real Xray sidecar and sends traffic through a real JumpJump node"]
    async fn real_node_probe() {
        use dune_api::{JumpJumpPublicProvider, PublicConfigProvider};

        let directory = tempfile::tempdir().unwrap();
        let provider = JumpJumpPublicProvider::with_endpoints(
            url::Url::parse("https://cf34dazo.brightxhub.forum/api/v1.0/guestLogin").unwrap(),
            url::Url::parse("https://d3eorf78l1sime.cloudfront.net/api/v1.0/getNodesV2").unwrap(),
            directory.path().join("identity.json"),
        )
        .unwrap();
        let snapshot = provider.fetch(None).await.unwrap();
        let server = snapshot.servers.first().unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let engine = JumpJumpEngine::new(
            root.join("third_party/xray/26.2.6/xray"),
            root.join("third_party/sing-box/1.11.15/sing-box"),
        );
        let mut session = engine.start(server, &[], true, true).await.unwrap();
        let latency = session.probe().await.unwrap();
        assert!(latency > 0);
        session.stop().await.unwrap();
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn naive_defaults_to_the_universal_singbox_sidecar() {
        let engine = JumpJumpEngine::new("xray-test", "sing-box-universal-test");
        assert_eq!(
            engine.naive_singbox_binary,
            PathBuf::from("sing-box-universal-test")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_naive_uses_the_static_cronet_sidecar() {
        let engine = JumpJumpEngine::new("xray-test", "sing-box-universal-test");
        assert!(engine.naive_singbox_binary.ends_with("sing-box-naive"));
    }

    #[test]
    fn diagnostics_are_redacted_bounded_and_utf8_safe() {
        let mut bytes = "password=provider-secret ".as_bytes().to_vec();
        bytes.extend_from_slice("é".as_bytes());
        bytes.extend_from_slice("é".repeat(MAX_DIAGNOSTIC_BYTES).as_bytes());
        bytes.extend_from_slice(&[0xff, 0x00]);
        let detail = redacted_diagnostic(&bytes, &["provider-secret".into()]);
        assert!(!detail.contains("provider-secret"));
        assert!(detail.contains("[redacted]"));
        assert!(detail.len() <= MAX_DIAGNOSTIC_BYTES);
        assert!(!detail.contains('\0'));
        assert!(std::str::from_utf8(detail.as_bytes()).is_ok());
    }

    #[cfg(unix)]
    fn script(directory: &tempfile::TempDir, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = directory.path().join("sidecar.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn prepared_for_preflight(core_type: CoreType) -> Prepared {
        let file = NamedTempFile::new().unwrap();
        Prepared {
            config_file: file,
            reservations: Vec::new(),
            ports: LocalPorts {
                original: Vec::new(),
                mixed_or_socks: 12000,
                http: 12001,
                api: 12002,
            },
            core_type,
            runtime_env: BTreeMap::new(),
            sensitive_values: vec!["provider-secret".into()],
            binary: PathBuf::new(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn preflight_times_out_and_kills_a_stuck_sidecar() {
        let directory = tempfile::tempdir().unwrap();
        let binary = script(&directory, "sleep 30");
        let prepared = prepared_for_preflight(CoreType::Singbox);
        let started = Instant::now();
        let error = preflight_with_timeout(&prepared, &binary, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(error.to_string().contains("timed out"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn preflight_bounds_output_redacts_secrets_and_clears_inherited_env() {
        let directory = tempfile::tempdir().unwrap();
        let binary = script(
            &directory,
            "printf 'provider-secret %s\\n' \"${DUNE_TEST_INHERITED_SECRET:-environment-cleared}\" >&2\ni=0\nwhile [ $i -lt 700 ]; do printf '01234567890123456789012345678901234567890123456789012345678901234567890123456789' >&2; i=$((i+1)); done\nexit 1",
        );
        let prepared = prepared_for_preflight(CoreType::Xray);
        std::env::set_var("DUNE_TEST_INHERITED_SECRET", "inherited-value");
        let result = preflight_with_timeout(&prepared, &binary, Duration::from_secs(5)).await;
        std::env::remove_var("DUNE_TEST_INHERITED_SECRET");
        let error = result.unwrap_err().to_string();
        assert!(!error.contains("provider-secret"));
        assert!(error.contains("[redacted]"));
        assert!(error.contains("environment-cleared"));
        assert!(!error.contains("inherited-value"));
        assert!(error.len() < MAX_DIAGNOSTIC_BYTES + 256);
    }

    fn tls_bundle(address: &str, port: u16, server_name: &str) -> JumpJumpBundle {
        let channel = serde_json::json!({
            "nodeId":"node",
            "serverAddress":address,
            "serverName":server_name,
            "tcpOutboundTag":"tcp",
            "udpOutboundTag":"udp"
        });
        JumpJumpBundle {
            schema: dune_config::JUMPJUMP_SCHEMA.into(),
            name: "tls-test".into(),
            node_id: "node".into(),
            core_type: CoreType::Xray,
            core_config: serde_json::json!({
                "inbounds":[],
                "outbounds":[{
                    "tag":"tcp","protocol":"vless",
                    "settings":{"vnext":[{"address":address,"port":port,"users":[{"id":"provider-secret"}]}]},
                    "streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true,"serverName":server_name}}
                },{"tag":"udp","protocol":"freedom","settings":{}}],
                "routing":{"rules":[]}
            })
            .to_string(),
            core_runtime_env_vars: BTreeMap::from([
                (
                    dune_config::CHANNELS_ENV.into(),
                    serde_json::to_string(&serde_json::json!([channel])).unwrap(),
                ),
                (dune_config::SOCKS_PORT_ENV.into(), "1080".into()),
            ]),
            channel: serde_json::from_value(channel).unwrap(),
            socks_port: 1080,
            provider_anchored_tls: false,
            metadata: dune_config::BundleMetadata {
                address: address.into(),
                port,
                protocol: "vless".into(),
                channel_index: 0,
                extra: BTreeMap::new(),
            },
            extra: BTreeMap::new(),
        }
    }

    fn test_certificate_der() -> Vec<u8> {
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut &include_bytes!("../tests/fixtures/cert.pem")[..])
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        certs.first().unwrap().as_ref().to_vec()
    }

    fn tls_server_config() -> Arc<rustls::ServerConfig> {
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut &include_bytes!("../tests/fixtures/cert.pem")[..])
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key =
            rustls_pemfile::private_key(&mut &include_bytes!("../tests/fixtures/key.pem")[..])
                .unwrap()
                .unwrap();
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    async fn tls_server() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_server_config());
        let task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });
        (port, task)
    }

    fn trusted_test_connector() -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut &include_bytes!("../tests/fixtures/cert.pem")[..]) {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    #[tokio::test]
    async fn migration_pins_only_after_ca_and_hostname_validation() {
        let (port, server) = tls_server().await;
        let mut bundle = tls_bundle("127.0.0.1", port, "localhost");
        migrate_xray_tls_pins_with_connector(&mut bundle, &trusted_test_connector())
            .await
            .unwrap();
        let core = bundle.core().unwrap();
        let tls = &core["outbounds"][0]["streamSettings"]["tlsSettings"];
        assert!(tls.get("allowInsecure").is_none());
        let expected = Sha256::digest(test_certificate_der())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            tls["pinnedPeerCertSha256"].as_str(),
            Some(expected.as_str())
        );
        assert_eq!(tls["serverName"], "localhost");
        assert_eq!(tls["verifyPeerCertByName"], "localhost");
        server.abort();
    }

    #[tokio::test]
    async fn migration_rejects_untrusted_first_contact_and_hostname_mismatch() {
        let (port, server) = tls_server().await;
        let mut untrusted = tls_bundle("127.0.0.1", port, "localhost");
        assert!(migrate_xray_tls_pins(&mut untrusted).await.is_err());
        assert!(
            untrusted.core().unwrap()["outbounds"][0]["streamSettings"]["tlsSettings"]
                ["allowInsecure"]
                .as_bool()
                .unwrap()
        );

        let mut mismatch = tls_bundle("127.0.0.1", port, "wrong.example");
        assert!(
            migrate_xray_tls_pins_with_connector(&mut mismatch, &trusted_test_connector())
                .await
                .is_err()
        );
        assert!(
            mismatch.core().unwrap()["outbounds"][0]["streamSettings"]["tlsSettings"]
                ["allowInsecure"]
                .as_bool()
                .unwrap()
        );

        let mut wrong_pin = tls_bundle("127.0.0.1", port, "localhost");
        let mut core = wrong_pin.core().unwrap();
        core["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] =
            "00".repeat(32).into();
        wrong_pin.core_config = core.to_string();
        assert!(
            migrate_xray_tls_pins_with_connector(&mut wrong_pin, &trusted_test_connector())
                .await
                .is_err()
        );
        server.abort();
    }

    #[tokio::test]
    async fn anchored_bundle_pins_captured_self_signed_leaf_pin_only() {
        // Real JumpJump nodes present self-signed decoy leaves that webpki
        // validation always rejects. For provider-anchored bundles the leaf
        // captured from the provider-specified endpoint+SNI is pinned and
        // allowInsecure is dropped; no verifyPeerCertByName is imposed.
        let (port, server) = tls_server().await;
        let mut bundle = tls_bundle("127.0.0.1", port, "localhost");
        bundle.provider_anchored_tls = true;
        migrate_xray_tls_pins(&mut bundle).await.unwrap();
        let core = bundle.core().unwrap();
        let tls = &core["outbounds"][0]["streamSettings"]["tlsSettings"];
        assert!(tls.get("allowInsecure").is_none());
        let expected = Sha256::digest(test_certificate_der())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            tls["pinnedPeerCertSha256"].as_str(),
            Some(expected.as_str())
        );
        assert_eq!(tls["serverName"], "localhost");
        assert!(tls.get("verifyPeerCertByName").is_none());
        server.abort();
    }

    #[tokio::test]
    async fn carried_pin_is_compared_against_captured_leaf_even_when_anchored() {
        let (port, server) = tls_server().await;
        let mut wrong_pin = tls_bundle("127.0.0.1", port, "localhost");
        wrong_pin.provider_anchored_tls = true;
        let mut core = wrong_pin.core().unwrap();
        core["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] =
            "00".repeat(32).into();
        wrong_pin.core_config = core.to_string();
        assert!(migrate_xray_tls_pins(&mut wrong_pin).await.is_err());
        assert!(
            wrong_pin.core().unwrap()["outbounds"][0]["streamSettings"]["tlsSettings"]
                ["allowInsecure"]
                .as_bool()
                .unwrap()
        );
        server.abort();
    }

    #[test]
    fn pem_encoding_round_trips_certificate_der() {
        let der = test_certificate_der();
        let pem = pem_encode_certificate(&der);
        let parsed: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        assert_eq!(parsed.first().unwrap().as_ref(), der.as_slice());
    }

    #[test]
    fn offline_validation_never_prepares_legacy_insecure_tls() {
        let bundle = tls_bundle("192.0.2.1", 443, "localhost");
        let error = reject_insecure_without_online_preparation(&bundle).unwrap_err();
        assert!(error
            .to_string()
            .contains("online CA and hostname validation"));
    }
}
