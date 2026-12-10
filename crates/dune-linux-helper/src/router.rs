use dune_routing::RoutePipeline;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    time::{sleep, timeout},
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
struct FirewallSpec {
    addresses: Vec<IpAddr>,
    port: u16,
    bypass_lan: bool,
}

pub struct Router {
    binary: PathBuf,
    nft_binary: PathBuf,
    child: Option<Child>,
    firewall: Option<FirewallSpec>,
}

impl Router {
    pub fn new(binary: PathBuf) -> Self {
        Self {
            binary,
            nft_binary: PathBuf::from("nft"),
            child: None,
            firewall: None,
        }
    }

    /// Refreshes the child status instead of treating a stale `Child` value as
    /// proof that the packet path is alive. A crashed child deliberately leaves
    /// its kill switch installed until an attach/detach operation repairs it.
    pub fn attached(&mut self) -> io::Result<bool> {
        let Some(child) = self.child.as_mut() else {
            return Ok(false);
        };
        if child.try_wait()?.is_some() {
            self.child.take();
            return Ok(false);
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn attach(
        &mut self,
        socks: &str,
        server: &str,
        port: u16,
        kill_switch: bool,
        bypass_lan: bool,
        rules: &[dune_domain::RouteRule],
        default_proxy: bool,
    ) -> io::Result<()> {
        // All fallible parsing, route compilation and DNS resolution happens
        // before the existing router or firewall is touched.
        let socks = socks
            .parse::<SocketAddr>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SOCKS address"))?;
        let bytes = serde_json::to_vec(&build_config(socks, rules, default_proxy, bypass_lan))?;
        let next_firewall = if kill_switch {
            Some(FirewallSpec {
                addresses: resolve_server(server, port).await?,
                port,
                bypass_lan,
            })
        } else {
            None
        };
        let previous_firewall = self.firewall.clone();

        self.stop_router().await?;
        let result = async {
            match next_firewall.as_ref() {
                Some(spec) => self.install_firewall(spec).await?,
                None => self.remove_firewall().await?,
            }
            self.start_router(&bytes).await.map(|child| {
                self.child = Some(child);
            })
        }
        .await;

        if let Err(error) = result {
            self.stop_router().await.ok();
            let rollback = match previous_firewall.as_ref() {
                Some(spec) => self.install_firewall(spec).await,
                None => self.remove_firewall().await,
            };
            self.firewall = previous_firewall;
            return match rollback {
                Ok(()) => Err(error),
                Err(rollback) => Err(io::Error::other(format!(
                    "{error}; firewall rollback also failed: {rollback}"
                ))),
            };
        }

        self.firewall = next_firewall;
        Ok(())
    }

    pub async fn detach(&mut self, intentional: bool) -> io::Result<()> {
        if !intentional {
            return Ok(());
        }
        self.stop_router().await?;
        // Removal is unconditional: after a helper crash the in-memory flag is
        // gone even though nftables may still contain Dune's table.
        self.remove_firewall().await?;
        self.firewall = None;
        Ok(())
    }

    async fn start_router(&self, bytes: &[u8]) -> io::Result<Child> {
        let mut child = Command::new(&self.binary)
            .arg("run")
            .arg("-c")
            .arg("stdin:")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let write_result = timeout(COMMAND_TIMEOUT, async {
            child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("router stdin unavailable"))?
                .write_all(bytes)
                .await
        })
        .await;
        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                stop_child(&mut child).await.ok();
                return Err(error);
            }
            Err(_) => {
                stop_child(&mut child).await.ok();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out writing router configuration",
                ));
            }
        }

        let started = tokio::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return Err(io::Error::other(format!(
                    "router exited during startup: {status}"
                )));
            }
            if started.elapsed() >= Duration::from_millis(400) {
                return Ok(child);
            }
            if started.elapsed() >= STARTUP_TIMEOUT {
                stop_child(&mut child).await.ok();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "router did not become ready",
                ));
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop_router(&mut self) -> io::Result<()> {
        if let Some(mut child) = self.child.take() {
            stop_child(&mut child).await?;
        }
        Ok(())
    }

    async fn install_firewall(&self, spec: &FirewallSpec) -> io::Result<()> {
        self.run_nft(&firewall_script(spec)).await
    }

    async fn remove_firewall(&self) -> io::Result<()> {
        match self.run_nft("delete table inet dune_killswitch\n").await {
            Ok(()) => Ok(()),
            Err(error)
                if error
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("no such file")
                    || error
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("does not exist") =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn run_nft(&self, script: &str) -> io::Result<()> {
        timeout(COMMAND_TIMEOUT, run_nft(&self.nft_binary, script))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "nft command timed out"))?
    }

    #[cfg(test)]
    fn with_binaries(binary: PathBuf, nft_binary: PathBuf) -> Self {
        Self {
            binary,
            nft_binary,
            child: None,
            firewall: None,
        }
    }

    #[allow(dead_code)]
    fn binary(&self) -> &Path {
        &self.binary
    }
}

fn build_config(
    socks: SocketAddr,
    rules: &[dune_domain::RouteRule],
    default_proxy: bool,
    bypass_lan: bool,
) -> Value {
    let pipeline = RoutePipeline::compile(rules.to_vec());
    let mut route_rules = vec![json!({"protocol":"dns","outbound":"dns-out"})];
    if bypass_lan {
        route_rules.push(json!({"ip_cidr":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","fc00::/7","fe80::/10"],"outbound":"direct"}));
    }
    route_rules.extend(pipeline.singbox_rules("xray"));
    json!({
        "log":{"level":"warn","timestamp":true},
        "dns":{"servers":[{"tag":"remote","address":"https://1.1.1.1/dns-query","detour":"xray"}],"final":"remote"},
        "inbounds":[{"type":"tun","tag":"dune-tun","interface_name":"dune0","inet4_address":"172.19.0.1/30","inet6_address":"fdfe:dcba:9876::1/126","mtu":9000,"auto_route":true,"strict_route":true,"stack":"system","sniff":true}],
        "outbounds":[{"type":"socks","tag":"xray","server":socks.ip().to_string(),"server_port":socks.port(),"version":"5"},{"type":"direct","tag":"direct","routing_mark":100},{"type":"dns","tag":"dns-out"}],
        "route":{"rules":route_rules,"final":if default_proxy{"xray"}else{"direct"},"auto_detect_interface":true}
    })
}

fn firewall_script(spec: &FirewallSpec) -> String {
    // The add/flush/delete sequence is accepted whether or not the table
    // exists and is evaluated by nft as one atomic ruleset transaction.
    let mut rules=String::from("add table inet dune_killswitch\nflush table inet dune_killswitch\ndelete table inet dune_killswitch\ntable inet dune_killswitch {\n chain output {\n type filter hook output priority filter + 10; policy accept;\n oifname lo accept\n oifname dune0 accept\n meta mark 0x64 accept\n # DHCP is limited to client-to-server messages; it is not a general UDP bypass.\n ip protocol udp udp sport 68 udp dport 67 accept\n ip6 nexthdr udp udp sport 546 udp dport 547 accept\n");
    for address in &spec.addresses {
        match address {
            IpAddr::V4(ip) => {
                rules.push_str(&format!(" ip daddr {ip} tcp dport {} accept\n", spec.port));
                rules.push_str(&format!(" ip daddr {ip} udp dport {} accept\n", spec.port));
            }
            IpAddr::V6(ip) => {
                rules.push_str(&format!(" ip6 daddr {ip} tcp dport {} accept\n", spec.port));
                rules.push_str(&format!(" ip6 daddr {ip} udp dport {} accept\n", spec.port));
            }
        }
    }
    if spec.bypass_lan {
        rules.push_str(" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept\n ip6 daddr { fc00::/7, fe80::/10 } accept\n");
    }
    rules.push_str(" # DNS must use loopback or dune0; never leak direct external DNS.\n tcp dport 53 counter drop\n udp dport 53 counter drop\n counter drop\n }\n}\n");
    rules
}

async fn resolve_server(server: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    let server = server.to_owned();
    let resolved = timeout(
        DNS_RESOLUTION_TIMEOUT,
        tokio::task::spawn_blocking(move || (server.as_str(), port).to_socket_addrs()),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server resolution timed out"))?
    .map_err(|error| io::Error::other(format!("server resolver task failed: {error}")))??;
    let addresses = resolved
        .map(|address| address.ip())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "server did not resolve",
        ));
    }
    Ok(addresses)
}

async fn stop_child(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_none() {
        child.kill().await?;
    }
    child.wait().await?;
    Ok(())
}

async fn run_nft(binary: &Path, script: &str) -> io::Result<()> {
    let mut child = Command::new(binary)
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("nft stdin unavailable"))?
        .write_all(script.as_bytes())
        .await?;
    let output = child.wait_with_output().await?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "nft failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dune_domain::{RouteAction, RouteRule, RuleKind};
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn generated_routes_use_shared_precedence_and_host_prefixes() {
        let rules = vec![
            RouteRule::new("0.0.0.0/0".into(), RuleKind::IpCidr, RouteAction::Proxy),
            RouteRule::new("example.com".into(), RuleKind::Domain, RouteAction::Proxy),
            RouteRule::new(
                "bank.example.com".into(),
                RuleKind::Domain,
                RouteAction::Direct,
            ),
            RouteRule::new("2001:db8::8".into(), RuleKind::Domain, RouteAction::Direct),
            RouteRule::new(
                r"C:\Safe\app.exe".into(),
                RuleKind::Application,
                RouteAction::Direct,
            ),
        ];
        let config = build_config("127.0.0.1:1080".parse().unwrap(), &rules, true, false);
        let routes = config["route"]["rules"].as_array().unwrap();
        let bank = routes
            .iter()
            .position(|route| route["domain_suffix"][0] == "bank.example.com")
            .unwrap();
        let broad = routes
            .iter()
            .position(|route| route["domain_suffix"][0] == "example.com")
            .unwrap();
        assert!(bank < broad);
        assert!(routes
            .iter()
            .any(|route| route["ip_cidr"][0] == "2001:db8::8/128"));
        assert!(routes
            .iter()
            .any(|route| route["process_path"][0] == r"C:\Safe\app.exe"));
        assert_eq!(routes.last().unwrap()["ip_cidr"][0], "0.0.0.0/0");
    }

    #[test]
    fn kill_switch_has_bounded_dhcp_explicit_dns_and_tcp_udp_upstream() {
        let script = firewall_script(&FirewallSpec {
            addresses: vec!["192.0.2.4".parse().unwrap(), "2001:db8::4".parse().unwrap()],
            port: 443,
            bypass_lan: false,
        });
        assert!(script.contains("ip daddr 192.0.2.4 tcp dport 443 accept"));
        assert!(script.contains("ip daddr 192.0.2.4 udp dport 443 accept"));
        assert!(script.contains("ip6 daddr 2001:db8::4 tcp dport 443 accept"));
        assert!(script.contains("ip6 daddr 2001:db8::4 udp dport 443 accept"));
        assert!(script.contains("udp sport 68 udp dport 67 accept"));
        assert!(script.contains("udp sport 546 udp dport 547 accept"));
        assert!(script.contains("tcp dport 53 counter drop"));
        assert!(script.contains("udp dport 53 counter drop"));
    }

    #[tokio::test]
    async fn literal_resolution_is_deduplicated_and_stable() {
        let addresses = resolve_server("192.0.2.8", 443).await.unwrap();
        assert_eq!(addresses, vec!["192.0.2.8".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn failed_router_start_rolls_back_kill_switch_state() {
        let directory = test_directory("router-start-failure");
        let router_binary = directory.join("router");
        let nft_binary = directory.join("nft");
        write_executable(&router_binary, "#!/bin/sh\ncat >/dev/null\nexit 7\n");
        write_executable(&nft_binary, "#!/bin/sh\ncat >/dev/null\nexit 0\n");
        let mut router = Router::with_binaries(router_binary, nft_binary);
        let error = router
            .attach("127.0.0.1:1080", "192.0.2.8", 443, true, false, &[], true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exited during startup"));
        assert!(!router.attached().unwrap());
        assert!(router.firewall.is_none());
        fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn nft_failure_does_not_publish_attached_or_firewall_state() {
        let directory = test_directory("nft-failure");
        let router_binary = directory.join("router");
        let nft_binary = directory.join("nft");
        write_executable(&router_binary, "#!/bin/sh\ncat >/dev/null\nsleep 30\n");
        write_executable(
            &nft_binary,
            "#!/bin/sh\ncat >/dev/null\necho denied >&2\nexit 1\n",
        );
        let mut router = Router::with_binaries(router_binary, nft_binary);
        let error = router
            .attach("127.0.0.1:1080", "192.0.2.8", 443, true, false, &[], true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("denied"));
        assert!(!router.attached().unwrap());
        assert!(router.firewall.is_none());
        fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn failed_detach_preserves_firewall_state_for_retry() {
        let directory = test_directory("detach-failure");
        let router_binary = directory.join("router");
        let nft_binary = directory.join("nft");
        write_executable(&router_binary, "#!/bin/sh\ncat >/dev/null\nsleep 30\n");
        write_executable(
            &nft_binary,
            "#!/bin/sh\ninput=$(cat)\nif [ \"$input\" = 'delete table inet dune_killswitch' ]; then echo busy >&2; exit 1; fi\nexit 0\n",
        );
        let mut router = Router::with_binaries(router_binary, nft_binary);
        router
            .attach("127.0.0.1:1080", "192.0.2.8", 443, true, false, &[], true)
            .await
            .unwrap();
        assert!(router.attached().unwrap());
        assert!(router.detach(true).await.is_err());
        assert!(!router.attached().unwrap());
        assert!(router.firewall.is_some());
        fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn failed_reattach_restores_previous_firewall_spec() {
        let directory = test_directory("reattach-rollback");
        let router_binary = directory.join("router");
        let failing_binary = directory.join("failing-router");
        let nft_binary = directory.join("nft");
        write_executable(&router_binary, "#!/bin/sh\ncat >/dev/null\nsleep 30\n");
        write_executable(&failing_binary, "#!/bin/sh\ncat >/dev/null\nexit 9\n");
        write_executable(&nft_binary, "#!/bin/sh\ncat >/dev/null\nexit 0\n");
        let mut router = Router::with_binaries(router_binary, nft_binary);
        router
            .attach("127.0.0.1:1080", "192.0.2.8", 443, true, false, &[], true)
            .await
            .unwrap();
        let previous = router.firewall.clone();
        router.binary = failing_binary;
        assert!(router
            .attach("127.0.0.1:1080", "192.0.2.9", 443, true, false, &[], true)
            .await
            .is_err());
        assert_eq!(router.firewall, previous);
        assert!(!router.attached().unwrap());
        fs::remove_dir_all(directory).ok();
    }

    fn test_directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "dune-linux-helper-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn write_executable(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
