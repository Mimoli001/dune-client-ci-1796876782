#[cfg(windows)]
mod service {
    use dune_platform::{HelperRequest, HelperResponse, MAX_HELPER_FRAME};
    use dune_routing::RoutePipeline;
    use std::{
        collections::BTreeSet,
        ffi::c_void,
        io,
        net::{IpAddr, SocketAddr, ToSocketAddrs},
        os::windows::io::AsRawHandle,
        path::{Path, PathBuf},
        process::Stdio,
        ptr::null_mut,
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::{NamedPipeServer, ServerOptions},
        process::{Child, Command},
        sync::{Mutex, Semaphore},
        time::{sleep, timeout},
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        System::{
            Pipes::{GetNamedPipeClientProcessId, GetNamedPipeClientSessionId},
            RemoteDesktop::WTSGetActiveConsoleSessionId,
        },
    };

    const PIPE_NAME: &str = r"\\.\pipe\Dune\helper";
    const IO_TIMEOUT: Duration = Duration::from_secs(5);
    const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
    const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
    const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_CONNECTIONS: usize = 8;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct FirewallSpec {
        addresses: Vec<IpAddr>,
        port: u16,
        lan: bool,
    }

    pub struct Router {
        child: Option<Child>,
        config: Option<tempfile::NamedTempFile>,
        binary: PathBuf,
        firewall: Option<FirewallSpec>,
    }

    impl Router {
        fn new() -> Self {
            Self {
                child: None,
                config: None,
                binary: std::env::var_os("DUNE_ROUTER_SINGBOX")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Dune\sing-box.exe")),
                firewall: None,
            }
        }

        #[allow(clippy::too_many_arguments)]
        async fn attach(
            &mut self,
            socks: &str,
            server: &str,
            port: u16,
            kill: bool,
            lan: bool,
            rules: &[dune_domain::RouteRule],
            default_proxy: bool,
        ) -> io::Result<()> {
            // Finish parsing, generation, file writes and resolution before
            // disturbing an existing packet path.
            let address = socks.parse::<SocketAddr>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid SOCKS address")
            })?;
            let config = build_config(address, rules, default_proxy, lan);
            use std::io::Write;
            let mut file = tempfile::NamedTempFile::new()?;
            file.write_all(&serde_json::to_vec(&config)?)?;
            file.flush()?;
            let next_firewall = if kill {
                Some(FirewallSpec {
                    addresses: resolve_server(server, port).await?,
                    port,
                    lan,
                })
            } else {
                None
            };
            let previous_firewall = self.firewall.clone();
            self.stop().await?;

            let mut child = match self.start_router(file.path()).await {
                Ok(child) => child,
                Err(error) => return Err(error),
            };
            let firewall_result = self
                .replace_firewall(next_firewall.as_ref(), previous_firewall.as_ref())
                .await;
            if let Err(error) = firewall_result {
                stop_child(&mut child).await.ok();
                self.firewall = previous_firewall;
                return Err(error);
            }

            // Publish state only after both readiness and firewall success.
            self.child = Some(child);
            self.config = Some(file);
            self.firewall = next_firewall;
            Ok(())
        }

        async fn start_router(&self, path: &Path) -> io::Result<Child> {
            let mut child = Command::new(&self.binary)
                .arg("run")
                .arg("-c")
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?;
            let started = tokio::time::Instant::now();
            loop {
                if let Some(status) = child.try_wait()? {
                    return Err(io::Error::other(format!(
                        "router exited during startup: {status}"
                    )));
                }
                if started.elapsed() >= Duration::from_millis(750) {
                    return Ok(child);
                }
                if started.elapsed() >= STARTUP_TIMEOUT {
                    stop_child(&mut child).await.ok();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "router did not become ready",
                    ));
                }
                sleep(Duration::from_millis(75)).await;
            }
        }

        fn attached(&mut self) -> io::Result<bool> {
            let Some(child) = self.child.as_mut() else {
                return Ok(false);
            };
            if child.try_wait()?.is_some() {
                self.child.take();
                self.config.take();
                return Ok(false);
            }
            Ok(true)
        }

        async fn replace_firewall(
            &self,
            next: Option<&FirewallSpec>,
            previous: Option<&FirewallSpec>,
        ) -> io::Result<()> {
            let result = async {
                self.remove_firewall().await?;
                if let Some(spec) = next {
                    self.install_firewall(spec).await?;
                }
                Ok(())
            }
            .await;
            if let Err(error) = result {
                self.remove_firewall().await.ok();
                let rollback = match previous {
                    Some(spec) => self.install_firewall(spec).await,
                    None => Ok(()),
                };
                return match rollback {
                    Ok(()) => Err(error),
                    Err(rollback) => Err(io::Error::other(format!(
                        "{error}; firewall rollback also failed: {rollback}"
                    ))),
                };
            }
            Ok(())
        }

        async fn install_firewall(&self, spec: &FirewallSpec) -> io::Result<()> {
            for ip in &spec.addresses {
                for protocol in ["TCP", "UDP"] {
                    firewall(&[
                        "add",
                        "rule",
                        &format!("name=Dune KS Server {protocol}"),
                        "dir=out",
                        "action=allow",
                        &format!("protocol={protocol}"),
                        &format!("remoteport={}", spec.port),
                        &format!("remoteip={ip}"),
                    ])
                    .await?;
                }
            }
            firewall(&[
                "add",
                "rule",
                "name=Dune KS Router",
                "dir=out",
                "action=allow",
                &format!("program={}", self.binary.display()),
            ])
            .await?;
            if spec.lan {
                firewall(&["add","rule","name=Dune KS LAN","dir=out","action=allow","remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10"]).await?;
            }
            firewall(&[
                "add",
                "rule",
                "name=Dune KS Block",
                "dir=out",
                "action=block",
                "program=any",
            ])
            .await
        }

        async fn remove_firewall(&self) -> io::Result<()> {
            for name in [
                "Dune KS Block",
                "Dune KS Server TCP",
                "Dune KS Server UDP",
                "Dune KS Server", // Upgrade cleanup for the pre-protocol rule.
                "Dune KS Router",
                "Dune KS LAN",
            ] {
                match firewall(&["delete", "rule", &format!("name={name}")]).await {
                    Ok(()) => {}
                    Err(error)
                        if error
                            .to_string()
                            .to_ascii_lowercase()
                            .contains("no rules match") => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        }

        async fn stop(&mut self) -> io::Result<()> {
            if let Some(mut child) = self.child.take() {
                stop_child(&mut child).await?;
            }
            self.config.take();
            Ok(())
        }

        async fn detach(&mut self, intentional: bool) -> io::Result<()> {
            if intentional {
                self.stop().await?;
                // Unconditional cleanup also repairs state left by a helper
                // process that crashed and lost its in-memory firewall flag.
                self.remove_firewall().await?;
                self.firewall = None;
            }
            Ok(())
        }
    }

    fn build_config(
        address: SocketAddr,
        rules: &[dune_domain::RouteRule],
        default_proxy: bool,
        lan: bool,
    ) -> serde_json::Value {
        let pipeline = RoutePipeline::compile(rules.to_vec());
        let mut route_rules = vec![serde_json::json!({"protocol":"dns","outbound":"dns-out"})];
        if lan {
            route_rules.push(serde_json::json!({"ip_cidr":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16","fc00::/7","fe80::/10"],"outbound":"direct"}));
        }
        route_rules.extend(pipeline.singbox_rules("xray"));
        serde_json::json!({"log":{"level":"warn"},"dns":{"servers":[{"tag":"remote","address":"https://1.1.1.1/dns-query","detour":"xray"}],"final":"remote"},
            "inbounds":[{"type":"tun","tag":"dune-tun","interface_name":"dune0","inet4_address":"172.19.0.1/30","mtu":9000,"auto_route":true,"strict_route":true,"stack":"system","sniff":true}],
            "outbounds":[{"type":"socks","tag":"xray","server":address.ip().to_string(),"server_port":address.port(),"version":"5"},{"type":"direct","tag":"direct"},{"type":"dns","tag":"dns-out"}],
            "route":{"rules":route_rules,"final":if default_proxy{"xray"}else{"direct"},"auto_detect_interface":true}})
    }

    async fn resolve_server(server: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let server = server.to_owned();
        let addresses = timeout(
            RESOLUTION_TIMEOUT,
            tokio::task::spawn_blocking(move || (server.as_str(), port).to_socket_addrs()),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server resolution timed out"))?
        .map_err(|error| io::Error::other(format!("server resolver task failed: {error}")))??;
        let addresses = addresses
            .map(|address| address.ip())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "server did not resolve",
            ))
        } else {
            Ok(addresses)
        }
    }

    async fn stop_child(child: &mut Child) -> io::Result<()> {
        if child.try_wait()?.is_none() {
            child.kill().await?;
        }
        child.wait().await?;
        Ok(())
    }

    async fn firewall(args: &[&str]) -> io::Result<()> {
        let output = timeout(
            COMMAND_TIMEOUT,
            Command::new("netsh")
                .arg("advfirewall")
                .arg("firewall")
                .args(args)
                .output(),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "netsh command timed out"))??;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            Err(io::Error::other(format!(
                "netsh failed ({}): {}{}",
                output.status,
                stderr.trim(),
                stdout.trim()
            )))
        }
    }

    async fn handle(mut pipe: NamedPipeServer, router: Arc<Mutex<Router>>) -> io::Result<()> {
        timeout(IO_TIMEOUT, pipe.connect())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pipe connect timed out"))??;
        if let Err(error) = authorize_client(&pipe) {
            write_response(&mut pipe, HelperResponse::error("client is not authorized"))
                .await
                .ok();
            return Err(error);
        }
        let len = timeout(IO_TIMEOUT, pipe.read_u32_le())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request length timed out"))??
            as usize;
        if len > MAX_HELPER_FRAME {
            return write_response(&mut pipe, HelperResponse::error("request too large")).await;
        }
        let mut bytes = vec![0; len];
        timeout(IO_TIMEOUT, pipe.read_exact(&mut bytes))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request body timed out"))??;
        let response = match serde_json::from_slice::<HelperRequest>(&bytes) {
            Ok(request) => match request.validate() {
                Ok(()) => {
                    let mut router = match timeout(LOCK_TIMEOUT, router.lock()).await {
                        Ok(router) => router,
                        Err(_) => {
                            return write_response(
                                &mut pipe,
                                HelperResponse::error(
                                    "another helper operation is still in progress",
                                ),
                            )
                            .await
                        }
                    };
                    let result = match request {
                        HelperRequest::Attach {
                            socks,
                            server_address,
                            server_port,
                            kill_switch,
                            bypass_lan,
                            rules,
                            default_proxy,
                            ..
                        } => router
                            .attach(
                                &socks,
                                &server_address,
                                server_port,
                                kill_switch,
                                bypass_lan,
                                &rules,
                                default_proxy,
                            )
                            .await
                            .map(|_| true),
                        HelperRequest::Detach { intentional, .. } => {
                            router.detach(intentional).await.map(|_| false)
                        }
                        HelperRequest::Status { .. } => router.attached(),
                    };
                    match result {
                        Ok(attached) => HelperResponse::ok(attached),
                        Err(error) => HelperResponse::error(error),
                    }
                }
                Err(error) => HelperResponse::error(error),
            },
            Err(error) => HelperResponse::error(error),
        };
        write_response(&mut pipe, response).await
    }

    async fn write_response(
        pipe: &mut NamedPipeServer,
        response: HelperResponse,
    ) -> io::Result<()> {
        let bytes = serde_json::to_vec(&response)?;
        if bytes.len() > MAX_HELPER_FRAME {
            return Err(io::Error::other("helper response too large"));
        }
        timeout(IO_TIMEOUT, async {
            pipe.write_u32_le(bytes.len() as u32).await?;
            pipe.write_all(&bytes).await?;
            pipe.shutdown().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response write timed out"))?
    }

    fn create_pipe(first: bool) -> io::Result<NamedPipeServer> {
        // SYSTEM and Administrators require access for service management;
        // interactive users may connect, then session/PID authorization below
        // rejects non-active sessions. Remote clients are rejected by the pipe.
        let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)");
        unsafe {
            let mut descriptor = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let descriptor = SecurityDescriptor(descriptor);
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: 0,
            };
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .max_instances(MAX_CONNECTIONS)
                .in_buffer_size((MAX_HELPER_FRAME + 4) as u32)
                .out_buffer_size((MAX_HELPER_FRAME + 4) as u32)
                .create_with_security_attributes_raw(
                    PIPE_NAME,
                    (&mut attributes as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
                )
        }
    }

    struct SecurityDescriptor(*mut c_void);
    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    fn authorize_client(pipe: &NamedPipeServer) -> io::Result<()> {
        let mut pid = 0;
        let mut session = 0;
        unsafe {
            if GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) == 0
                || GetNamedPipeClientSessionId(pipe.as_raw_handle() as _, &mut session) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let active = unsafe { WTSGetActiveConsoleSessionId() };
        authorize_client_identity(pid, session, active)
    }

    fn authorize_client_identity(pid: u32, session: u32, active: u32) -> io::Result<()> {
        if pid == 0 || active == u32::MAX || session != active {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "named pipe client is not in the active interactive session",
            ))
        } else {
            Ok(())
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    pub async fn run() -> io::Result<()> {
        let router = Arc::new(Mutex::new(Router::new()));
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut first = true;
        loop {
            let permit = connections
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| io::Error::other("Windows helper connection limiter stopped"))?;
            let pipe = create_pipe(first)?;
            first = false;
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = handle(pipe, router).await {
                    tracing::warn!(%error, "Windows helper client failed");
                }
            });
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use dune_domain::{RouteAction, RouteRule, RuleKind};

        #[test]
        fn client_authorization_rejects_wrong_or_unknown_sessions() {
            assert!(authorize_client_identity(123, 2, 2).is_ok());
            assert!(authorize_client_identity(0, 2, 2).is_err());
            assert!(authorize_client_identity(123, 1, 2).is_err());
            assert!(authorize_client_identity(123, 2, u32::MAX).is_err());
        }

        #[test]
        fn route_compilation_matches_shared_precedence_and_application_paths() {
            let config = build_config(
                "127.0.0.1:1080".parse().unwrap(),
                &[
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
                ],
                true,
                false,
            );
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
                .any(|route| route.get("process_path").is_some()));
            assert_eq!(routes.last().unwrap()["ip_cidr"][0], "0.0.0.0/0");
        }
    }
}

#[cfg(windows)]
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();
    if let Err(error) = service::run().await {
        tracing::error!(%error,"Windows helper stopped");
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("dune-windows-helper only runs on Windows");
}
