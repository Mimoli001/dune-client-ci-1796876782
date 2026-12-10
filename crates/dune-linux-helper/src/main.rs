mod router;

use dune_platform::{HelperRequest, HelperResponse, MAX_HELPER_FRAME};
use router::Router;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    time::timeout,
};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 8;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("dune-linux-helper must run as root through its systemd unit");
        std::process::exit(1);
    }
    let socket = std::env::var_os("DUNE_HELPER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/dune/helper.sock"));
    let singbox = std::env::var_os("DUNE_ROUTER_SINGBOX")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/dune/sing-box"));
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))?;
    }
    let router = Arc::new(Mutex::new(Router::new(singbox)));
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tracing::info!(path=%socket.display(),"Dune helper ready");
    loop {
        let (stream, _) = listener.accept().await?;
        let router = Arc::clone(&router);
        let connections = Arc::clone(&connections);
        match connections.try_acquire_owned() {
            Ok(permit) => {
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle(stream, router).await {
                        tracing::warn!(%error,"helper connection failed");
                    }
                });
            }
            Err(_) => {
                // Do not create an unbounded backlog of rejected-connection
                // tasks when the helper is already at its concurrency limit.
                drop(stream);
            }
        }
    }
}

async fn handle(
    stream: UnixStream,
    router: Arc<Mutex<Router>>,
) -> Result<(), Box<dyn std::error::Error>> {
    handle_with_timeouts(stream, router, IO_TIMEOUT, LOCK_TIMEOUT).await
}

async fn handle_with_timeouts(
    mut stream: UnixStream,
    router: Arc<Mutex<Router>>,
    io_timeout: Duration,
    lock_timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let length = timeout(io_timeout, stream.read_u32_le())
        .await
        .map_err(|_| "timed out reading helper request length")?? as usize;
    if length > MAX_HELPER_FRAME {
        timeout(
            io_timeout,
            write_response(&mut stream, HelperResponse::error("request too large")),
        )
        .await
        .map_err(|_| "timed out writing helper error")??;
        return Ok(());
    }
    let mut bytes = vec![0; length];
    timeout(io_timeout, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| "timed out reading helper request")??;
    let response = match serde_json::from_slice::<HelperRequest>(&bytes) {
        Ok(request) => match request.validate() {
            Ok(()) => dispatch_with_timeout(request, router, lock_timeout).await,
            Err(error) => HelperResponse::error(error),
        },
        Err(error) => HelperResponse::error(error),
    };
    timeout(io_timeout, write_response(&mut stream, response))
        .await
        .map_err(|_| "timed out writing helper response")??;
    Ok(())
}

async fn dispatch_with_timeout(
    request: HelperRequest,
    router: Arc<Mutex<Router>>,
    lock_timeout: Duration,
) -> HelperResponse {
    let mut router = match timeout(lock_timeout, router.lock()).await {
        Ok(router) => router,
        Err(_) => return HelperResponse::error("another helper operation is still in progress"),
    };
    dispatch_locked(request, &mut router).await
}

async fn dispatch_locked(request: HelperRequest, router: &mut Router) -> HelperResponse {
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

async fn write_response(
    stream: &mut UnixStream,
    response: HelperResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = serde_json::to_vec(&response)?;
    if bytes.len() > MAX_HELPER_FRAME {
        return Err("helper response too large".into());
    }
    stream.write_u32_le(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_clients_hit_the_read_deadline() {
        let directory = std::env::temp_dir().join(format!(
            "dune-helper-deadline-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("helper.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let router = Arc::new(Mutex::new(Router::new(PathBuf::from("unused"))));
        let started = tokio::time::Instant::now();
        let result = handle_with_timeouts(
            stream,
            router,
            Duration::from_millis(25),
            Duration::from_millis(25),
        )
        .await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
        std::fs::remove_dir_all(directory).ok();
    }
}
