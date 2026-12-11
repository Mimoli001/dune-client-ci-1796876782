use async_trait::async_trait;
use dune_domain::{DuneError, RouteRule, ServerConfig, TrafficSample};
use dune_singbox::build_singbox_config;
use dune_xray::{
    stats_singbox::{stats_service_client::StatsServiceClient, QueryStatsRequest},
    ProxyEngine, ProxySession,
};
use jni::objects::JValue;
use std::{
    net::TcpListener,
    time::{Duration, Instant},
};
use tokio::time::sleep;
use tonic::transport::{Channel, Endpoint};

#[derive(Debug, Default, Clone, Copy)]
pub struct AndroidSingBoxEngine;

#[async_trait]
impl ProxyEngine for AndroidSingBoxEngine {
    async fn start(
        &self,
        server: &ServerConfig,
        rules: &[RouteRule],
        default_proxy: bool,
        bypass_lan: bool,
    ) -> Result<Box<dyn ProxySession>, DuneError> {
        let mixed = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let api = TcpListener::bind(("127.0.0.1", 0)).map_err(engine_io)?;
        let mixed_port = local_port(&mixed)?;
        let api_port = local_port(&api)?;
        let config = build_singbox_config(
            server,
            rules,
            default_proxy,
            bypass_lan,
            mixed_port,
            api_port,
        )?;
        let config =
            serde_json::to_string(&config).map_err(|e| DuneError::InvalidConfig(e.to_string()))?;
        // Reservations must be released before libbox binds them.
        drop((mixed, api));
        {
            let mut env = crate::jni_env()?;
            let java_config = env
                .new_string(config)
                .map_err(|e| DuneError::Engine(e.to_string()))?;
            env.call_static_method(
                crate::vpn_service_class()?,
                "startRouter",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&java_config)],
            )
            .map_err(|e| DuneError::Engine(format!("Android VpnService: {e}")))?;
            if env.exception_check().unwrap_or(false) {
                env.exception_clear().ok();
                return Err(DuneError::Engine(
                    "Android VpnService rejected the tunnel".into(),
                ));
            }
        }
        let session = AndroidSession {
            mixed_port,
            api_port,
            stopped: false,
        };
        // The router JNI call returns once the service reports started,
        // but libbox binds its stats API asynchronously and can take
        // many seconds on slow/laggy devices (observed >20s under an
        // emulated CPU). Poll against a wall-clock deadline instead of
        // a fixed attempt count, which burned through fast-refused
        // connects in a few seconds and reported "transport error".
        let mut last = None;
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            sleep(Duration::from_millis(200)).await;
            match session.traffic().await {
                Ok(_) => return Ok(Box::new(session)),
                Err(e) => last = Some(e),
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        let mut session = session;
        let _ = session.stop().await;
        Err(last
            .unwrap_or_else(|| DuneError::Engine("Android router API did not become ready".into())))
    }
}

struct AndroidSession {
    mixed_port: u16,
    api_port: u16,
    stopped: bool,
}
impl AndroidSession {
    async fn client(&self) -> Result<StatsServiceClient<Channel>, DuneError> {
        let channel = Endpoint::from_shared(format!("http://127.0.0.1:{}", self.api_port))
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2))
            .connect()
            .await
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        Ok(StatsServiceClient::new(channel))
    }
}
#[async_trait]
impl ProxySession for AndroidSession {
    async fn traffic(&self) -> Result<TrafficSample, DuneError> {
        let response = self
            .client()
            .await?
            .query_stats(QueryStatsRequest {
                pattern: "inbound>>>".into(),
                reset: false,
            })
            .await
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .into_inner();
        let mut sample = TrafficSample::default();
        for stat in response.stat {
            accumulate_stat(
                &mut sample,
                &stat.name,
                u64::try_from(stat.value).unwrap_or(0),
            );
        }
        Ok(sample)
    }
    async fn probe(&self) -> Result<u32, DuneError> {
        let client = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.mixed_port))
                    .map_err(|e| DuneError::Engine(e.to_string()))?,
            )
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|e| DuneError::Engine(e.to_string()))?;
        let start = Instant::now();
        let status = client
            .get("https://cp.cloudflare.com/generate_204")
            .send()
            .await
            .map_err(|e| DuneError::Engine(e.to_string()))?
            .status();
        if !status.is_success() {
            return Err(DuneError::Engine(format!(
                "connectivity check returned HTTP {status}"
            )));
        }
        Ok(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
    }
    async fn stop(&mut self) -> Result<(), DuneError> {
        if self.stopped {
            return Ok(());
        }
        apply_stop_result(&mut self.stopped, stop_native_router())
    }
    fn socks_address(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }
    fn http_address(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }
}
impl Drop for AndroidSession {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        // A failed explicit stop leaves `stopped` false, so dropping the
        // session makes one final best-effort JNI stop attempt.
        let _ = apply_stop_result(&mut self.stopped, stop_native_router());
    }
}

fn stop_native_router() -> Result<(), DuneError> {
    let mut env = crate::jni_env()?;
    env.call_static_method(crate::vpn_service_class()?, "stopRouter", "()V", &[])
        .map_err(|e| DuneError::Engine(e.to_string()))?;
    if env.exception_check().unwrap_or(false) {
        env.exception_clear().ok();
        return Err(DuneError::Engine(
            "Android VpnService failed to stop".into(),
        ));
    }
    Ok(())
}

fn apply_stop_result(stopped: &mut bool, result: Result<(), DuneError>) -> Result<(), DuneError> {
    result?;
    *stopped = true;
    Ok(())
}

fn local_port(listener: &TcpListener) -> Result<u16, DuneError> {
    Ok(listener.local_addr().map_err(engine_io)?.port())
}

fn engine_io(error: std::io::Error) -> DuneError {
    DuneError::Engine(error.to_string())
}

pub(crate) fn accumulate_stat(sample: &mut TrafficSample, name: &str, value: u64) {
    let measured =
        name.starts_with("inbound>>>dune-mixed>>>") || name.starts_with("inbound>>>dune-tun>>>");
    if measured && name.ends_with(">>>uplink") {
        sample.upload_bytes = sample.upload_bytes.saturating_add(value);
    }
    if measured && name.ends_with(">>>downlink") {
        sample.download_bytes = sample.download_bytes.saturating_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_includes_tun_and_local_probe_without_unrelated_inbounds() {
        let mut sample = TrafficSample::default();
        accumulate_stat(&mut sample, "inbound>>>dune-mixed>>>user>>>uplink", 10);
        accumulate_stat(&mut sample, "inbound>>>dune-tun>>>user>>>uplink", 20);
        accumulate_stat(&mut sample, "inbound>>>dune-mixed>>>user>>>downlink", 30);
        accumulate_stat(&mut sample, "inbound>>>dune-tun>>>user>>>downlink", 40);
        accumulate_stat(&mut sample, "outbound>>>proxy>>>user>>>uplink", 100);
        assert_eq!(sample.upload_bytes, 30);
        assert_eq!(sample.download_bytes, 70);
    }

    #[test]
    fn stopped_is_published_only_after_native_stop_succeeds() {
        let mut stopped = false;
        let error = apply_stop_result(
            &mut stopped,
            Err(DuneError::Engine("simulated JNI failure".into())),
        );
        assert!(error.is_err());
        assert!(!stopped, "Drop must remain eligible to retry a failed stop");
        apply_stop_result(&mut stopped, Ok(())).unwrap();
        assert!(stopped);
    }
}
