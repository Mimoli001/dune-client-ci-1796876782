use async_trait::async_trait;
use dune_core::{NetworkController, ProxyEndpoint};
use dune_domain::{DuneError, RoutingMode};

#[derive(Default)]
pub struct AndroidNetwork;

#[async_trait]
impl NetworkController for AndroidNetwork {
    async fn attach(
        &self,
        _: &ProxyEndpoint,
        _: RoutingMode,
        _: bool,
        _: bool,
    ) -> Result<(), DuneError> {
        // AndroidSingBoxEngine has already established VpnService through JNI.
        // Attaching a second OS tunnel here would blackhole the connection.
        Ok(())
    }
    async fn detach(&self, _: bool) -> Result<(), DuneError> {
        Ok(())
    }
}
