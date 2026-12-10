mod connection;
mod routing;
mod server;
mod settings;
mod usage;

pub use connection::*;
pub use routing::*;
pub use server::*;
pub use settings::*;
pub use usage::*;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DuneError {
    #[error("backend is not configured: {0}")]
    BackendUnavailable(&'static str),
    #[error("the authenticated session is no longer valid")]
    AuthenticationExpired,
    #[error("configuration is invalid: {0}")]
    InvalidConfig(String),
    #[error("no compatible server is available")]
    NoServerAvailable,
    #[error("operation was cancelled")]
    Cancelled,
    #[error("engine error: {0}")]
    Engine(String),
    #[error("platform operation is unsupported: {0}")]
    UnsupportedPlatform(&'static str),
    #[error("storage error: {0}")]
    Storage(String),
}
