use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Preparing,
    Connecting,
    Connected,
    Reconnecting,
    SwitchingServer,
    Disconnecting,
    Failed,
}

impl ConnectionState {
    pub fn is_busy(self) -> bool {
        matches!(
            self,
            Self::Preparing | Self::Connecting | Self::Disconnecting | Self::SwitchingServer
        )
    }

    pub fn is_online(self) -> bool {
        matches!(self, Self::Connected | Self::Reconnecting)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionFailure {
    pub message: String,
    pub server_id: Option<uuid::Uuid>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub state: ConnectionState,
    pub active_server_id: Option<uuid::Uuid>,
    pub connected_since: Option<DateTime<Utc>>,
    pub next_rotation_seconds: Option<u64>,
    pub failure: Option<ConnectionFailure>,
}

impl Default for ConnectionSnapshot {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            active_server_id: None,
            connected_since: None,
            next_rotation_seconds: None,
            failure: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TrafficSample {
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub download_bytes_per_second: u64,
    pub upload_bytes_per_second: u64,
}
