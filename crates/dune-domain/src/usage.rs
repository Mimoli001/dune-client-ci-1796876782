use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct UsageTotals {
    pub downloaded: u64,
    pub uploaded: u64,
}

impl UsageTotals {
    /// Represents an authoritative server-side aggregate when the service does
    /// not expose a directional breakdown. Consumers must use `total()` and
    /// must not present either field as measured upload or download in this
    /// form. The aggregate occupies one field solely to preserve the existing
    /// display/storage representation.
    pub fn total_only(total: u64) -> Self {
        Self {
            downloaded: total,
            uploaded: 0,
        }
    }

    pub fn total(self) -> u64 {
        self.downloaded.saturating_add(self.uploaded)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyUsage {
    pub day: NaiveDate,
    pub totals: UsageTotals,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionLog {
    pub id: Uuid,
    pub server_id: Option<Uuid>,
    pub server_name: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub successful: bool,
    pub totals: UsageTotals,
}
