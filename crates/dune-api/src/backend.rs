use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dune_domain::{DuneError, ServerConfig, UsageTotals};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub display_name: String,
    pub plan_name: String,
    pub member_since: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub quota_bytes: Option<u64>,
    /// Mezd values are total-only; use `directional_cycle_usage` before
    /// presenting either directional field as a measured value.
    pub cycle_usage: Option<UsageTotals>,
}

impl Account {
    pub fn directional_cycle_usage(&self) -> Option<UsageTotals> {
        if self.plan_name == "Mezd" {
            None
        } else {
            self.cycle_usage
        }
    }

    pub fn cycle_total_bytes(&self) -> u64 {
        self.cycle_usage.unwrap_or_default().total()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub device_name: String,
    pub current: bool,
    pub last_active: DateTime<Utc>,
}

/// Server-only operations are deliberately isolated here. UI validation and
/// local state are functional; these methods never pretend that a request won.
#[async_trait]
pub trait AccountBackend: Send + Sync {
    async fn sign_in(&self, username: &str, password: &str) -> Result<Account, DuneError>;
    async fn sign_out(&self) -> Result<(), DuneError>;
    async fn account(&self) -> Result<Account, DuneError>;
    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError>;
    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError>;
    async fn sessions(&self) -> Result<Vec<Session>, DuneError>;
    async fn revoke_session(&self, id: &str) -> Result<(), DuneError>;
    async fn revoke_other_sessions(&self) -> Result<(), DuneError>;
    async fn change_password(&self, current: &str, new: &str) -> Result<(), DuneError>;
    async fn set_two_factor(&self, enabled: bool) -> Result<(), DuneError>;
    async fn subscription_url(&self) -> Result<String, DuneError>;
    async fn reset_subscription_url(&self) -> Result<String, DuneError>;
}

#[derive(Debug, Default)]
pub struct UnconfiguredBackend;

macro_rules! unavailable {
    ($name:literal) => {
        Err(DuneError::BackendUnavailable($name))
    };
}

#[async_trait]
impl AccountBackend for UnconfiguredBackend {
    // TODO(backend): connect to Dune's authenticated account API.
    async fn sign_in(&self, _: &str, _: &str) -> Result<Account, DuneError> {
        unavailable!("sign in")
    }
    async fn sign_out(&self) -> Result<(), DuneError> {
        Ok(())
    }
    // TODO(backend): load the authenticated account and quota.
    async fn account(&self) -> Result<Account, DuneError> {
        unavailable!("account")
    }
    // TODO(backend): download user-owned private configurations.
    async fn private_configs(&self) -> Result<Vec<ServerConfig>, DuneError> {
        unavailable!("private configurations")
    }
    async fn sync_subscription(&self) -> Result<Vec<ServerConfig>, DuneError> {
        unavailable!("subscription synchronization")
    }
    async fn sessions(&self) -> Result<Vec<Session>, DuneError> {
        unavailable!("sessions")
    }
    async fn revoke_session(&self, _: &str) -> Result<(), DuneError> {
        unavailable!("revoke session")
    }
    async fn revoke_other_sessions(&self) -> Result<(), DuneError> {
        unavailable!("revoke other sessions")
    }
    async fn change_password(&self, _: &str, _: &str) -> Result<(), DuneError> {
        unavailable!("change password")
    }
    async fn set_two_factor(&self, _: bool) -> Result<(), DuneError> {
        unavailable!("two-factor authentication")
    }
    async fn subscription_url(&self) -> Result<String, DuneError> {
        unavailable!("subscription URL")
    }
    async fn reset_subscription_url(&self) -> Result<String, DuneError> {
        unavailable!("reset subscription URL")
    }
}

pub fn password_strength(password: &str) -> u8 {
    let has_lower = password.chars().any(char::is_lowercase);
    let has_upper = password.chars().any(char::is_uppercase);
    let has_number = password.chars().any(char::is_numeric);
    let has_symbol = password
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
    u8::from(password.chars().count() >= 8)
        + u8::from(has_lower && has_upper)
        + u8::from(has_number)
        + u8::from(has_symbol)
}
