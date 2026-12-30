use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub const DEFAULT_SESSION_IDLE_SECS: u64 = 86_400;
pub const DEFAULT_SESSION_LIFETIME_SECS: u64 = 604_800;
pub const DEFAULT_REMEMBER_IDLE_SECS: u64 = 604_800;
pub const DEFAULT_REMEMBER_LIFETIME_SECS: u64 = 2_592_000;
pub const DEFAULT_SUDO_TTL_SECS: u64 = 1_800;
pub const MIN_SUDO_TTL_SECS: u64 = 300;
pub const MAX_SUDO_TTL_SECS: u64 = 14_400;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SudoMode {
    #[default]
    Sensitive,
    Strict,
    Off,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AuthPolicy {
    pub session_idle_secs: u64,
    pub session_lifetime_secs: u64,
    pub remember_idle_secs: u64,
    pub remember_lifetime_secs: u64,
    pub sudo_mode: SudoMode,
    pub sudo_ttl_secs: u64,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            session_idle_secs: DEFAULT_SESSION_IDLE_SECS,
            session_lifetime_secs: DEFAULT_SESSION_LIFETIME_SECS,
            remember_idle_secs: DEFAULT_REMEMBER_IDLE_SECS,
            remember_lifetime_secs: DEFAULT_REMEMBER_LIFETIME_SECS,
            sudo_mode: SudoMode::Sensitive,
            sudo_ttl_secs: DEFAULT_SUDO_TTL_SECS,
        }
    }
}

impl AuthPolicy {
    pub fn idle_for(&self, remember_me: bool) -> u64 {
        if remember_me {
            self.remember_idle_secs
        } else {
            self.session_idle_secs
        }
    }

    pub fn lifetime_for(&self, remember_me: bool) -> u64 {
        if remember_me {
            self.remember_lifetime_secs
        } else {
            self.session_lifetime_secs
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SessionInfo {
    pub id_prefix: String,
    pub current: bool,
    pub born: u64,
    pub seen: u64,
    pub remember_me: bool,
    pub sudo_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ua_hint: Option<String>,
}
