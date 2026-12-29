use crate::error::{DomainError, ErrorCode};
use std::sync::OnceLock;

const RAW_LOCK: &str = include_str!("../../../../versions.lock.toml");

/// Single-source parsed supply-chain manifest (`backend/versions.lock.toml`).
///
/// Replaces 8 duplicate runtime `include_str!` + TOML parses across the legacy monolith.
#[derive(Debug, Clone)]
pub struct VersionsLock {
    raw: toml::Value,
}

impl VersionsLock {
    pub fn raw(&self) -> &toml::Value {
        &self.raw
    }

    pub fn component(&self, name: &str) -> Result<&toml::Value, DomainError> {
        self.raw.get(name).ok_or_else(|| {
            DomainError::new(
                ErrorCode::NotFound,
                format!("unknown locked component: {name}"),
            )
        })
    }

    pub fn version(&self, component: &str) -> Result<&str, DomainError> {
        self.component(component)?
            .get("version")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::Internal,
                    format!("missing version for locked component: {component}"),
                )
            })
    }

    pub fn string_field(&self, component: &str, field: &str) -> Result<&str, DomainError> {
        self.component(component)?
            .get(field)
            .and_then(toml::Value::as_str)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::Internal,
                    format!("missing field {component}.{field} in versions.lock.toml"),
                )
            })
    }
}

static LOCK: OnceLock<VersionsLock> = OnceLock::new();

pub fn versions_lock() -> &'static VersionsLock {
    LOCK.get_or_init(|| {
        let raw = toml::from_str(RAW_LOCK)
            .expect("embedded backend/versions.lock.toml must be valid TOML");
        VersionsLock { raw }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions_lock_once_and_exposes_pinned_versions() {
        let lock = versions_lock();
        assert!(!lock.version("xray").unwrap().is_empty());
        assert!(!lock.version("usque").unwrap().is_empty());
        assert!(!lock.version("sing-box").unwrap().is_empty());
    }
}
