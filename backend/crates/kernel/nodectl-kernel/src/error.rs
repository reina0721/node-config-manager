use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Coarse protocol-independent failure category mapped at transport edges (HTTP / CLI).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusHint {
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    TooManyRequests,
    Internal,
}

impl StatusHint {
    pub const fn http_status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::TooManyRequests => 429,
            Self::Internal => 500,
        }
    }
}

/// Stable machine-readable error codes shared across backend crates and console i18n.
///
/// Rust crates emit these codes and structured parameters only; human-localized copy
/// is owned strictly by client workspaces (`console/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    InvalidInput,
    ValidationFailed,
    Unauthorized,
    CsrfDenied,
    OriginDenied,
    Forbidden,
    StepUpRequired,
    PolicyViolation,
    ProtectedField,
    ImmutableBoundary,
    ReservedPort,
    NotFound,
    NotDeployed,
    Conflict,
    StaleRevision,
    Busy,
    InterruptedTransaction,
    RateLimited,
    PeerUnreachable,
    PeerDenied,
    DependencyMissing,
    RuntimeFailed,
    RollbackIncomplete,
    DowngradeBlocked,
    IoError,
    Internal,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::InvalidInput => "invalid_input",
            Self::ValidationFailed => "validation_failed",
            Self::Unauthorized => "unauthorized",
            Self::CsrfDenied => "csrf_denied",
            Self::OriginDenied => "origin_denied",
            Self::Forbidden => "forbidden",
            Self::StepUpRequired => "step_up_required",
            Self::PolicyViolation => "policy_violation",
            Self::ProtectedField => "protected_field",
            Self::ImmutableBoundary => "immutable_boundary",
            Self::ReservedPort => "reserved_port",
            Self::NotFound => "not_found",
            Self::NotDeployed => "not_deployed",
            Self::Conflict => "conflict",
            Self::StaleRevision => "stale_revision",
            Self::Busy => "busy",
            Self::InterruptedTransaction => "interrupted_transaction",
            Self::RateLimited => "rate_limited",
            Self::PeerUnreachable => "peer_unreachable",
            Self::PeerDenied => "peer_denied",
            Self::DependencyMissing => "dependency_missing",
            Self::RuntimeFailed => "runtime_failed",
            Self::RollbackIncomplete => "rollback_incomplete",
            Self::DowngradeBlocked => "downgrade_blocked",
            Self::IoError => "io_error",
            Self::Internal => "internal",
        }
    }

    pub const fn default_status(self) -> StatusHint {
        match self {
            Self::BadRequest | Self::InvalidInput | Self::ValidationFailed => {
                StatusHint::BadRequest
            }
            Self::Unauthorized => StatusHint::Unauthorized,
            Self::CsrfDenied
            | Self::OriginDenied
            | Self::Forbidden
            | Self::StepUpRequired
            | Self::PolicyViolation
            | Self::ProtectedField
            | Self::ImmutableBoundary
            | Self::ReservedPort
            | Self::PeerDenied
            | Self::DowngradeBlocked => StatusHint::Forbidden,
            Self::NotFound | Self::NotDeployed => StatusHint::NotFound,
            Self::Conflict | Self::StaleRevision | Self::Busy | Self::InterruptedTransaction => {
                StatusHint::Conflict
            }
            Self::RateLimited => StatusHint::TooManyRequests,
            Self::PeerUnreachable
            | Self::DependencyMissing
            | Self::RuntimeFailed
            | Self::RollbackIncomplete
            | Self::IoError
            | Self::Internal => StatusHint::Internal,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    pub field: String,
    pub code: String,
    pub message: String,
}

/// Structured domain error carrying machine semantics without leaking raw internal secrets.
#[derive(Debug, Error)]
#[error("{code_str}: {detail}", code_str = self.code.as_str())]
pub struct DomainError {
    pub code: ErrorCode,
    pub status: StatusHint,
    pub detail: String,
    pub params: BTreeMap<String, String>,
    pub field_errors: Vec<FieldError>,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl DomainError {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            status: code.default_status(),
            detail: detail.into(),
            params: BTreeMap::new(),
            field_errors: Vec::new(),
            source: None,
        }
    }

    pub fn with_status(mut self, status: StatusHint) -> Self {
        self.status = status;
        self
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(key.into(), value.into());
        self
    }

    pub fn with_field_error(
        mut self,
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        self.field_errors.push(FieldError {
            field: field.into(),
            code: code.into(),
            message: message.into(),
        });
        self
    }

    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub fn validation(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::ValidationFailed, detail)
    }

    pub fn policy(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::new(code, detail)
    }

    pub fn io(detail: impl Into<String>, source: std::io::Error) -> Self {
        Self::new(ErrorCode::IoError, detail).with_source(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_map_to_expected_http_statuses() {
        assert_eq!(ErrorCode::Unauthorized.default_status().http_status(), 401);
        assert_eq!(
            ErrorCode::StepUpRequired.default_status().http_status(),
            403
        );
        assert_eq!(ErrorCode::StaleRevision.default_status().http_status(), 409);
        assert_eq!(ErrorCode::RateLimited.default_status().http_status(), 429);
    }

    #[test]
    fn domain_error_carries_structured_fields_and_params() {
        let err = DomainError::validation("port conflict")
            .with_param("port", "443")
            .with_field_error("ports.https", "port_conflict", "ports must be distinct");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(err.params.get("port").map(String::as_str), Some("443"));
        assert_eq!(err.field_errors.len(), 1);
    }
}
