use crate::{
    auth::SESSION_LIFETIME,
    http_policy::{error_response, security_headers},
    platform::HttpRuntime,
};
use axum::{
    Json,
    extract::{FromRef, FromRequestParts},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use nodectl_contracts::ports::PeerScope;
use nodectl_kernel::{DomainError, ErrorCode, lifecycle::InFlightGuard};
use std::sync::Arc;

/// Per-domain Axum state wrapper pairing the shared Q2 `HttpRuntime` with a concrete domain `D`.
///
/// Implementing `FromRef<DomainState<D>> for Arc<HttpRuntime>` lets every domain handler
/// extract `AuthedRead`, `AuthedWrite`, `StepUpWrite`, and `PeerAuthed` directly with zero
/// downcasting or dynamic type lookups.
pub struct DomainState<D> {
    pub http: Arc<HttpRuntime>,
    pub domain: Arc<D>,
}

impl<D> Clone for DomainState<D> {
    fn clone(&self) -> Self {
        Self {
            http: Arc::clone(&self.http),
            domain: Arc::clone(&self.domain),
        }
    }
}

impl<D> FromRef<DomainState<D>> for Arc<HttpRuntime> {
    fn from_ref(input: &DomainState<D>) -> Self {
        Arc::clone(&input.http)
    }
}

/// Build a standardized JSON 200 response with strict API security headers.
pub fn json_ok<T: serde::Serialize>(payload: T) -> Response {
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    security_headers(resp.headers_mut());
    resp
}

pub fn build_session_cookie_with_max_age(
    sid: &str,
    development: bool,
    max_age_secs: u64,
) -> String {
    if development {
        format!(
            "nodectl_admin_dev={sid}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Strict"
        )
    } else {
        format!(
            "__Secure-nodectl_nc={sid}; Path=/nc/; Max-Age={max_age_secs}; HttpOnly; SameSite=Strict; Secure"
        )
    }
}

pub fn build_session_cookie(sid: &str, development: bool) -> String {
    build_session_cookie_with_max_age(sid, development, SESSION_LIFETIME)
}

pub fn build_clear_session_cookie(development: bool) -> String {
    if development {
        "nodectl_admin_dev=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict".into()
    } else {
        "__Secure-nodectl_nc=; Path=/nc/; Max-Age=0; HttpOnly; SameSite=Strict; Secure".into()
    }
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let (k, v) = pair.trim().split_once('=')?;
        if k == name {
            return Some(v.to_owned());
        }
    }
    None
}

pub fn extract_session_id(headers: &HeaderMap, dev: bool) -> Option<String> {
    if dev && let Some(v) = cookie_value(headers, "nodectl_admin_dev") {
        return Some(v);
    }
    cookie_value(headers, "__Secure-nodectl_nc")
        .or_else(|| cookie_value(headers, "__Host-nodectl_admin"))
}

pub fn verify_origin(http: &HttpRuntime, headers: &HeaderMap) -> Result<(), DomainError> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !http.origin_policy.verify(origin, host) {
        return Err(DomainError::new(
            ErrorCode::OriginDenied,
            "request origin does not match configured console origin policy",
        ));
    }
    Ok(())
}

/// Compile-time proof that an incoming read request holds a valid administrator session
/// and has been admitted under `ShutdownCoordinator`.
pub struct AuthedRead {
    pub session_id: String,
    pub csrf: String,
    _in_flight: InFlightGuard,
}

impl<S> FromRequestParts<S> for AuthedRead
where
    Arc<HttpRuntime>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let http = Arc::<HttpRuntime>::from_ref(state);
        let Some(in_flight) = http.shutdown.try_admit() else {
            return Err(error_response(DomainError::new(
                ErrorCode::Busy,
                "server is shutting down",
            )));
        };
        let Some(sid) = extract_session_id(&parts.headers, http.development) else {
            return Err(error_response(DomainError::new(
                ErrorCode::Unauthorized,
                "missing session cookie",
            )));
        };
        let mut auth = http.auth.lock().map_err(|_| {
            error_response(DomainError::new(
                ErrorCode::Internal,
                "authentication state lock poisoned",
            ))
        })?;
        let session = auth
            .validate_session(&http.store, &sid, None)
            .map_err(error_response)?;
        Ok(Self {
            session_id: sid,
            csrf: session.csrf.clone(),
            _in_flight: in_flight,
        })
    }
}

/// Compile-time proof that an incoming state-mutating request passed Origin policy,
/// session cookie validation, constant-time `X-CSRF-Token` verification, and shutdown admission.
pub struct AuthedWrite {
    pub session_id: String,
    pub csrf: String,
    pub unlock_header: Option<String>,
    _in_flight: InFlightGuard,
}

impl AuthedWrite {
    /// Verify Step-Up elevation using either an explicit body ticket or the `X-Unlock-Ticket` header.
    pub fn verify_step_up(
        &self,
        http: &HttpRuntime,
        body_ticket: Option<&str>,
    ) -> Result<bool, DomainError> {
        let ticket = body_ticket
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(self.unlock_header.as_deref());
        let mut auth = http.auth.lock().map_err(|_| {
            DomainError::new(ErrorCode::Internal, "authentication state lock poisoned")
        })?;
        auth.verify_step_up(&http.store, &self.session_id, &self.csrf, ticket)
    }

    pub fn require_step_up(
        &self,
        http: &HttpRuntime,
        body_ticket: Option<&str>,
    ) -> Result<(), DomainError> {
        if self.verify_step_up(http, body_ticket)? {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorCode::StepUpRequired,
                "step-up unlock ticket is required for this sensitive operation",
            ))
        }
    }
}

impl<S> FromRequestParts<S> for AuthedWrite
where
    Arc<HttpRuntime>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let http = Arc::<HttpRuntime>::from_ref(state);
        let Some(in_flight) = http.shutdown.try_admit() else {
            return Err(error_response(DomainError::new(
                ErrorCode::Busy,
                "server is shutting down",
            )));
        };
        if let Err(err) = verify_origin(&http, &parts.headers) {
            return Err(error_response(err));
        }
        let Some(sid) = extract_session_id(&parts.headers, http.development) else {
            return Err(error_response(DomainError::new(
                ErrorCode::Unauthorized,
                "missing session cookie",
            )));
        };
        let csrf = parts
            .headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let unlock_header = parts
            .headers
            .get("x-unlock-ticket")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut auth = http.auth.lock().map_err(|_| {
            error_response(DomainError::new(
                ErrorCode::Internal,
                "authentication state lock poisoned",
            ))
        })?;
        auth.validate_session(&http.store, &sid, Some(&csrf))
            .map_err(error_response)?;
        Ok(Self {
            session_id: sid,
            csrf,
            unlock_header,
            _in_flight: in_flight,
        })
    }
}

/// Compile-time proof that an incoming write request ALSO holds an active Step-Up elevation
/// (verified via `X-Unlock-Ticket` header or active unexpired unlock ticket on the session).
pub struct StepUpWrite {
    pub session_id: String,
    pub csrf: String,
    _in_flight: InFlightGuard,
}

impl<S> FromRequestParts<S> for StepUpWrite
where
    Arc<HttpRuntime>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let write = AuthedWrite::from_request_parts(parts, state).await?;
        let http = Arc::<HttpRuntime>::from_ref(state);
        let mut auth = http.auth.lock().map_err(|_| {
            error_response(DomainError::new(
                ErrorCode::Internal,
                "authentication state lock poisoned",
            ))
        })?;
        let unlocked = auth
            .verify_step_up(
                &http.store,
                &write.session_id,
                &write.csrf,
                write.unlock_header.as_deref(),
            )
            .map_err(error_response)?;
        if !unlocked {
            return Err(error_response(DomainError::new(
                ErrorCode::StepUpRequired,
                "step-up unlock is required for this sensitive operation",
            )));
        }
        Ok(Self {
            session_id: write.session_id,
            csrf: write.csrf,
            _in_flight: write._in_flight,
        })
    }
}

/// Compile-time proof that an incoming `/peer/*` request presented a valid Fleet Bearer token.
pub struct PeerAuthed {
    pub scope: PeerScope,
    _in_flight: InFlightGuard,
}

impl PeerAuthed {
    pub fn require_manage(&self) -> Result<(), DomainError> {
        if self.scope == PeerScope::Manage {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorCode::PeerDenied,
                "fleet grant scope `manage` is required for mutating peer operations",
            ))
        }
    }
}

impl<S> FromRequestParts<S> for PeerAuthed
where
    Arc<HttpRuntime>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let http = Arc::<HttpRuntime>::from_ref(state);
        let Some(in_flight) = http.shutdown.try_admit() else {
            return Err(error_response(DomainError::new(
                ErrorCode::Busy,
                "server is shutting down",
            )));
        };
        let Some(fleet_auth) = &http.fleet_auth else {
            return Err(error_response(DomainError::new(
                ErrorCode::DependencyMissing,
                "fleet authentication module is not enabled in this build",
            )));
        };
        let raw_auth = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let Some(token) = raw_auth.strip_prefix("Bearer ").map(str::trim) else {
            return Err(error_response(DomainError::new(
                ErrorCode::PeerDenied,
                "missing Bearer peer authorization header",
            )));
        };
        let scope = fleet_auth
            .authenticate_bearer(token)
            .map_err(error_response)?;
        Ok(Self {
            scope,
            _in_flight: in_flight,
        })
    }
}

/// Attach a `Set-Cookie` header cleanly when valid.
pub fn attach_cookie(resp: &mut Response, cookie: &str) {
    if let Ok(val) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
}
