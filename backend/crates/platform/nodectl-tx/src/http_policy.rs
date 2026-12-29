use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use nodectl_contracts::api_dto::{ApiErrorResponse, ApiFieldError};
use nodectl_kernel::DomainError;

pub const MAX_API_BODY_BYTES: usize = 128 * 1024;
pub const MAX_CONCURRENT_API_REQUESTS: usize = 16;

/// Attach strict API-only security headers (preventing caching, sniffing, framing, or script execution).
pub fn security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'"),
    );
}

/// Convert a structured `DomainError` into a standardized, non-localized JSON HTTP error response.
///
/// Never embeds raw internal causes or hardcoded CJK UI prose; clients map `error` via i18n.
pub fn error_response(err: DomainError) -> Response {
    let status =
        StatusCode::from_u16(err.status.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = ApiErrorResponse {
        error: err.code.as_str().to_owned(),
        message: err.detail,
        params: err.params,
        field_errors: err
            .field_errors
            .into_iter()
            .map(|f| ApiFieldError {
                field: f.field,
                code: f.code,
                message: f.message,
            })
            .collect(),
    };
    let mut response = (status, Json(body)).into_response();
    security_headers(response.headers_mut());
    response
}
