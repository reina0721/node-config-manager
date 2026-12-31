use crate::{
    EgressDomain,
    dto::{
        EgressProbeRequest, EgressProbeResponse, EgressProbeTarget, OutboundProbeResult,
        OutboundTestRequest, RoutingMatchRequest, RoutingMatchResponse,
    },
};
use axum::{Json, Router, extract::State, response::Response, routing::post};
use nodectl_contracts::{
    JobStepStatus,
    api_dto::{ApiErrorResponse, TaskResponse},
    egress::{
        OutboundSecurity, OutboundTransport, UpstreamMultiplex, UpstreamSockopt,
        UpstreamStreamSettings, UpstreamWireguardSettings, XudpProxyUdp443,
    },
};
use nodectl_http::{
    AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, error_response, json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use utoipa::OpenApi;

const ALLOWED_BUILTIN_PROBE_HOSTS: &[&str] = &["1.1.1.1", "www.gstatic.com", "cp.cloudflare.com"];

pub(crate) fn builtin_systemd_unit(tag: &str) -> Option<&'static str> {
    match tag {
        "warp" => Some("usque-warp"),
        "cn-warp" => Some("usque-cn"),
        _ => None,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_disallowed_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // CGNAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // ULA fc00::/7 or link-local fe80::/10
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_disallowed_ssrf_ip(IpAddr::V4(v4)))
        }
    }
}

async fn run_tcp_probe(
    host: &str,
    port: u16,
    timeout: Duration,
    block_private_ips: bool,
) -> (bool, Option<String>, Option<u64>, Option<String>) {
    let started = Instant::now();
    let host_port = format!("{host}:{port}");
    let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host(host_port.as_str())).await;
    let addr_opt = match resolved {
        Ok(Ok(mut iter)) => iter.next(),
        _ => None,
    };
    let Some(sock_addr) = addr_opt else {
        return (
            false,
            None,
            None,
            Some(ErrorCode::PeerUnreachable.as_str().to_owned()),
        );
    };
    if block_private_ips && is_disallowed_ssrf_ip(sock_addr.ip()) {
        return (
            false,
            Some(sock_addr.ip().to_string()),
            None,
            Some("ssrf_blocked".to_owned()),
        );
    }
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return (
            false,
            Some(sock_addr.ip().to_string()),
            None,
            Some(ErrorCode::PeerUnreachable.as_str().to_owned()),
        );
    }
    match tokio::time::timeout(remaining, tokio::net::TcpStream::connect(sock_addr)).await {
        Ok(Ok(_stream)) => (
            true,
            Some(sock_addr.ip().to_string()),
            Some(started.elapsed().as_millis() as u64),
            None,
        ),
        _ => (
            false,
            Some(sock_addr.ip().to_string()),
            Some(started.elapsed().as_millis() as u64),
            Some(ErrorCode::PeerUnreachable.as_str().to_owned()),
        ),
    }
}

#[utoipa::path(
    post,
    path = "/routing/match",
    tag = "traffic",
    security(("session" = []), ("csrf" = [])),
    request_body = RoutingMatchRequest,
    responses((status = 200, body = RoutingMatchResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_routing_match(
    _auth: AuthedWrite,
    State(state): State<DomainState<EgressDomain>>,
    Json(req): Json<RoutingMatchRequest>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let cfg = store.load_raw_inputs().ok().map(|(c, _)| c);
            Ok(match cfg {
                Some(c) => EgressDomain::match_route(&c, &req),
                None => RoutingMatchResponse {
                    matched_rule: None,
                    rule_name: Some("direct-default".into()),
                    outbound: "direct".into(),
                },
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/outbounds/test",
    tag = "traffic",
    security(("session" = []), ("csrf" = [])),
    request_body = OutboundTestRequest,
    responses((status = 200, body = TaskResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_outbounds_test(
    _auth: AuthedWrite,
    State(state): State<DomainState<EgressDomain>>,
    Json(req): Json<OutboundTestRequest>,
) -> Response {
    let http = Arc::clone(&state.http);
    let target = match http
        .blocking
        .run({
            let store = http.store.clone();
            move || {
                let upstream = store
                    .load_raw_inputs()
                    .ok()
                    .and_then(|(c, _)| c.management)
                    .and_then(|mut m| m.upstreams.remove(&req.id));
                Ok(upstream)
            }
        })
        .await
    {
        Ok(Some(up)) => up,
        Ok(None) => {
            return error_response(DomainError::new(
                ErrorCode::NotFound,
                format!("upstream outbound {} not found", req.id),
            ));
        }
        Err(err) => return error_response(err),
    };

    let job = {
        let Ok(mut jobs) = http.jobs.lock() else {
            return error_response(DomainError::new(ErrorCode::Internal, "jobs lock poisoned"));
        };
        match jobs.start_with_steps("outbound_test", &["dns_resolve", "tcp_connect"]) {
            Ok(j) => j,
            Err(err) => return error_response(err),
        }
    };
    let job_id = job.id.clone();

    let bg_http = Arc::clone(&http);
    let bg_job_id = job_id.clone();
    let Some(in_flight) = bg_http.shutdown.try_admit() else {
        return error_response(DomainError::new(ErrorCode::Busy, "server is shutting down"));
    };

    // Fully asynchronous non-blocking DNS + TCP probe (never blocks Tokio workers or leaks raw OS strings).
    tokio::spawn(async move {
        let _guard = in_flight;
        let host_port = format!("{}:{}", target.address, target.port);
        let started = Instant::now();

        let resolved = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host(host_port.as_str()),
        )
        .await;

        let addr_opt = match resolved {
            Ok(Ok(mut iter)) => iter.next(),
            _ => None,
        };

        let probe_result = if let Some(sock_addr) = addr_opt {
            if let Ok(mut jobs) = bg_http.jobs.lock() {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(
                    &bg_job_id,
                    "dns_resolve",
                    JobStepStatus::Done,
                    Some(sock_addr.ip().to_string()),
                );
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&bg_job_id, "tcp_connect", JobStepStatus::Running, None);
            }
            match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(sock_addr),
            )
            .await
            {
                Ok(Ok(_stream)) => OutboundProbeResult {
                    id: req.id,
                    address: target.address.clone(),
                    port: target.port,
                    reachable: true,
                    resolved_ip: Some(sock_addr.ip().to_string()),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    error_code: None,
                },
                _ => OutboundProbeResult {
                    id: req.id,
                    address: target.address.clone(),
                    port: target.port,
                    reachable: false,
                    resolved_ip: Some(sock_addr.ip().to_string()),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    error_code: Some(ErrorCode::PeerUnreachable.as_str().to_owned()),
                },
            }
        } else {
            if let Ok(mut jobs) = bg_http.jobs.lock() {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(
                    &bg_job_id,
                    "dns_resolve",
                    JobStepStatus::Failed,
                    Some("dns resolution failed".into()),
                );
            }
            OutboundProbeResult {
                id: req.id,
                address: target.address.clone(),
                port: target.port,
                reachable: false,
                resolved_ip: None,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                error_code: Some(ErrorCode::PeerUnreachable.as_str().to_owned()),
            }
        };

        let val = serde_json::to_value(&probe_result).unwrap_or_default();
        if let Ok(mut jobs) = bg_http.jobs.lock() {
            // best-effort: progress telemetry update for polling UI.
            let _ = jobs.update_step(
                &bg_job_id,
                "tcp_connect",
                if probe_result.reachable {
                    JobStepStatus::Done
                } else {
                    JobStepStatus::Failed
                },
                probe_result.error_code.clone(),
            );
            // best-effort: persist terminal job outcome for polling UI.
            let _ = jobs.finish(&bg_job_id, Ok(val));
        }
    });

    json_ok(TaskResponse { job: job_id })
}

#[utoipa::path(
    post,
    path = "/catalogue/egress/probe",
    tag = "traffic",
    security(("session" = []), ("csrf" = [])),
    request_body = EgressProbeRequest,
    responses(
        (status = 200, body = EgressProbeResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 404, body = ApiErrorResponse)
    )
)]
async fn handle_catalogue_egress_probe(
    _auth: AuthedWrite,
    State(state): State<DomainState<EgressDomain>>,
    Json(req): Json<EgressProbeRequest>,
) -> Response {
    let Ok(_permit) = state.domain.probe_semaphore().clone().acquire_owned().await else {
        return error_response(DomainError::new(ErrorCode::Busy, "probe semaphore closed"));
    };

    let timeout = Duration::from_millis(u64::from(req.timeout_ms.unwrap_or(4000).clamp(500, 8000)));
    let http = Arc::clone(&state.http);

    match req.target {
        EgressProbeTarget::Builtin { tag } => {
            if !matches!(tag.as_str(), "direct" | "warp" | "cn-warp") {
                return error_response(DomainError::validation(format!(
                    "unsupported built-in egress tag: {tag}"
                )));
            }
            let probe_host = req
                .probe_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("1.1.1.1")
                .to_owned();
            if !ALLOWED_BUILTIN_PROBE_HOSTS.contains(&probe_host.as_str()) {
                return error_response(DomainError::validation(
                    "probe_host must be an allowlisted target (1.1.1.1, www.gstatic.com, cp.cloudflare.com)",
                ));
            }
            let probe_port = req.probe_port.unwrap_or(443);
            if !matches!(probe_port, 80 | 443) {
                return error_response(DomainError::validation("probe_port must be 80 or 443"));
            }

            let protocol = match tag.as_str() {
                "direct" => "freedom".to_owned(),
                "warp" => "warp".to_owned(),
                "cn-warp" => "cn-warp".to_owned(),
                _ => unreachable!(),
            };

            if tag == "warp" || tag == "cn-warp" {
                let tag_clone = tag.clone();
                let check = http
                    .blocking
                    .run({
                        let http = Arc::clone(&http);
                        move || {
                            let (cfg, _) = http.store.load_raw_inputs()?;
                            let enabled = if tag_clone == "warp" {
                                cfg.warp.enabled
                            } else {
                                cfg.routes_cn()
                            };
                            if !enabled {
                                return Ok(Some("not_enabled".to_owned()));
                            }
                            if cfg!(target_os = "linux")
                                && !http.development
                                && let Some(sd) = &http.systemd
                                && let Some(unit) = builtin_systemd_unit(&tag_clone)
                            {
                                let active = sd
                                    .status(unit)
                                    .map(|st| st.active_state == "active")
                                    .unwrap_or(false);
                                if !active {
                                    return Ok(Some("service_inactive".to_owned()));
                                }
                            }
                            Ok(None)
                        }
                    })
                    .await;

                match check {
                    Ok(Some(code)) => {
                        return json_ok(EgressProbeResponse {
                            target_label: tag,
                            protocol,
                            reachable: false,
                            resolved_ip: None,
                            tcp_latency_ms: None,
                            error_code: Some(code),
                            probed_at: now_unix_secs(),
                        });
                    }
                    Err(err) => return error_response(err),
                    Ok(None) => {}
                }
            }

            let (reachable, resolved_ip, tcp_latency_ms, error_code) =
                run_tcp_probe(&probe_host, probe_port, timeout, true).await;
            json_ok(EgressProbeResponse {
                target_label: tag,
                protocol,
                reachable,
                resolved_ip,
                tcp_latency_ms,
                error_code,
                probed_at: now_unix_secs(),
            })
        }
        EgressProbeTarget::Upstream { id } => {
            let loaded = http
                .blocking
                .run({
                    let store = http.store.clone();
                    move || {
                        let upstream = store
                            .load_raw_inputs()
                            .ok()
                            .and_then(|(c, _)| c.management)
                            .and_then(|mut m| m.upstreams.remove(&id));
                        Ok(upstream)
                    }
                })
                .await;

            let upstream = match loaded {
                Ok(Some(up)) => up,
                Ok(None) => {
                    return error_response(DomainError::new(
                        ErrorCode::NotFound,
                        format!("upstream outbound {id} not found"),
                    ));
                }
                Err(err) => return error_response(err),
            };

            if upstream.protocol.is_balancer() {
                return error_response(DomainError::validation(
                    "load balancer upstream cannot be directly TCP probed",
                ));
            }

            let protocol = format!("{:?}", upstream.protocol).to_ascii_lowercase();
            let (reachable, resolved_ip, tcp_latency_ms, error_code) =
                run_tcp_probe(&upstream.address, upstream.port, timeout, false).await;

            json_ok(EgressProbeResponse {
                target_label: upstream.name,
                protocol,
                reachable,
                resolved_ip,
                tcp_latency_ms,
                error_code,
                probed_at: now_unix_secs(),
            })
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        handle_routing_match,
        handle_outbounds_test,
        handle_catalogue_egress_probe
    ),
    components(schemas(
        RoutingMatchRequest,
        RoutingMatchResponse,
        OutboundTestRequest,
        OutboundProbeResult,
        EgressProbeTarget,
        EgressProbeRequest,
        EgressProbeResponse,
        OutboundTransport,
        OutboundSecurity,
        UpstreamSockopt,
        XudpProxyUdp443,
        UpstreamMultiplex,
        UpstreamWireguardSettings,
        UpstreamStreamSettings,
        TaskResponse,
    ))
)]
pub struct EgressApiDoc;

pub struct EgressHttpContributor {
    domain: Arc<EgressDomain>,
}

impl EgressHttpContributor {
    pub fn new(domain: Arc<EgressDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for EgressHttpContributor {
    fn id(&self) -> &'static str {
        "dom.egress"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/routing/match", post(handle_routing_match))
            .route("/outbounds/test", post(handle_outbounds_test))
            .route(
                "/catalogue/egress/probe",
                post(handle_catalogue_egress_probe),
            )
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        EgressApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_openapi_exposes_both_legacy_test_and_live_probe() {
        let doc = EgressApiDoc::openapi();
        assert!(doc.paths.paths.contains_key("/routing/match"));
        assert!(doc.paths.paths.contains_key("/outbounds/test"));
        assert!(doc.paths.paths.contains_key("/catalogue/egress/probe"));
    }

    #[test]
    fn builtin_probe_maps_cn_warp_to_usque_cn_unit() {
        assert_eq!(builtin_systemd_unit("warp"), Some("usque-warp"));
        assert_eq!(builtin_systemd_unit("cn-warp"), Some("usque-cn"));
        assert_eq!(builtin_systemd_unit("direct"), None);
    }

    #[test]
    fn ssrf_ip_filter_blocks_private_loopback_link_local_and_cgnat() {
        assert!(is_disallowed_ssrf_ip("127.0.0.1".parse().unwrap()));
        assert!(is_disallowed_ssrf_ip("169.254.169.254".parse().unwrap()));
        assert!(is_disallowed_ssrf_ip("10.0.0.1".parse().unwrap()));
        assert!(is_disallowed_ssrf_ip("100.64.0.1".parse().unwrap()));
        assert!(is_disallowed_ssrf_ip("::1".parse().unwrap()));
        assert!(!is_disallowed_ssrf_ip("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn tcp_probe_succeeds_against_local_listener_and_blocks_ssrf_when_enabled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let (ok, ip, latency, err) =
            run_tcp_probe("127.0.0.1", port, Duration::from_secs(2), false).await;
        assert!(ok, "upstream probe to local listener must succeed");
        assert_eq!(ip.as_deref(), Some("127.0.0.1"));
        assert!(latency.is_some());
        assert!(err.is_none());

        let (blocked_ok, _, _, blocked_err) =
            run_tcp_probe("127.0.0.1", port, Duration::from_secs(2), true).await;
        assert!(
            !blocked_ok,
            "built-in probe with SSRF guard must block 127.0.0.1"
        );
        assert_eq!(blocked_err.as_deref(), Some("ssrf_blocked"));

        let _ = accept_task.await;
    }
}
