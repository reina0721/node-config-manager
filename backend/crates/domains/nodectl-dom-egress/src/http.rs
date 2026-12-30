use crate::{
    EgressDomain,
    dto::{OutboundProbeResult, OutboundTestRequest, RoutingMatchRequest, RoutingMatchResponse},
};
use axum::{Json, Router, extract::State, response::Response, routing::post};
use nodectl_contracts::{
    JobStepStatus,
    api_dto::{ApiErrorResponse, TaskResponse},
};
use nodectl_http::{
    AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, error_response, json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use utoipa::OpenApi;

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

#[derive(OpenApi)]
#[openapi(
    paths(handle_routing_match, handle_outbounds_test),
    components(schemas(
        RoutingMatchRequest,
        RoutingMatchResponse,
        OutboundTestRequest,
        OutboundProbeResult,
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
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        EgressApiDoc::openapi()
    }
}
