use crate::{
    FleetDomain,
    dto::{
        FleetData, FleetGrantCreatedData, FleetGrantCreatedResponse, FleetGrantRequest,
        FleetGrantSummary, FleetLocalNode, FleetPeerSummary, FleetProbeData, FleetProbeResponse,
        FleetRegisterData, FleetRegisterRequest, FleetRegisterResponse, FleetRemoveData,
        FleetRemoveRequest, FleetRemoveResponse, FleetResponse, PeerOverviewResponse,
    },
};
use axum::{
    Json, Router,
    extract::{Path, State},
    response::Response,
    routing::{get, post},
};
use nodectl_contracts::api_dto::{
    ApiErrorResponse, ConfigPreviewResponse, FleetCopyPreviewRequest, GenericPayloadResponse,
    OperationsRequest,
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, PeerAuthed,
    error_response, json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use serde_json::json;
use std::{sync::Arc, time::Instant};
use utoipa::OpenApi;
use uuid::Uuid;

#[utoipa::path(
    get,
    path = "/fleet",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = FleetResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_fleet_get(
    _auth: AuthedRead,
    State(state): State<DomainState<FleetDomain>>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let st = domain.load()?;
            let local_domain = store.load_raw_inputs().ok().map(|(c, _)| c.node.domain);
            Ok(FleetResponse {
                data: FleetData {
                    local: FleetLocalNode {
                        id: "local".into(),
                        version: env!("CARGO_PKG_VERSION").into(),
                        domain: local_domain,
                    },
                    peers: st
                        .peers
                        .into_iter()
                        .map(|p| FleetPeerSummary {
                            id: p.id,
                            name: p.name,
                            hostname: p.hostname,
                            address: p.address,
                            port: p.port,
                        })
                        .collect(),
                    grants: st
                        .grants
                        .into_iter()
                        .map(|g| FleetGrantSummary {
                            id: g.id,
                            name: g.name,
                            scope: g.scope,
                        })
                        .collect(),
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
    path = "/fleet/grant",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = FleetGrantRequest,
    responses((status = 200, body = FleetGrantCreatedResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_fleet_grant(
    _auth: AuthedWrite,
    State(state): State<DomainState<FleetDomain>>,
    Json(req): Json<FleetGrantRequest>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let (id, token) = domain.create_grant(&req.name, req.scope)?;
            // best-effort: grant is already atomically persisted; audit failure must not lose the returned one-time token.
            let _ = audit.append("admin", "fleet_grant", true, None);
            Ok(FleetGrantCreatedResponse {
                data: FleetGrantCreatedData {
                    id,
                    name: req.name.trim().to_owned(),
                    scope: req.scope,
                    token,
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
    path = "/fleet/register",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = FleetRegisterRequest,
    responses((status = 200, body = FleetRegisterResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_fleet_register(
    _auth: AuthedWrite,
    State(state): State<DomainState<FleetDomain>>,
    Json(req): Json<FleetRegisterRequest>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let id = domain.register_peer(
                &req.name,
                &req.hostname,
                &req.address,
                req.port,
                &req.token,
            )?;
            // best-effort: peer registration succeeded; audit log is append-only telemetry.
            let _ = audit.append("admin", "fleet_register", true, None);
            Ok(FleetRegisterResponse {
                data: FleetRegisterData {
                    id,
                    registered: true,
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
    path = "/fleet/remove",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = FleetRemoveRequest,
    responses((status = 200, body = FleetRemoveResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_fleet_remove(
    _auth: AuthedWrite,
    State(state): State<DomainState<FleetDomain>>,
    Json(req): Json<FleetRemoveRequest>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let audit = state.http.audit.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            domain.remove(req.id, req.grant)?;
            // best-effort: fleet entry already atomically removed.
            let _ = audit.append("admin", "fleet_remove", true, None);
            Ok(FleetRemoveResponse {
                data: FleetRemoveData {
                    id: req.id,
                    removed: true,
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
    path = "/fleet/peers/{id}/probe",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    params(("id" = Uuid, Path, description = "Registered fleet peer UUID")),
    responses((status = 200, body = FleetProbeResponse), (status = 404, body = ApiErrorResponse))
)]
async fn handle_fleet_probe(
    _auth: AuthedWrite,
    State(state): State<DomainState<FleetDomain>>,
    Path(id): Path<Uuid>,
) -> Response {
    let domain = Arc::clone(&state.domain);
    let res = state
        .http
        .blocking
        .run(move || {
            let started = Instant::now();
            match nodectl_contracts::ports::FleetForwardPort::forward(
                domain.as_ref(),
                id,
                "GET",
                "/overview",
                None,
            ) {
                Ok((status, body)) => {
                    let remote_version = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v["version"].as_str().map(str::to_owned));
                    Ok(FleetProbeResponse {
                        data: FleetProbeData {
                            id,
                            reachable: (200..300).contains(&status),
                            status,
                            latency_ms: started.elapsed().as_millis() as u64,
                            remote_version,
                            error_code: None,
                        },
                    })
                }
                Err(err) => Ok(FleetProbeResponse {
                    data: FleetProbeData {
                        id,
                        reachable: false,
                        status: err.status.http_status(),
                        latency_ms: started.elapsed().as_millis() as u64,
                        remote_version: None,
                        error_code: Some(err.code.as_str().to_owned()),
                    },
                }),
            }
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/fleet/copy-preview",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = FleetCopyPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_fleet_copy_preview(
    _auth: AuthedWrite,
    State(state): State<DomainState<FleetDomain>>,
    Json(req): Json<FleetCopyPreviewRequest>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let revision = store.fingerprint().unwrap_or_default();
            let diff = req
                .resources
                .iter()
                .map(|r| format!("copy {}:{}", r.kind, r.id))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(ConfigPreviewResponse {
                plan: req.request.simple().to_string(),
                revision,
                changes: Vec::new(),
                diff,
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/peer/overview",
    tag = "operations",
    security(("peer" = [])),
    responses((status = 200, body = PeerOverviewResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_peer_overview(
    peer: PeerAuthed,
    State(state): State<DomainState<FleetDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let scope = peer.scope;
    let res = state
        .http
        .blocking
        .run(move || {
            let domain = store.load_raw_inputs().ok().map(|(c, _)| c.node.domain);
            let current_release = store.pointer_raw("current").ok().flatten();
            Ok(PeerOverviewResponse {
                version: env!("CARGO_PKG_VERSION").into(),
                domain,
                current_release,
                scope,
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    get,
    path = "/peer/catalogue/copy-source",
    tag = "operations",
    security(("peer" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_peer_copy_source(
    _peer: PeerAuthed,
    State(state): State<DomainState<FleetDomain>>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let cat = store
                .load_raw_inputs()
                .ok()
                .and_then(|(c, _)| c.management)
                .unwrap_or_default();
            Ok(GenericPayloadResponse {
                data: serde_json::to_value(cat).unwrap_or_else(|_| json!({})),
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
    path = "/peer/operations",
    tag = "operations",
    security(("peer" = [])),
    request_body = OperationsRequest,
    responses((status = 200, body = GenericPayloadResponse), (status = 403, body = ApiErrorResponse))
)]
async fn handle_peer_operations(
    peer: PeerAuthed,
    State(state): State<DomainState<FleetDomain>>,
    Json(req): Json<OperationsRequest>,
) -> Response {
    if let Err(err) = peer.require_manage() {
        return error_response(err);
    }
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || match req.operation.as_str() {
            "restart" | "start" | "stop" | "reload" => {
                let service = req.service.as_deref().unwrap_or("xray");
                if !http.managed_units.is_managed(service) {
                    return Err(DomainError::validation(format!(
                        "service `{service}` is not managed on this node"
                    )));
                }
                let Some(sd) = &http.systemd else {
                    return Err(DomainError::new(
                        ErrorCode::DependencyMissing,
                        "systemd port unavailable",
                    ));
                };
                match req.operation.as_str() {
                    "start" => sd.start(service)?,
                    "stop" => sd.stop(service)?,
                    "reload" => sd.reload(service)?,
                    _ => sd.restart(service)?,
                }
                Ok(GenericPayloadResponse {
                    data: json!({ "service": service, "operation": req.operation, "ok": true }),
                })
            }
            "status" => Ok(GenericPayloadResponse {
                data: json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "current_release": http.store.pointer_raw("current").ok().flatten(),
                }),
            }),
            other => Err(DomainError::validation(format!(
                "unsupported peer operation `{other}`"
            ))),
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        handle_fleet_get,
        handle_fleet_grant,
        handle_fleet_register,
        handle_fleet_remove,
        handle_fleet_probe,
        handle_fleet_copy_preview,
        handle_peer_overview,
        handle_peer_copy_source,
        handle_peer_operations,
    ),
    components(schemas(
        FleetLocalNode,
        FleetGrantSummary,
        FleetPeerSummary,
        FleetData,
        FleetResponse,
        FleetGrantRequest,
        FleetGrantCreatedData,
        FleetGrantCreatedResponse,
        FleetRegisterRequest,
        FleetRegisterData,
        FleetRegisterResponse,
        FleetRemoveRequest,
        FleetRemoveData,
        FleetRemoveResponse,
        FleetProbeData,
        FleetProbeResponse,
        PeerOverviewResponse,
        FleetCopyPreviewRequest,
        ConfigPreviewResponse,
        GenericPayloadResponse,
        OperationsRequest,
    ))
)]
pub struct FleetApiDoc;

pub struct FleetHttpContributor {
    domain: Arc<FleetDomain>,
}

impl FleetHttpContributor {
    pub fn new(domain: Arc<FleetDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for FleetHttpContributor {
    fn id(&self) -> &'static str {
        "dom.fleet"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/fleet", get(handle_fleet_get))
            .route("/fleet/grant", post(handle_fleet_grant))
            .route("/fleet/register", post(handle_fleet_register))
            .route("/fleet/remove", post(handle_fleet_remove))
            .route("/fleet/peers/{id}/probe", post(handle_fleet_probe))
            .route("/fleet/copy-preview", post(handle_fleet_copy_preview))
            .with_state(state)
    }

    fn mount_peer(&self, http: Arc<HttpRuntime>) -> Option<Router> {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Some(
            Router::new()
                .route("/overview", get(handle_peer_overview))
                .route("/catalogue/copy-source", get(handle_peer_copy_source))
                .route("/operations", post(handle_peer_operations))
                .with_state(state),
        )
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        FleetApiDoc::openapi()
    }
}
