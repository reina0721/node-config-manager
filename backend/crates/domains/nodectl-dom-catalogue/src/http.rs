use crate::{
    CatalogueDomain,
    dto::{CataloguePreviewRequest, ClientExportData, ClientExportResponse},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    response::Response,
    routing::{get, post},
};
use nodectl_contracts::{
    api_dto::{
        ApiErrorResponse, ConfigPreviewResponse, FleetCopyPreviewRequest, GenericPayloadResponse,
    },
    evaluate_mutation,
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, StagedPlan,
    error_response, json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::{
    json_to_yaml, mihomo_proxies_yaml, mihomo_weighted_yaml, render_profiles, render_qr_svg,
};
use serde_json::json;
use std::sync::Arc;
use utoipa::OpenApi;
use uuid::Uuid;

#[utoipa::path(
    post,
    path = "/catalogue/preview",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    request_body = CataloguePreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_catalogue_preview(
    auth: AuthedWrite,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<CataloguePreviewRequest>,
) -> Response {
    let unlocked = auth.verify_step_up(&state.http, None).unwrap_or(false);
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let (old_cfg, mut secrets) = http.store.load_raw_inputs()?;
            let mut next_cfg = old_cfg.clone();
            req.edit.apply(&mut next_cfg, &mut secrets)?;
            let policy = old_cfg.effective_policy();
            let changes = evaluate_mutation(&old_cfg, &next_cfg, &policy, unlocked)?;
            nodectl_contracts::config::validate_preview(&next_cfg, &secrets)?;
            let revision = http.store.fingerprint().unwrap_or_default();
            let diff = changes
                .iter()
                .map(|c| format!("{}: {} -> {}", c.field, c.before, c.after))
                .collect::<Vec<_>>()
                .join("\n");
            let plan_id = Uuid::new_v4().simple().to_string();
            http.plans
                .lock()
                .map_err(|_| DomainError::new(ErrorCode::Internal, "plans lock poisoned"))?
                .insert(StagedPlan {
                    id: plan_id.clone(),
                    created: 0,
                    revision: revision.clone(),
                    config: next_cfg,
                    secrets,
                    changes: changes.clone(),
                    checked_release: None,
                });
            Ok(ConfigPreviewResponse {
                plan: plan_id,
                revision,
                changes,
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
    path = "/catalogue/copy-source",
    tag = "operations",
    security(("session" = [])),
    responses((status = 200, body = GenericPayloadResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_catalogue_copy_source(
    _auth: AuthedRead,
    State(state): State<DomainState<CatalogueDomain>>,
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
    path = "/catalogue/copy-preview",
    tag = "operations",
    security(("session" = []), ("csrf" = [])),
    request_body = FleetCopyPreviewRequest,
    responses((status = 200, body = ConfigPreviewResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_catalogue_copy_preview(
    _auth: AuthedWrite,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<FleetCopyPreviewRequest>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let revision = store.fingerprint().unwrap_or_default();
            let cfg = store.load_raw_inputs().ok().map(|(c, _)| c);
            let group_ids: Vec<Uuid> = req
                .resources
                .iter()
                .filter(|r| r.kind == "group")
                .map(|r| r.id)
                .collect();
            let closure = cfg
                .as_ref()
                .map(|c| CatalogueDomain::copy_closure(c, &group_ids))
                .unwrap_or_default();
            let mut lines: Vec<String> = req
                .resources
                .iter()
                .map(|r| format!("copy {}:{}", r.kind, r.id))
                .collect();
            for ib_id in closure {
                lines.push(format!("closure inbound:{ib_id}"));
            }
            Ok(ConfigPreviewResponse {
                plan: req.request.simple().to_string(),
                revision,
                changes: Vec::new(),
                diff: lines.join("\n"),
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
    path = "/clients/{format}",
    tag = "access",
    security(("session" = [])),
    params(("format" = String, Path, description = "xray | mihomo | mihomo-weighted")),
    responses((status = 200, body = GenericPayloadResponse), (status = 400, body = ApiErrorResponse))
)]
async fn handle_clients_export(
    _auth: AuthedRead,
    State(state): State<DomainState<CatalogueDomain>>,
    Path(format): Path<String>,
) -> Response {
    let store = state.http.store.clone();
    let res = state
        .http
        .blocking
        .run(move || {
            let validated = store.load_validated_inputs()?;
            let c = validated.config();
            let s = validated.secrets();
            let sub_url = format!("https://{}/nodes/", c.node.domain);
            let qr_svg = render_qr_svg(&sub_url).ok();
            let data = match format.as_str() {
                "xray" => {
                    let mut val = render_profiles(c, s)?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("format".into(), json!("xray"));
                        obj.insert("filename".into(), json!("nodectl-xray.json"));
                        if let Some(qr) = qr_svg {
                            obj.insert("qr_svg".into(), json!(qr));
                        }
                    }
                    val
                }
                "mihomo" => {
                    let bytes = mihomo_proxies_yaml(c, s)?;
                    let mut val: serde_json::Value =
                        serde_json::from_slice(&bytes).map_err(|e| {
                            DomainError::new(ErrorCode::Internal, "decode mihomo YAML")
                                .with_source(e)
                        })?;
                    let yaml = json_to_yaml(&val);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("yaml".into(), json!(yaml));
                        obj.insert("format".into(), json!("mihomo"));
                        obj.insert("filename".into(), json!("nodectl-mihomo.yaml"));
                        if let Some(qr) = qr_svg {
                            obj.insert("qr_svg".into(), json!(qr));
                        }
                    }
                    val
                }
                "mihomo-weighted" => {
                    let bytes = mihomo_weighted_yaml(c, s, None)?;
                    let mut val: serde_json::Value =
                        serde_json::from_slice(&bytes).map_err(|e| {
                            DomainError::new(ErrorCode::Internal, "decode mihomo weighted YAML")
                                .with_source(e)
                        })?;
                    let yaml = json_to_yaml(&val);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("yaml".into(), json!(yaml));
                        obj.insert("format".into(), json!("mihomo-weighted"));
                        obj.insert("filename".into(), json!("nodectl-mihomo-weighted.yaml"));
                        if let Some(qr) = qr_svg {
                            obj.insert("qr_svg".into(), json!(qr));
                        }
                    }
                    val
                }
                other => {
                    return Err(DomainError::validation(format!(
                        "unsupported client export format `{other}`"
                    )));
                }
            };
            Ok(GenericPayloadResponse { data })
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
        handle_catalogue_preview,
        handle_catalogue_copy_source,
        handle_catalogue_copy_preview,
        handle_clients_export,
    ),
    components(schemas(
        CataloguePreviewRequest,
        ClientExportData,
        ClientExportResponse,
        ConfigPreviewResponse,
        FleetCopyPreviewRequest,
        GenericPayloadResponse,
    ))
)]
pub struct CatalogueApiDoc;

pub struct CatalogueHttpContributor {
    domain: Arc<CatalogueDomain>,
}

impl CatalogueHttpContributor {
    pub fn new(domain: Arc<CatalogueDomain>) -> Self {
        Self { domain }
    }
}

impl DomainHttpContributor for CatalogueHttpContributor {
    fn id(&self) -> &'static str {
        "dom.catalogue"
    }

    fn mount_admin(&self, http: Arc<HttpRuntime>) -> Router {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Router::new()
            .route("/catalogue/preview", post(handle_catalogue_preview))
            .route("/catalogue/copy-source", get(handle_catalogue_copy_source))
            .route(
                "/catalogue/copy-preview",
                post(handle_catalogue_copy_preview),
            )
            .route("/clients/{format}", get(handle_clients_export))
            .with_state(state)
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        CatalogueApiDoc::openapi()
    }
}
