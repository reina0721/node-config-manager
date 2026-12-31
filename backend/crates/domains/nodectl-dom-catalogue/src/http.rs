use crate::{
    CatalogueDomain,
    dto::{
        BuiltinInboundView, BuiltinOutboundView, CatalogueAppliedResource,
        CatalogueCapabilitiesResponse, CatalogueCommitRequest, CatalogueCommitResponse,
        CatalogueOverviewResponse, CataloguePreviewRequest, ClientExportData, ClientExportResponse,
        InboundStackCapability, KeygenKind, KeygenRequest, KeygenResponse, SeedDefaultHostsRequest,
        SeedDefaultHostsResponse, ShareLinkItem, ShareLinksRequest, ShareLinksResponse,
        SwrrSlotShare,
    },
};
use axum::{
    Json, Router,
    extract::{Path, State},
    response::Response,
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use nodectl_contracts::{
    Config, FieldDiff, JobStepStatus, Secrets, ValidatedConfig,
    api_dto::{
        ApiErrorResponse, ConfigPreviewResponse, FleetCopyPreviewRequest, GenericPayloadResponse,
    },
    catalogue::{
        ALLOWED_ALPNS, ALLOWED_FINGERPRINTS, BuiltinInboundKind, BuiltinInboundPatch,
        BuiltinWeightsPatch, Catalogue, Host, HostSecurity, InboundSecretPatch, Protocol,
        ProtocolCapabilityEntry, REALITY_FINGERPRINTS, SubSortMode, Transport,
        adapt_legacy_v1_to_catalogue, protocol_capability_matrix, seed_default_hosts,
    },
    evaluate_mutation,
};
use nodectl_http::{
    AuthedRead, AuthedWrite, DomainHttpContributor, DomainState, HttpRuntime, PeerAuthed,
    StagedPlan, error_response, json_ok,
};
use nodectl_kernel::{DomainError, ErrorCode};
use nodectl_render::{
    ShareClientIdentity, compile_host_share_links, compute_swrr_shares, json_to_yaml,
    mihomo_proxies_doc, mihomo_weighted_doc, render_profiles, render_qr_svg,
    share_uri::synthesize_direct_host, target_supports_device_scoped_share,
    target_supports_share_uri,
};
use nodectl_tx::{
    ApplyHooks, ImpactAction, ReferenceClient, Transaction, collect_release_artifacts,
    compute_artifact_impact_plan,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};
use utoipa::OpenApi;
use uuid::Uuid;

const MAX_QR_LINKS: usize = 64;
const MAX_COMMIT_EDITS: usize = 128;

/// RAII guard guaranteeing a started job in `JobRunner` is always finalized on drop.
struct JobSlotGuard {
    http: Arc<HttpRuntime>,
    job_id: String,
    audit_action: &'static str,
    disarmed: bool,
}

impl JobSlotGuard {
    fn new(http: Arc<HttpRuntime>, job_id: String, audit_action: &'static str) -> Self {
        Self {
            http,
            job_id,
            audit_action,
            disarmed: false,
        }
    }

    fn finish(mut self, outcome: Result<serde_json::Value, DomainError>) {
        let ok = outcome.is_ok();
        if let Ok(mut jobs) = self.http.jobs.lock() {
            // best-effort: persist terminal job outcome for polling UI.
            let _ = jobs.finish(&self.job_id, outcome);
        }
        // best-effort: append-only audit trail after background job completion.
        let _ = self.http.audit.append("admin", self.audit_action, ok, None);
        self.disarmed = true;
    }
}

impl Drop for JobSlotGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(mut jobs) = self.http.jobs.lock() {
            // best-effort: release busy slot when spawn_background fails or task panics.
            let _ = jobs.finish(
                &self.job_id,
                Err(DomainError::new(
                    ErrorCode::Internal,
                    "background job terminated before completion",
                )),
            );
        }
        // best-effort: record abnormal job termination in audit trail.
        let _ = self
            .http
            .audit
            .append("admin", self.audit_action, false, None);
    }
}

fn default_reference_client() -> ReferenceClient {
    ReferenceClient {
        binary: PathBuf::from("nodectl"),
        sha256: "0".repeat(64),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        probe_url: "local".into(),
    }
}

fn build_apply_hooks(http: &HttpRuntime, cfg: &Config) -> ApplyHooks {
    let shared_nginx_conf = cfg.shared_console.then(|| {
        let static_root = http.static_dir.clone().unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}/current",
                nodectl_http::DEFAULT_ADMIN_STATIC_ROOT
            ))
        });
        let hashes = nodectl_http::compute_static_dir_csp_hashes(&static_root);
        nodectl_http::render_shared_nginx_conf(
            &cfg.node.domain,
            &static_root.display().to_string(),
            &hashes,
        )
    });
    ApplyHooks {
        lifecycle: http.lifecycle_contributors.clone(),
        health: http.health_contributors.clone(),
        adapters: http.runtime_adapters.clone(),
        provisioner: http.provisioner.clone(),
        systemd: http.systemd.clone(),
        shared_nginx_conf,
        execute_host_units: cfg!(target_os = "linux") && !http.development,
    }
}

fn format_impact_action(action: &ImpactAction) -> String {
    match action {
        ImpactAction::NoOp => "noop".to_owned(),
        ImpactAction::SymlinkFlip => "symlink_flip".to_owned(),
        ImpactAction::Reload(unit) => format!("reload:{unit}"),
        ImpactAction::Restart(unit) => format!("restart:{unit}"),
        ImpactAction::StopAndRemoveOrphan(unit) => format!("stop_orphan:{unit}"),
    }
}

struct PreparedCatalogueCommit {
    expected_rev: String,
    validated: ValidatedConfig,
    changes: Vec<FieldDiff>,
    diff: String,
    impact_actions: Vec<String>,
}

fn prepare_catalogue_commit(
    http: &HttpRuntime,
    old_cfg: &Config,
    next_cfg: Config,
    next_secrets: Secrets,
    expected_rev: String,
    unlocked: bool,
) -> Result<PreparedCatalogueCommit, DomainError> {
    let policy = old_cfg.effective_policy();
    let changes = evaluate_mutation(old_cfg, &next_cfg, &policy, unlocked)?;
    let validated = ValidatedConfig::try_new(next_cfg, next_secrets)?;
    let next_files = nodectl_render::render_files(
        &validated,
        &http.render_contributors,
        nodectl_render::TEMPLATE_VERSION,
    )?;
    let prev_files = http
        .store
        .pointer_raw("current")?
        .and_then(|pid| http.store.release_path(&pid).ok())
        .and_then(|dir| collect_release_artifacts(&dir).ok());
    let impact = compute_artifact_impact_plan(prev_files.as_ref(), &next_files, None, None)?;
    let impact_actions = impact.actions.iter().map(format_impact_action).collect();
    let diff = changes
        .iter()
        .map(|c| format!("{}: {} -> {}", c.field, c.before, c.after))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(PreparedCatalogueCommit {
        expected_rev,
        validated,
        changes,
        diff,
        impact_actions,
    })
}

fn spawn_catalogue_commit_job(
    http: Arc<HttpRuntime>,
    prepared: PreparedCatalogueCommit,
) -> Result<String, DomainError> {
    let job = {
        let mut jobs = http
            .jobs
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::Internal, "jobs lock poisoned"))?;
        jobs.start_with_steps(
            "catalogue_commit",
            &[
                "lock_verify",
                "backup_render",
                "transaction_apply",
                "commit",
            ],
        )?
    };
    let job_id = job.id.clone();
    let http_bg = Arc::clone(&http);
    let jid_bg = job_id.clone();
    let job_guard = JobSlotGuard::new(Arc::clone(&http), job_id.clone(), "catalogue_commit");

    http.blocking.spawn_background(move || {
        let _guard = job_guard;
        let mark_step = |step: &str, status: JobStepStatus, detail: Option<String>| {
            if let Ok(mut jobs) = http_bg.jobs.lock() {
                // best-effort: progress telemetry update for polling UI.
                let _ = jobs.update_step(&jid_bg, step, status, detail);
            }
        };

        let outcome: Result<serde_json::Value, DomainError> = (|| {
            mark_step("lock_verify", JobStepStatus::Running, None);
            let _store_lock = http_bg.store.lock()?;
            let current_rev = http_bg.store.fingerprint()?;
            if !prepared.expected_rev.is_empty() && current_rev != prepared.expected_rev {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "catalogue changed since overview was loaded; refresh and retry",
                ));
            }
            mark_step("lock_verify", JobStepStatus::Done, None);

            mark_step("backup_render", JobStepStatus::Running, None);
            let fresh_files = nodectl_render::render_files(
                &prepared.validated,
                &http_bg.render_contributors,
                nodectl_render::TEMPLATE_VERSION,
            )?;
            let rel_id = http_bg.store.commit_rendered_release(
                &prepared.validated,
                nodectl_render::TEMPLATE_VERSION,
                env!("CARGO_PKG_VERSION"),
                fresh_files,
            )?;
            mark_step("backup_render", JobStepStatus::Done, Some(rel_id.clone()));

            mark_step("transaction_apply", JobStepStatus::Running, None);
            let prev_id = http_bg.store.pointer_raw("current").ok().flatten();
            let hooks = build_apply_hooks(&http_bg, prepared.validated.config());
            let checked = Transaction::prepare(rel_id, prev_id, prepared.validated)
                .preflight_and_check_with_adapters(
                    &http_bg.store,
                    default_reference_client(),
                    &hooks.lifecycle,
                    &hooks.adapters,
                    hooks.provisioner.as_deref(),
                )?;
            let applied = checked.apply_full(&http_bg.store, None, &hooks, "catalogue_commit")?;
            mark_step("transaction_apply", JobStepStatus::Done, None);

            mark_step("commit", JobStepStatus::Running, None);
            let committed = applied.commit(&http_bg.store)?;
            mark_step("commit", JobStepStatus::Done, None);

            Ok(json!({
                "release": committed.release_id(),
                "backup_id": committed.backup_id(),
                "activated_units": committed.activated_units(),
                "impact_actions": prepared.impact_actions,
            }))
        })();

        if let Err(ref err) = outcome {
            mark_step(
                "transaction_apply",
                JobStepStatus::Failed,
                Some(err.detail.clone()),
            );
        }
        _guard.finish(outcome);
    })?;

    Ok(job_id)
}

fn build_overview(http: &HttpRuntime) -> Result<CatalogueOverviewResponse, DomainError> {
    let (cfg, secrets) = http.store.load_raw_inputs()?;
    let revision = http.store.fingerprint()?;

    let catalogue = adapt_legacy_v1_to_catalogue(&cfg);
    let builtin_inbounds = Vec::new();
    let implicit_hosts = Vec::new();
    let using_implicit_hosts = false;
    let configured_upstream_credentials: Vec<Uuid> = secrets.upstreams.keys().copied().collect();

    let active_xray_outbounds: BTreeSet<String> =
        ValidatedConfig::try_new(cfg.clone(), secrets.clone())
            .ok()
            .and_then(|validated| {
                nodectl_render::render_xray(
                    &validated,
                    &http.render_contributors,
                    nodectl_render::TEMPLATE_VERSION,
                )
                .ok()
            })
            .and_then(|xray| {
                xray.get("outbounds").and_then(|v| v.as_array()).map(|arr| {
                    arr.iter()
                        .filter_map(|o| o.get("tag").and_then(|t| t.as_str()).map(str::to_owned))
                        .collect()
                })
            })
            .unwrap_or_else(|| {
                let mut fallback = BTreeSet::from(["direct".to_owned(), "block".to_owned()]);
                if cfg.routes_cn() {
                    fallback.insert("cn-warp".to_owned());
                }
                fallback
            });

    let warp_active_in_xray = active_xray_outbounds.contains("warp");
    let builtin_outbounds = vec![
        BuiltinOutboundView {
            tag: "direct".to_owned(),
            kind: "freedom".to_owned(),
            enabled: active_xray_outbounds.contains("direct"),
            detail: "Direct host egress".to_owned(),
        },
        BuiltinOutboundView {
            tag: "block".to_owned(),
            kind: "blackhole".to_owned(),
            enabled: active_xray_outbounds.contains("block"),
            detail: "Drop matched traffic".to_owned(),
        },
        BuiltinOutboundView {
            tag: "warp".to_owned(),
            kind: "warp".to_owned(),
            enabled: warp_active_in_xray,
            detail: if cfg.warp.enabled && !warp_active_in_xray {
                format!("{} (host daemon only)", cfg.warp.config_file)
            } else {
                cfg.warp.config_file.clone()
            },
        },
        BuiltinOutboundView {
            tag: "cn-warp".to_owned(),
            kind: "cn-warp".to_owned(),
            enabled: active_xray_outbounds.contains("cn-warp"),
            detail: cfg
                .cn_warp
                .as_ref()
                .map(|c| c.config_file.clone())
                .unwrap_or_default(),
        },
    ];

    let swrr_schedule = compute_swrr_shares(&cfg, &secrets)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, slots, period, share_bps)| SwrrSlotShare {
            name,
            slots,
            period,
            share_bps,
        })
        .collect();

    let vless_encrypted = cfg.encrypted();
    let http3_enabled = cfg.tls.http3;

    Ok(CatalogueOverviewResponse {
        revision,
        domain: cfg.node.domain,
        reality_domain: cfg.node.reality_domain,
        ipv4: cfg.node.ipv4,
        ipv6: cfg.node.ipv6,
        http3_enabled,
        vless_encrypted,
        using_implicit_hosts,
        builtin_inbounds,
        implicit_hosts,
        catalogue,
        configured_upstream_credentials,
        builtin_outbounds,
        swrr_schedule,
    })
}

fn build_capabilities() -> CatalogueCapabilitiesResponse {
    let lock = nodectl_kernel::versions_lock();
    let sing_box = lock.version("sing-box").unwrap_or("1.14.12");
    let xray_masque = lock.version("xray-masque").unwrap_or("26.10.21");
    let amneziawg = lock.version("xray-amneziawg").unwrap_or("3.1.20260828");
    let mtg = lock.version("mtg-multi").unwrap_or("1.16.1");

    let combinations = Protocol::MANAGED
        .into_iter()
        .flat_map(|protocol| {
            protocol
                .stacks()
                .into_iter()
                .map(move |stack| InboundStackCapability {
                    protocol,
                    transport: stack.transport,
                    security: stack.security,
                    listener: stack.listener,
                    runtime: match protocol {
                        Protocol::Tuic => format!("sing-box@{sing_box}"),
                        Protocol::Masque => format!("xray-masque@{xray_masque}"),
                        Protocol::Amneziawg => format!("amneziawg-go@{amneziawg}"),
                        Protocol::Mtproto => format!("mtg-multi@{mtg}"),
                        _ => "xray".to_owned(),
                    },
                    formats: match stack.transport {
                        Transport::Tuic => vec!["mihomo".into(), "sing-box".into()],
                        Transport::Wireguard => vec!["xray".into(), "wireguard".into()],
                        Transport::Hysteria => {
                            vec!["xray".into(), "mihomo".into(), "hysteria2".into()]
                        }
                        Transport::Mkcp | Transport::Masque => vec!["xray".into()],
                        Transport::Tunnel | Transport::Tun => Vec::new(),
                        Transport::Amneziawg => vec!["mihomo".into(), "amneziawg".into()],
                        Transport::Mtproto => vec!["telegram".into()],
                        _ => vec!["xray".into(), "mihomo".into()],
                    },
                    allowed_host_securities: HostSecurity::allowed_for_protocol_stack(
                        protocol, stack,
                    ),
                    supports_share_uri: matches!(
                        protocol,
                        Protocol::Vless
                            | Protocol::Vmess
                            | Protocol::Trojan
                            | Protocol::Shadowsocks
                            | Protocol::Shadowsocks2022
                            | Protocol::Hysteria2
                    ),
                })
        })
        .collect();

    CatalogueCapabilitiesResponse {
        combinations,
        protocols: protocol_capability_matrix(),
        fingerprints: ALLOWED_FINGERPRINTS.iter().map(|&s| s.to_owned()).collect(),
        reality_fingerprints: REALITY_FINGERPRINTS.iter().map(|&s| s.to_owned()).collect(),
        alpns: ALLOWED_ALPNS.iter().map(|&s| s.to_owned()).collect(),
        uri_schemes: vec![
            "vless".into(),
            "vmess".into(),
            "trojan".into(),
            "ss".into(),
            "hy2".into(),
        ],
    }
}

async fn exec_overview(state: DomainState<CatalogueDomain>) -> Response {
    let http = Arc::clone(&state.http);
    let res = state.http.blocking.run(move || build_overview(&http)).await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

async fn exec_seed_defaults(
    state: DomainState<CatalogueDomain>,
    req: SeedDefaultHostsRequest,
    unlocked: bool,
) -> Response {
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let expected_rev = http.store.fingerprint()?;
            let (old_cfg, old_secrets) = http.store.load_raw_inputs()?;
            if let Some(base) = &req.base_revision
                && base != &expected_rev
            {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "catalogue changed since overview was loaded; refresh and retry",
                ));
            }
            let mut next_cfg = old_cfg.clone();
            let outcome = seed_default_hosts(&mut next_cfg, req.overwrite);
            let hosts = next_cfg
                .management
                .as_ref()
                .map(|m| m.hosts.clone())
                .unwrap_or_default();

            if !req.commit || (outcome.already_seeded && !req.overwrite) {
                return Ok(SeedDefaultHostsResponse {
                    already_seeded: outcome.already_seeded,
                    created_ids: outcome.created_ids,
                    updated_ids: outcome.updated_ids,
                    skipped_ids: outcome.skipped_ids,
                    hosts,
                    job: None,
                    revision: expected_rev,
                });
            }

            let prepared = prepare_catalogue_commit(
                &http,
                &old_cfg,
                next_cfg,
                old_secrets,
                expected_rev.clone(),
                unlocked,
            )?;
            let job_id = spawn_catalogue_commit_job(Arc::clone(&http), prepared)?;
            Ok(SeedDefaultHostsResponse {
                already_seeded: outcome.already_seeded,
                created_ids: outcome.created_ids,
                updated_ids: outcome.updated_ids,
                skipped_ids: outcome.skipped_ids,
                hosts,
                job: Some(job_id),
                revision: expected_rev,
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

fn build_share_links(
    cfg: &Config,
    secrets: &Secrets,
    domain: &CatalogueDomain,
    req: &ShareLinksRequest,
) -> Result<ShareLinksResponse, DomainError> {
    let (identity, client_label, account_scope_src) = match req.device_id {
        None => (
            ShareClientIdentity::NodeDefault,
            "node-default".to_owned(),
            None,
        ),
        Some(dev_id) => {
            let Some(lookup) = &domain.clients else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "proxy-access module is not enabled in this build",
                ));
            };
            if let Some(client) = lookup.get_client(dev_id)? {
                if !client.active {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "proxy-access device or account is revoked",
                    ));
                }
                let label = format!("{}/{}", client.username, client.label);
                (
                    ShareClientIdentity::Device {
                        device_id: client.device_id.to_string(),
                        label: client.label,
                        transit_uuid: client.transit_uuid.to_string(),
                    },
                    label,
                    None,
                )
            } else if let Some(acct) = lookup.get_account_client(dev_id)? {
                if !acct.active || !acct.enabled {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "proxy-access account is disabled, expired, or over quota",
                    ));
                }
                let label = acct.name.clone();
                let scope = (!acct.inbounds.is_empty() || !acct.groups.is_empty())
                    .then_some((acct.inbounds.clone(), acct.groups.clone()));
                (
                    ShareClientIdentity::SubscriptionClient {
                        account_id: acct.account_id.to_string(),
                        name: acct.name,
                        uuid: acct.uuid.to_string(),
                        password: acct.password,
                        flow: acct.flow,
                    },
                    label,
                    scope,
                )
            } else {
                return Err(DomainError::new(
                    ErrorCode::NotFound,
                    "proxy-access device or account not found",
                ));
            }
        }
    };

    let explicit_host_filter: BTreeSet<Uuid> = req.host_ids.iter().copied().collect();
    let inbound_filter: BTreeSet<String> = req
        .inbounds
        .iter()
        .flat_map(|raw| {
            let mut keys = vec![raw.clone()];
            if let Some(t) = Catalogue::resolve_inbound_target(cfg, raw)
                && t.id != *raw
            {
                keys.push(t.id);
            }
            keys
        })
        .collect();

    let cat = adapt_legacy_v1_to_catalogue(cfg);

    let account_filter: Option<(BTreeSet<Uuid>, BTreeSet<String>)> =
        account_scope_src.map(|(inbounds, groups)| {
            let mut g_hosts = BTreeSet::new();
            let mut g_inbounds: BTreeSet<String> = inbounds.iter().map(Uuid::to_string).collect();
            for gid in &groups {
                if let Some(group) = cat.groups.get(gid)
                    && group.enabled
                {
                    g_hosts.extend(group.hosts.iter().copied());
                    g_inbounds.extend(group.inbounds.iter().map(Uuid::to_string));
                }
            }
            (g_hosts, g_inbounds)
        });

    let group_filter: Option<(BTreeSet<Uuid>, BTreeSet<String>)> = match req.group_id {
        None => None,
        Some(gid) => {
            let group = cat.groups.get(&gid).ok_or_else(|| {
                DomainError::new(ErrorCode::NotFound, "catalogue group not found")
            })?;
            let ib_strs = group.inbounds.iter().map(Uuid::to_string).collect();
            Some((group.hosts.clone(), ib_strs))
        }
    };

    let mut attached_inbounds: BTreeSet<String> = BTreeSet::new();
    for h in cat.hosts.values() {
        if let Some(t) = Catalogue::resolve_inbound_target(cfg, &h.inbound) {
            attached_inbounds.insert(t.id);
        } else {
            attached_inbounds.insert(h.inbound.clone());
        }
    }

    let mut list: Vec<(Uuid, &Host)> = cat
        .hosts
        .iter()
        .filter(|(id, h)| (h.enabled && !h.hidden) || explicit_host_filter.contains(id))
        .map(|(id, h)| (*id, h))
        .collect();
    match cat.sub_sort_mode {
        SubSortMode::HostOrder => list.sort_by_key(|(id, h)| (h.order, *id)),
        SubSortMode::InboundGrouped => {
            list.sort_by_key(|(id, h)| (h.inbound.as_str(), h.order, *id));
        }
    }
    let mut raw_hosts: Vec<(Option<Uuid>, Host)> = list
        .into_iter()
        .map(|(id, h)| (Some(id), h.clone()))
        .collect();

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    // Synthesize Direct Host fallback for enabled inbounds with zero attached Host records
    // so standalone inbounds always produce share links and QR codes.
    if explicit_host_filter.is_empty() {
        for (ib_id, ib) in &cat.inbounds {
            if !ib.is_effective_enabled(now_unix) {
                continue;
            }
            let id_str = ib_id.to_string();
            if attached_inbounds.contains(&id_str) {
                continue;
            }
            if let Some(target) = Catalogue::resolve_inbound_target(cfg, &id_str)
                && target.is_effective_enabled(now_unix)
                && let Some(direct) = synthesize_direct_host(cfg, &target)
            {
                raw_hosts.push((None, direct));
            }
        }
    }

    let device_scoped = matches!(identity, ShareClientIdentity::Device { .. });
    let selected_hosts: Vec<(Option<Uuid>, Host)> = raw_hosts
        .into_iter()
        .filter(|(hid, h)| {
            if !explicit_host_filter.is_empty()
                && !hid.is_some_and(|id| explicit_host_filter.contains(&id))
            {
                return false;
            }
            let Some(target) = Catalogue::resolve_inbound_target(cfg, &h.inbound) else {
                return false;
            };
            if !inbound_filter.is_empty()
                && !inbound_filter.contains(&h.inbound)
                && !inbound_filter.contains(&target.id)
            {
                return false;
            }
            if let Some((a_hosts, a_inbounds)) = &account_filter {
                let in_hosts = hid.is_some_and(|id| a_hosts.contains(&id));
                let in_inbounds =
                    a_inbounds.contains(&h.inbound) || a_inbounds.contains(&target.id);
                if !in_hosts && !in_inbounds {
                    return false;
                }
            }
            if let Some((g_hosts, g_inbounds)) = &group_filter {
                let in_hosts = hid.is_some_and(|id| g_hosts.contains(&id));
                let in_inbounds =
                    g_inbounds.contains(&h.inbound) || g_inbounds.contains(&target.id);
                if !in_hosts && !in_inbounds {
                    return false;
                }
            }
            if !target.is_effective_enabled(now_unix) {
                return false;
            }
            if explicit_host_filter.is_empty() {
                if !target_supports_share_uri(&target) {
                    return false;
                }
                if device_scoped && !target_supports_device_scoped_share(&target) {
                    return false;
                }
            }
            true
        })
        .collect();

    let total_addresses: usize = selected_hosts.iter().map(|(_, h)| h.addresses.len()).sum();
    if req.include_qr && total_addresses > MAX_QR_LINKS {
        return Err(DomainError::validation(format!(
            "QR code generation supports at most {MAX_QR_LINKS} links per request"
        )));
    }

    let mut links = Vec::with_capacity(total_addresses);
    let mut uris = Vec::with_capacity(total_addresses);
    for (host_id, host) in selected_hosts {
        let compiled = compile_host_share_links(cfg, secrets, &host, &identity, req.include_qr)?;
        for item in compiled {
            uris.push(item.uri.clone());
            links.push(ShareLinkItem {
                host_id,
                inbound: item.inbound,
                remark: item.remark,
                scheme: item.scheme,
                address: item.address,
                port: item.port,
                security: item.security,
                transport: item.transport,
                uri: item.uri,
                qr_svg: item.qr_svg,
            });
        }
    }

    let bundle_base64 = BASE64_STANDARD.encode(uris.join("\n").as_bytes());
    let subscription_url = cfg
        .distributes()
        .then(|| format!("{}/nodes/", cfg.public_subscription_base_url()));

    Ok(ShareLinksResponse {
        client_label,
        device_id: req.device_id,
        subscription_url,
        bundle_base64,
        links,
    })
}

async fn exec_share_links(state: DomainState<CatalogueDomain>, req: ShareLinksRequest) -> Response {
    let http = Arc::clone(&state.http);
    let domain = Arc::clone(&state.domain);
    let res = state
        .http
        .blocking
        .run(move || {
            let validated = http.store.load_validated_inputs()?;
            build_share_links(validated.config(), validated.secrets(), &domain, &req)
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

async fn exec_commit(
    state: DomainState<CatalogueDomain>,
    req: CatalogueCommitRequest,
    unlocked: bool,
) -> Response {
    if req.edits.is_empty() || req.edits.len() > MAX_COMMIT_EDITS {
        return error_response(DomainError::validation(format!(
            "catalogue commit requires between 1 and {MAX_COMMIT_EDITS} edits"
        )));
    }
    let http = Arc::clone(&state.http);
    let res = state
        .http
        .blocking
        .run(move || {
            let expected_rev = http.store.fingerprint()?;
            let (old_cfg, mut next_secrets) = http.store.load_raw_inputs()?;
            if let Some(base) = &req.base_revision
                && base != &expected_rev
            {
                return Err(DomainError::new(
                    ErrorCode::StaleRevision,
                    "catalogue changed since overview was loaded; refresh and retry",
                ));
            }
            let mut next_cfg = old_cfg.clone();
            let mut resources = Vec::with_capacity(req.edits.len());
            for edit in req.edits {
                let (kind, id, deleted, _) =
                    edit.apply_returning_id(&mut next_cfg, &mut next_secrets)?;
                resources.push(CatalogueAppliedResource { kind, id, deleted });
            }

            let prepared = prepare_catalogue_commit(
                &http,
                &old_cfg,
                next_cfg,
                next_secrets,
                expected_rev.clone(),
                unlocked,
            )?;

            if req.dry_run {
                return Ok(CatalogueCommitResponse {
                    dry_run: true,
                    revision: expected_rev,
                    resources,
                    changes: prepared.changes,
                    diff: prepared.diff,
                    impact_actions: prepared.impact_actions,
                    job: None,
                });
            }

            let changes = prepared.changes.clone();
            let diff = prepared.diff.clone();
            let impact_actions = prepared.impact_actions.clone();
            let job_id = spawn_catalogue_commit_job(Arc::clone(&http), prepared)?;
            Ok(CatalogueCommitResponse {
                dry_run: false,
                revision: expected_rev,
                resources,
                changes,
                diff,
                impact_actions,
                job: Some(job_id),
            })
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

fn fill_random_bytes(buf: &mut [u8]) -> Result<(), DomainError> {
    let rng = SystemRandom::new();
    rng.fill(buf)
        .map_err(|_| DomainError::new(ErrorCode::Internal, "CSPRNG failure"))
}

pub(crate) fn generate_keygen(
    kind: KeygenKind,
    server_name: Option<&str>,
    cfg: Option<&Config>,
    key_generator: Option<&dyn nodectl_contracts::ports::KeyGeneratorPort>,
) -> Result<KeygenResponse, DomainError> {
    match kind {
        KeygenKind::X25519 => {
            let mut raw = [0u8; 32];
            fill_random_bytes(&mut raw)?;
            if raw == [0u8; 32] {
                raw[0] = 1;
            }
            let secret = x25519_dalek::StaticSecret::from(raw);
            let public = x25519_dalek::PublicKey::from(&secret);
            Ok(KeygenResponse {
                private_key: Some(URL_SAFE_NO_PAD.encode(secret.to_bytes())),
                public_key: Some(URL_SAFE_NO_PAD.encode(public.as_bytes())),
                ..Default::default()
            })
        }
        KeygenKind::Wireguard => {
            let mut raw = [0u8; 32];
            fill_random_bytes(&mut raw)?;
            if raw == [0u8; 32] {
                raw[0] = 1;
            }
            let secret = x25519_dalek::StaticSecret::from(raw);
            let public = x25519_dalek::PublicKey::from(&secret);
            Ok(KeygenResponse {
                private_key: Some(BASE64_STANDARD.encode(secret.to_bytes())),
                public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
                ..Default::default()
            })
        }
        KeygenKind::Ss2022Aes128 => {
            let mut raw = [0u8; 16];
            fill_random_bytes(&mut raw)?;
            Ok(KeygenResponse {
                password: Some(BASE64_STANDARD.encode(raw)),
                ..Default::default()
            })
        }
        KeygenKind::Ss2022Aes256 => {
            let mut raw = [0u8; 32];
            fill_random_bytes(&mut raw)?;
            Ok(KeygenResponse {
                password: Some(BASE64_STANDARD.encode(raw)),
                ..Default::default()
            })
        }
        KeygenKind::ShortId => {
            let mut raw = [0u8; 8];
            fill_random_bytes(&mut raw)?;
            Ok(KeygenResponse {
                short_id: Some(hex::encode(raw)),
                ..Default::default()
            })
        }
        KeygenKind::Uuid => Ok(KeygenResponse {
            uuid: Some(Uuid::new_v4().to_string()),
            ..Default::default()
        }),
        KeygenKind::VlessEncryption => {
            let Some(cfg) = cfg else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "node configuration is required to locate Xray binary for VLESS ML-KEM-768 keygen",
                ));
            };
            let Some(kg) = key_generator else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "VLESS ML-KEM-768 key generator is unavailable",
                ));
            };
            if !kg.is_available(cfg) {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "Xray binary must be installed to generate VLESS ML-KEM-768 encryption keys",
                ));
            }
            let pair = kg.generate_vless_encryption_pair(cfg)?;
            Ok(KeygenResponse {
                decryption: Some(pair.decryption),
                encryption: Some(pair.encryption),
                ..Default::default()
            })
        }
        KeygenKind::Mldsa65 => {
            let Some(cfg) = cfg else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "node configuration is required to locate Xray binary for ML-DSA-65 keygen",
                ));
            };
            let Some(kg) = key_generator else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "ML-DSA-65 key generator is unavailable",
                ));
            };
            if !kg.is_available(cfg) {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "Xray binary must be installed to generate ML-DSA-65 keys",
                ));
            }
            let (seed, verify) = kg.generate_mldsa65(cfg)?;
            Ok(KeygenResponse {
                mldsa65_seed: Some(seed),
                mldsa65_verify: Some(verify),
                ..Default::default()
            })
        }
        KeygenKind::Ech => {
            let Some(cfg) = cfg else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "node configuration is required to locate Xray binary for TLS ECH keygen",
                ));
            };
            let Some(kg) = key_generator else {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "TLS ECH key generator is unavailable",
                ));
            };
            if !kg.is_available(cfg) {
                return Err(DomainError::new(
                    ErrorCode::DependencyMissing,
                    "Xray binary must be installed to generate TLS ECH keys",
                ));
            }
            let (server_keys, config_list) = kg.generate_ech(cfg, server_name)?;
            Ok(KeygenResponse {
                ech_server_keys: Some(server_keys),
                ech_config_list: Some(config_list),
                ..Default::default()
            })
        }
    }
}

async fn exec_keygen(state: DomainState<CatalogueDomain>, req: KeygenRequest) -> Response {
    let http = Arc::clone(&state.http);
    let domain = Arc::clone(&state.domain);
    let res = state
        .http
        .blocking
        .run(move || {
            let cfg = if matches!(
                req.kind,
                KeygenKind::VlessEncryption | KeygenKind::Mldsa65 | KeygenKind::Ech
            ) {
                http.store.load_raw_inputs().ok().map(|(c, _)| c)
            } else {
                None
            };
            generate_keygen(
                req.kind,
                req.server_name.as_deref(),
                cfg.as_ref(),
                domain.key_generator.as_deref(),
            )
        })
        .await;
    match res {
        Ok(payload) => json_ok(payload),
        Err(err) => error_response(err),
    }
}

#[utoipa::path(
    post,
    path = "/catalogue/keygen",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    request_body = KeygenRequest,
    responses(
        (status = 200, body = KeygenResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 401, body = ApiErrorResponse),
        (status = 503, body = ApiErrorResponse)
    )
)]
async fn handle_catalogue_keygen(
    _auth: AuthedWrite,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<KeygenRequest>,
) -> Response {
    exec_keygen(state, req).await
}

async fn handle_peer_catalogue_keygen(
    _peer: PeerAuthed,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<KeygenRequest>,
) -> Response {
    exec_keygen(state, req).await
}

#[utoipa::path(
    get,
    path = "/catalogue/overview",
    tag = "access",
    security(("session" = [])),
    responses((status = 200, body = CatalogueOverviewResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_catalogue_overview(
    _auth: AuthedRead,
    State(state): State<DomainState<CatalogueDomain>>,
) -> Response {
    exec_overview(state).await
}

#[utoipa::path(
    get,
    path = "/catalogue/capabilities",
    tag = "access",
    security(("session" = [])),
    responses((status = 200, body = CatalogueCapabilitiesResponse), (status = 401, body = ApiErrorResponse))
)]
async fn handle_catalogue_capabilities(
    _auth: AuthedRead,
    State(_state): State<DomainState<CatalogueDomain>>,
) -> Response {
    json_ok(build_capabilities())
}

#[utoipa::path(
    post,
    path = "/catalogue/hosts/seed-defaults",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    request_body = SeedDefaultHostsRequest,
    responses(
        (status = 200, body = SeedDefaultHostsResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 409, body = ApiErrorResponse)
    )
)]
async fn handle_catalogue_seed_defaults(
    auth: AuthedWrite,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<SeedDefaultHostsRequest>,
) -> Response {
    let unlocked = auth.verify_step_up(&state.http, None).unwrap_or(false);
    exec_seed_defaults(state, req, unlocked).await
}

#[utoipa::path(
    post,
    path = "/catalogue/share-links",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    request_body = ShareLinksRequest,
    responses(
        (status = 200, body = ShareLinksResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse),
        (status = 404, body = ApiErrorResponse)
    )
)]
async fn handle_catalogue_share_links(
    _auth: AuthedWrite,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<ShareLinksRequest>,
) -> Response {
    exec_share_links(state, req).await
}

#[utoipa::path(
    post,
    path = "/catalogue/commit",
    tag = "access",
    security(("session" = []), ("csrf" = [])),
    request_body = CatalogueCommitRequest,
    responses(
        (status = 200, body = CatalogueCommitResponse),
        (status = 400, body = ApiErrorResponse),
        (status = 403, body = ApiErrorResponse),
        (status = 409, body = ApiErrorResponse)
    )
)]
async fn handle_catalogue_commit(
    auth: AuthedWrite,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<CatalogueCommitRequest>,
) -> Response {
    let unlocked = match auth.verify_step_up(&state.http, req.unlock.as_deref()) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    exec_commit(state, req, unlocked).await
}

async fn handle_peer_catalogue_overview(
    _peer: PeerAuthed,
    State(state): State<DomainState<CatalogueDomain>>,
) -> Response {
    exec_overview(state).await
}

async fn handle_peer_catalogue_capabilities(
    _peer: PeerAuthed,
    State(_state): State<DomainState<CatalogueDomain>>,
) -> Response {
    json_ok(build_capabilities())
}

async fn handle_peer_catalogue_seed_defaults(
    peer: PeerAuthed,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<SeedDefaultHostsRequest>,
) -> Response {
    if let Err(err) = peer.require_manage() {
        return error_response(err);
    }
    exec_seed_defaults(state, req, false).await
}

async fn handle_peer_catalogue_share_links(
    _peer: PeerAuthed,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<ShareLinksRequest>,
) -> Response {
    exec_share_links(state, req).await
}

async fn handle_peer_catalogue_commit(
    peer: PeerAuthed,
    State(state): State<DomainState<CatalogueDomain>>,
    Json(req): Json<CatalogueCommitRequest>,
) -> Response {
    if let Err(err) = peer.require_manage() {
        return error_response(err);
    }
    exec_commit(state, req, false).await
}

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
                .map(|(c, _)| adapt_legacy_v1_to_catalogue(&c))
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
            let sub_url = format!("{}/nodes/", c.public_subscription_base_url());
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
                    let mut val = mihomo_proxies_doc(c, s)?;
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
                    let mut val = mihomo_weighted_doc(c, s, None)?;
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
        handle_catalogue_overview,
        handle_catalogue_capabilities,
        handle_catalogue_keygen,
        handle_catalogue_seed_defaults,
        handle_catalogue_share_links,
        handle_catalogue_commit,
        handle_catalogue_preview,
        handle_catalogue_copy_source,
        handle_catalogue_copy_preview,
        handle_clients_export,
    ),
    components(schemas(
        BuiltinInboundKind,
        BuiltinInboundPatch,
        BuiltinWeightsPatch,
        InboundSecretPatch,
        SubSortMode,
        BuiltinInboundView,
        BuiltinOutboundView,
        SwrrSlotShare,
        CatalogueOverviewResponse,
        InboundStackCapability,
        ProtocolCapabilityEntry,
        CatalogueCapabilitiesResponse,
        KeygenKind,
        KeygenRequest,
        KeygenResponse,
        SeedDefaultHostsRequest,
        SeedDefaultHostsResponse,
        ShareLinksRequest,
        ShareLinkItem,
        ShareLinksResponse,
        CatalogueAppliedResource,
        CatalogueCommitRequest,
        CatalogueCommitResponse,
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
            .route("/catalogue/overview", get(handle_catalogue_overview))
            .route(
                "/catalogue/capabilities",
                get(handle_catalogue_capabilities),
            )
            .route("/catalogue/keygen", post(handle_catalogue_keygen))
            .route(
                "/catalogue/hosts/seed-defaults",
                post(handle_catalogue_seed_defaults),
            )
            .route("/catalogue/share-links", post(handle_catalogue_share_links))
            .route("/catalogue/commit", post(handle_catalogue_commit))
            .route("/catalogue/preview", post(handle_catalogue_preview))
            .route("/catalogue/copy-source", get(handle_catalogue_copy_source))
            .route(
                "/catalogue/copy-preview",
                post(handle_catalogue_copy_preview),
            )
            .route("/clients/{format}", get(handle_clients_export))
            .with_state(state)
    }

    fn mount_peer(&self, http: Arc<HttpRuntime>) -> Option<Router> {
        let state = DomainState {
            http,
            domain: Arc::clone(&self.domain),
        };
        Some(
            Router::new()
                .route("/catalogue/overview", get(handle_peer_catalogue_overview))
                .route(
                    "/catalogue/capabilities",
                    get(handle_peer_catalogue_capabilities),
                )
                .route("/catalogue/keygen", post(handle_peer_catalogue_keygen))
                .route(
                    "/catalogue/hosts/seed-defaults",
                    post(handle_peer_catalogue_seed_defaults),
                )
                .route(
                    "/catalogue/share-links",
                    post(handle_peer_catalogue_share_links),
                )
                .route("/catalogue/commit", post(handle_peer_catalogue_commit))
                .with_state(state),
        )
    }

    fn openapi(&self) -> utoipa::openapi::OpenApi {
        CatalogueApiDoc::openapi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        catalogue::{materialize_legacy_v1_into_catalogue, seed_inbound_uuid},
        config::{
            Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp, Website,
            Ws, Xhttp,
        },
    };
    use std::collections::BTreeMap;

    #[test]
    fn share_links_omits_hosts_targeting_disabled_inbound() {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let mut cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };

        materialize_legacy_v1_into_catalogue(&mut cfg);
        let ws_id = seed_inbound_uuid("ws");
        cfg.management
            .as_mut()
            .unwrap()
            .inbounds
            .get_mut(&ws_id)
            .unwrap()
            .enabled = false;

        let domain = CatalogueDomain::new();
        let req = ShareLinksRequest {
            device_id: None,
            group_id: None,
            host_ids: Vec::new(),
            inbounds: Vec::new(),
            include_qr: false,
        };
        let resp = build_share_links(&cfg, &secrets, &domain, &req).unwrap();
        assert!(!resp.links.is_empty());
        assert!(
            resp.links.iter().all(|l| l.inbound != ws_id.to_string()),
            "disabled ws inbound must be omitted from exec_share_links"
        );
    }

    struct MockKeygen(bool);
    impl nodectl_contracts::ports::KeyGeneratorPort for MockKeygen {
        fn is_available(&self, _config: &Config) -> bool {
            self.0
        }
        fn generate_vless_encryption(
            &self,
            _config: &Config,
        ) -> Result<nodectl_contracts::config::EncryptionSecrets, DomainError> {
            let pair = nodectl_contracts::config::EncryptionPair {
                decryption: format!(
                    "mlkem768x25519plus.native.600s.{}",
                    URL_SAFE_NO_PAD.encode([7u8; 64])
                ),
                encryption: format!(
                    "mlkem768x25519plus.native.0rtt.{}",
                    URL_SAFE_NO_PAD.encode([9u8; 1184])
                ),
            };
            Ok(nodectl_contracts::config::EncryptionSecrets {
                xhttp: pair.clone(),
                ws: pair.clone(),
                reality: pair,
            })
        }
        fn generate_mldsa65(&self, _config: &Config) -> Result<(String, String), DomainError> {
            Ok((
                URL_SAFE_NO_PAD.encode([0x33u8; 32]),
                "MOCK_MLDSA65_VERIFY".into(),
            ))
        }
        fn generate_ech(
            &self,
            _config: &Config,
            server_name: Option<&str>,
        ) -> Result<(String, String), DomainError> {
            let suffix = server_name.unwrap_or("default");
            Ok((format!("ECH_KEYS_{suffix}"), format!("ECH_LIST_{suffix}")))
        }
    }

    #[test]
    fn keygen_generates_valid_crypto_for_all_kinds() {
        let x25519 = generate_keygen(KeygenKind::X25519, None, None, None).unwrap();
        let priv_k = x25519.private_key.as_deref().unwrap();
        let pub_k = x25519.public_key.as_deref().unwrap();
        assert_eq!(
            nodectl_contracts::config::public_key_from_private(priv_k).unwrap(),
            pub_k
        );

        let wg = generate_keygen(KeygenKind::Wireguard, None, None, None).unwrap();
        assert_eq!(
            BASE64_STANDARD
                .decode(wg.private_key.as_deref().unwrap())
                .unwrap()
                .len(),
            32
        );
        assert_eq!(
            BASE64_STANDARD
                .decode(wg.public_key.as_deref().unwrap())
                .unwrap()
                .len(),
            32
        );

        let ss128 = generate_keygen(KeygenKind::Ss2022Aes128, None, None, None).unwrap();
        assert_eq!(
            BASE64_STANDARD
                .decode(ss128.password.as_deref().unwrap())
                .unwrap()
                .len(),
            16
        );

        let ss256 = generate_keygen(KeygenKind::Ss2022Aes256, None, None, None).unwrap();
        assert_eq!(
            BASE64_STANDARD
                .decode(ss256.password.as_deref().unwrap())
                .unwrap()
                .len(),
            32
        );

        let sid = generate_keygen(KeygenKind::ShortId, None, None, None).unwrap();
        let sid_str = sid.short_id.as_deref().unwrap();
        assert_eq!(sid_str.len(), 16);
        assert!(hex::decode(sid_str).is_ok());

        let uid = generate_keygen(KeygenKind::Uuid, None, None, None).unwrap();
        let parsed = Uuid::parse_str(uid.uuid.as_deref().unwrap()).unwrap();
        assert!(!parsed.is_nil());

        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let kg_ok = MockKeygen(true);
        let vless =
            generate_keygen(KeygenKind::VlessEncryption, None, Some(&cfg), Some(&kg_ok)).unwrap();
        assert!(
            vless
                .decryption
                .as_deref()
                .unwrap()
                .starts_with("mlkem768x25519plus.native.600s.")
        );
        assert!(
            vless
                .encryption
                .as_deref()
                .unwrap()
                .starts_with("mlkem768x25519plus.native.0rtt.")
        );

        let mldsa = generate_keygen(KeygenKind::Mldsa65, None, Some(&cfg), Some(&kg_ok)).unwrap();
        assert!(mldsa.mldsa65_seed.is_some());
        assert_eq!(mldsa.mldsa65_verify.as_deref(), Some("MOCK_MLDSA65_VERIFY"));

        let ech = generate_keygen(
            KeygenKind::Ech,
            Some("node.example.com"),
            Some(&cfg),
            Some(&kg_ok),
        )
        .unwrap();
        assert_eq!(
            ech.ech_server_keys.as_deref(),
            Some("ECH_KEYS_node.example.com")
        );
        assert_eq!(
            ech.ech_config_list.as_deref(),
            Some("ECH_LIST_node.example.com")
        );

        let kg_missing = MockKeygen(false);
        let err = generate_keygen(
            KeygenKind::VlessEncryption,
            None,
            Some(&cfg),
            Some(&kg_missing),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::DependencyMissing);

        let caps = build_capabilities();
        assert_eq!(caps.protocols.len(), Protocol::MANAGED.len());
    }

    #[test]
    fn overview_warp_builtin_outbound_reflects_compiled_xray_config() {
        let tmp_dir = std::env::temp_dir().join(format!("nodectl-cat-warp-{}", Uuid::new_v4()));
        let store =
            nodectl_sys_store::ReleaseStore::new(tmp_dir.join("cfg"), tmp_dir.join("state"))
                .unwrap();
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            warp: Warp {
                enabled: true,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        store.save_inputs(&validated).unwrap();

        let http = HttpRuntime::new(
            store,
            nodectl_contracts::OriginPolicy::SameHost { allow_http: true },
            true,
            Vec::new(),
            "generic".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(nodectl_http::StaticManagedUnits::new(Vec::new())),
        );
        let ov = build_overview(&http).unwrap();
        let warp = ov
            .builtin_outbounds
            .iter()
            .find(|o| o.tag == "warp")
            .unwrap();
        assert!(
            !warp.enabled,
            "warp must not be marked enabled when xray.json does not render a warp outbound"
        );
        let direct = ov
            .builtin_outbounds
            .iter()
            .find(|o| o.tag == "direct")
            .unwrap();
        assert!(direct.enabled);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn share_links_synthesizes_direct_host_fallback_and_inbound_secret_patch_persists() {
        use nodectl_contracts::catalogue::{CatalogueEdit, Inbound, Listener, Security};

        let tmp_dir = std::env::temp_dir().join(format!("nodectl-cat-sec-{}", Uuid::new_v4()));
        let store =
            nodectl_sys_store::ReleaseStore::new(tmp_dir.join("cfg"), tmp_dir.join("state"))
                .unwrap();
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "node.example.com".into(),
                aliases: vec![],
                reality_domain: "edge.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: String::new(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: CfgTransport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/nodectl/domain".into(),
                ip_cert_dir: "/etc/ssl/nodectl/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec![],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: fp,
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: None,
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: None,
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
        };
        let validated = ValidatedConfig::try_new(cfg.clone(), secrets.clone()).unwrap();
        store.save_inputs(&validated).unwrap();

        let standalone_trojan = Inbound {
            remark: "trojan-standalone".into(),
            protocol: Protocol::Trojan,
            path: String::new(),
            port: 10445,
            enabled: true,
            transport: Some(Transport::Raw),
            security: Some(Security::Tls),
            listener: Some(Listener::Dedicated),
            xhttp_mode: None,
            flow: None,
            vless_encryption: None,
            fallback_parent: None,
            expires: None,
            tunnel: None,
            tun: None,
            sniffing: None,
            tag: None,
            uds_socket: None,
            reality_server_names: None,
            reality_target: None,
            xver: None,
            listen: None,
            sniffing_override: None,
            route_only: None,
            stream_extra: None,
            sniffing_metadata_only: None,
            sniffing_domains_excluded: Vec::new(),
            sniffing_ips_excluded: Vec::new(),
            protocol_settings: None,
            transport_settings: None,
            security_settings: None,
        };

        // 1. Invalid InboundSecretPatch is rejected
        let mut bad_cfg = cfg.clone();
        let mut bad_secrets = secrets.clone();
        let bad_edit = CatalogueEdit::Inbound {
            id: None,
            value: Some(standalone_trojan.clone()),
            secrets: Some(InboundSecretPatch {
                client_uuid: Some("not-a-valid-uuid".into()),
                ..Default::default()
            }),
        };
        assert_eq!(
            bad_edit
                .apply_returning_id(&mut bad_cfg, &mut bad_secrets)
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );

        // 2. Valid InboundSecretPatch persists to secrets.json and prepares render/apply
        let mut next_cfg = cfg.clone();
        let mut next_secrets = secrets.clone();
        let edit = CatalogueEdit::Inbound {
            id: None,
            value: Some(standalone_trojan),
            secrets: Some(InboundSecretPatch {
                password: Some("custom-trojan-secret-pw".into()),
                ..Default::default()
            }),
        };
        let (kind, ib_id, deleted, secrets_changed) = edit
            .apply_returning_id(&mut next_cfg, &mut next_secrets)
            .unwrap();
        assert_eq!(kind, "inbound");
        assert!(!deleted);
        assert!(secrets_changed);

        let http = HttpRuntime::new(
            store.clone(),
            nodectl_contracts::OriginPolicy::SameHost { allow_http: true },
            true,
            Vec::new(),
            "generic".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(nodectl_http::StaticManagedUnits::new(Vec::new())),
        );
        let rev = store.fingerprint().unwrap();
        let prepared =
            prepare_catalogue_commit(&http, &cfg, next_cfg, next_secrets, rev, false).unwrap();
        store.save_inputs(&prepared.validated).unwrap();

        // Reload from disk and verify secrets.json persisted cleanly
        let reloaded = store.load_validated_inputs().unwrap();
        assert_eq!(
            reloaded.secrets().inbounds[&ib_id].password.as_deref(),
            Some("custom-trojan-secret-pw")
        );

        // 3. Share links for standalone inbound with ZERO hosts uses Direct Host fallback!
        let domain = CatalogueDomain::new();
        let req = ShareLinksRequest {
            device_id: None,
            group_id: None,
            host_ids: Vec::new(),
            inbounds: vec![ib_id.to_string()],
            include_qr: true,
        };
        let resp = build_share_links(reloaded.config(), reloaded.secrets(), &domain, &req).unwrap();
        assert_eq!(resp.links.len(), 1);
        assert!(resp.links[0].host_id.is_none());
        assert_eq!(resp.links[0].scheme, "trojan");
        assert!(
            resp.links[0]
                .uri
                .starts_with("trojan://custom-trojan-secret-pw@node.example.com:10445?")
        );
        assert!(resp.links[0].qr_svg.as_deref().unwrap().contains("<svg"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
