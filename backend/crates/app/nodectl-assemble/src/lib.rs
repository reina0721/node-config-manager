#![forbid(unsafe_code)]

//! Explicit static composition root for `nodectl`.
//!
//! Zero global singletons, zero `ctor`/`inventory` link-time magic, zero reflection.
//! Every enabled `DomainModule` registers through one unified path that builds a deterministic
//! `KernelHost` topology, collects all SPI hooks (render, lifecycle, health, downgrade floor,
//! renew hook, runtime adapters, managed systemd units), and composes the live HTTP router
//! and OpenAPI 3.1 contract strictly from enabled domain leaves.

#[cfg(feature = "http-platform")]
use nodectl_contracts::{AdminUnitSpec, OriginPolicy};
use nodectl_contracts::{
    DomainDescriptorSnapshot, DomainModule, DowngradeFloorContributor, HealthContributor,
    LifecycleContributor, PresetProvider, RenderContributor, RenewHookContributor, RuntimeAdapter,
    ports::{
        HostDiagnosticsPort, HostProvisionerPort, KeyGeneratorPort, ProcessRunner, SelfUpdatePort,
        SystemdPort, TrafficMeterPort,
    },
};
#[cfg(feature = "http-platform")]
use nodectl_http::{
    DomainHttpContributor, HttpRuntime, OpenApiComposer, StaticManagedUnits, build_platform_router,
};
use nodectl_kernel::{
    DomainError, HostDiagnostics, HostMode, HostUnit, KernelHost, ShutdownCoordinator,
    host::Ready as KernelReady,
};
use nodectl_sys_host::{
    HostDiagnosticsRunner, HostProcessRunner, HostProvisioner, HostSelfUpdater, HostSystemd,
    HostTrafficMeter,
};
use nodectl_sys_store::ReleaseStore;
use nodectl_tx::ApplyHooks;
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Lightweight store-backed `UpgradeStatusPort` eliminating circular/duplicate `DeployDomain`
/// construction during static assembly.
#[cfg(feature = "dom-proxy-access")]
struct StoreUpgradeStatus {
    state_dir: PathBuf,
}

#[cfg(feature = "dom-proxy-access")]
impl nodectl_contracts::ports::UpgradeStatusPort for StoreUpgradeStatus {
    fn upgrade_pending(&self) -> bool {
        self.state_dir.join("admin/version-switch.json").exists()
    }
}

/// Statically assembled `PolicyReconcilerPort` bridging `ProxyAccessDomain` eligibility
/// fingerprinting and `DeployDomain` coalesced Xray config re-render + reload so
/// `dom-admin` never imports `dom-proxy-access` or `dom-deploy` directly.
#[cfg(all(
    feature = "http-platform",
    feature = "dom-proxy-access",
    feature = "dom-deploy"
))]
struct AssembledPolicyReconciler {
    store: ReleaseStore,
    proxy_access: Arc<nodectl_dom_proxy_access::ProxyAccessDomain>,
    deploy: Arc<nodectl_dom_deploy::DeployDomain>,
    lifecycle: Vec<Arc<dyn LifecycleContributor>>,
    health: Vec<Arc<dyn HealthContributor>>,
    adapters: Vec<Arc<dyn RuntimeAdapter>>,
    provisioner: Arc<dyn HostProvisionerPort>,
    systemd: Arc<dyn SystemdPort>,
    static_dir: Option<PathBuf>,
    execute_host_units: bool,
}

#[cfg(all(
    feature = "http-platform",
    feature = "dom-proxy-access",
    feature = "dom-deploy"
))]
impl nodectl_contracts::ports::PolicyReconcilerPort for AssembledPolicyReconciler {
    fn eligible_active_fingerprint(&self, now_unix: u64) -> Result<String, DomainError> {
        self.proxy_access.eligible_active_fingerprint_at(now_unix)
    }

    fn reconcile_policy_evictions(&self) -> Result<bool, DomainError> {
        let shared_nginx_conf = self.store.load_raw_inputs().ok().and_then(|(cfg, _)| {
            if !cfg.shared_console {
                return None;
            }
            let static_root = self.static_dir.clone().unwrap_or_else(|| {
                PathBuf::from(format!(
                    "{}/current",
                    nodectl_http::DEFAULT_ADMIN_STATIC_ROOT
                ))
            });
            let hashes = nodectl_http::compute_static_dir_csp_hashes(&static_root);
            Some(nodectl_http::render_shared_nginx_conf(
                &cfg.node.domain,
                &static_root.display().to_string(),
                &hashes,
            ))
        });
        let hooks = ApplyHooks {
            lifecycle: self.lifecycle.clone(),
            health: self.health.clone(),
            adapters: self.adapters.clone(),
            provisioner: Some(Arc::clone(&self.provisioner)),
            systemd: Some(Arc::clone(&self.systemd)),
            shared_nginx_conf,
            execute_host_units: self.execute_host_units,
        };
        self.deploy.reconcile_policy_evictions(&hooks)
    }
}

/// Explicitly assembled immutable application graph.
pub struct Assembly {
    pub store: ReleaseStore,
    pub runner: Arc<dyn ProcessRunner>,
    pub systemd: Arc<dyn SystemdPort>,
    pub provisioner: Arc<dyn HostProvisionerPort>,
    pub host_diagnostics_port: Arc<dyn HostDiagnosticsPort>,
    pub self_updater: Arc<dyn SelfUpdatePort>,
    pub traffic_meter: Arc<dyn TrafficMeterPort>,
    pub shutdown: ShutdownCoordinator,
    pub kernel_host: Mutex<Option<KernelHost<KernelReady>>>,
    pub presets: Vec<Arc<dyn PresetProvider>>,
    pub render_contributors: Vec<Arc<dyn RenderContributor>>,
    pub lifecycle_contributors: Vec<Arc<dyn LifecycleContributor>>,
    pub health_contributors: Vec<Arc<dyn HealthContributor>>,
    pub downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
    pub renew_hooks: Vec<Arc<dyn RenewHookContributor>>,
    pub runtime_adapters: Vec<Arc<dyn RuntimeAdapter>>,
    pub managed_systemd_units: Vec<String>,
    pub module_snapshots: Vec<DomainDescriptorSnapshot>,
    pub host_diagnostics: HostDiagnostics,
    pub key_generator: Option<Arc<dyn KeyGeneratorPort>>,
    pub dns_tls: Option<Arc<dyn nodectl_contracts::ports::DnsTlsProvisionPort>>,
    #[cfg(feature = "http-platform")]
    pub http_contributors: Vec<Arc<dyn DomainHttpContributor>>,
    #[cfg(feature = "dom-deploy")]
    pub deploy: Arc<nodectl_dom_deploy::DeployDomain>,
    #[cfg(feature = "dom-fleet")]
    pub fleet: Arc<nodectl_dom_fleet::FleetDomain>,
    #[cfg(feature = "dom-proxy-access")]
    pub proxy_access: Arc<nodectl_dom_proxy_access::ProxyAccessDomain>,
    #[cfg(feature = "dom-share")]
    pub share: Arc<nodectl_dom_share::ShareDomain>,
}

struct ModuleCollector {
    units: Vec<HostUnit>,
    render: Vec<Arc<dyn RenderContributor>>,
    lifecycle: Vec<Arc<dyn LifecycleContributor>>,
    health: Vec<Arc<dyn HealthContributor>>,
    downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
    renew_hooks: Vec<Arc<dyn RenewHookContributor>>,
    runtime_adapters: Vec<Arc<dyn RuntimeAdapter>>,
    managed_units: BTreeSet<String>,
    descriptors: Vec<nodectl_contracts::DomainDescriptor>,
}

impl ModuleCollector {
    fn new() -> Self {
        Self {
            units: vec![HostUnit::new("sys.store")],
            render: Vec::new(),
            lifecycle: Vec::new(),
            health: Vec::new(),
            downgrade_floors: Vec::new(),
            renew_hooks: Vec::new(),
            runtime_adapters: Vec::new(),
            managed_units: BTreeSet::new(),
            descriptors: Vec::new(),
        }
    }

    #[allow(dead_code)]
    fn register(&mut self, module: &dyn DomainModule) {
        let desc = module.descriptor();
        self.units
            .push(HostUnit::new(desc.id).depends_on(desc.depends_on.iter().copied()));
        for unit in desc.managed_systemd_units {
            self.managed_units.insert((*unit).to_owned());
        }
        if let Some(r) = module.render() {
            self.render.push(r);
        }
        if let Some(l) = module.lifecycle() {
            self.lifecycle.push(l);
        }
        if let Some(h) = module.health() {
            self.health.push(h);
        }
        if let Some(d) = module.downgrade_floor() {
            self.downgrade_floors.push(d);
        }
        if let Some(rh) = module.renew_hook() {
            self.renew_hooks.push(rh);
        }
        self.runtime_adapters.extend(module.runtime_adapters());
        self.descriptors.push(desc);
    }
}

impl Assembly {
    #[allow(unused_mut)]
    pub fn build(config_dir: PathBuf, state_dir: PathBuf) -> Result<Self, DomainError> {
        let store = ReleaseStore::new(config_dir, state_dir)?;
        let runner: Arc<dyn ProcessRunner> = Arc::new(HostProcessRunner);
        let systemd: Arc<dyn SystemdPort> = Arc::new(HostSystemd::new());
        let provisioner: Arc<dyn HostProvisionerPort> = Arc::new(HostProvisioner::new());
        let host_diagnostics_port: Arc<dyn HostDiagnosticsPort> =
            Arc::new(HostDiagnosticsRunner::new(Arc::clone(&runner)));
        let self_updater: Arc<dyn SelfUpdatePort> =
            Arc::new(HostSelfUpdater::new(Arc::clone(&runner)));
        let traffic_meter: Arc<dyn TrafficMeterPort> = Arc::new(HostTrafficMeter::new(
            store.state_dir.clone(),
            Arc::clone(&runner),
        ));
        #[cfg(feature = "dom-deploy")]
        let network: Arc<dyn nodectl_contracts::ports::HostNetworkPort> =
            Arc::new(nodectl_sys_host::HostNetworkDetector::new());
        let shutdown = ShutdownCoordinator::new();

        let mut presets: Vec<Arc<dyn PresetProvider>> = Vec::new();
        #[cfg(feature = "preset-dmit")]
        {
            presets.push(Arc::new(nodectl_preset_dmit::DmitPreset::new()));
            presets.push(Arc::new(nodectl_preset_dmit::GenericPreset));
        }

        let mut collector = ModuleCollector::new();
        #[cfg(feature = "http-platform")]
        let mut http_contributors: Vec<Arc<dyn DomainHttpContributor>> = Vec::new();

        // Construct `ProxyAccessDomain` with a lightweight `StoreUpgradeStatus` port first so
        // `CatalogueDomain` receives `Option<Arc<dyn ProxyClientLookupPort>>` cleanly, then
        // register `ProxyAccessDomain` AFTER `CatalogueDomain` so `ProxyAccessRenderer::contribute_xray`
        // injects per-device transit UUIDs into custom VLESS inbounds appended by `CatalogueDomain`.
        #[cfg(feature = "dom-proxy-access")]
        let proxy_access = {
            let upgrade_port: Option<Arc<dyn nodectl_contracts::ports::UpgradeStatusPort>> =
                Some(Arc::new(StoreUpgradeStatus {
                    state_dir: store.state_dir.clone(),
                }));

            Arc::new(
                nodectl_dom_proxy_access::ProxyAccessDomain::new(store.clone(), upgrade_port)
                    .with_traffic_meter(Some(Arc::clone(&traffic_meter))),
            )
        };

        #[cfg(feature = "dom-catalogue")]
        {
            #[cfg(feature = "dom-proxy-access")]
            let client_lookup: Option<
                Arc<dyn nodectl_contracts::ports::ProxyClientLookupPort>,
            > = Some(Arc::clone(&proxy_access)
                as Arc<dyn nodectl_contracts::ports::ProxyClientLookupPort>);
            #[cfg(not(feature = "dom-proxy-access"))]
            let client_lookup: Option<
                Arc<dyn nodectl_contracts::ports::ProxyClientLookupPort>,
            > = None;

            #[cfg(feature = "int-infra")]
            let key_generator: Option<
                Arc<dyn nodectl_contracts::ports::KeyGeneratorPort>,
            > = Some(Arc::new(nodectl_int_infra::XrayKeyGenerator::new(
                Arc::clone(&runner),
            )));
            #[cfg(not(feature = "int-infra"))]
            let key_generator: Option<
                Arc<dyn nodectl_contracts::ports::KeyGeneratorPort>,
            > = None;

            let dom = Arc::new(
                nodectl_dom_catalogue::CatalogueDomain::with_clients(client_lookup)
                    .with_key_generator(key_generator),
            );
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(
                nodectl_dom_catalogue::CatalogueHttpContributor::new(dom),
            ));
        }

        #[cfg(feature = "dom-proxy-access")]
        {
            collector.register(proxy_access.as_ref());
            http_contributors.push(Arc::new(
                nodectl_dom_proxy_access::ProxyAccessHttpContributor::new(Arc::clone(
                    &proxy_access,
                )),
            ));
        }

        #[cfg(feature = "dom-egress")]
        {
            let dom = Arc::new(nodectl_dom_egress::EgressDomain::new());
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(nodectl_dom_egress::EgressHttpContributor::new(
                dom,
            )));
        }

        #[cfg(feature = "dom-cn-warp")]
        {
            let dom = nodectl_dom_cn_warp::CnWarpDomain::new();
            collector.register(&dom);
        }

        #[cfg(feature = "dom-web-services")]
        {
            let dom = Arc::new(nodectl_dom_web_services::WebServicesDomain::new());
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(
                nodectl_dom_web_services::WebServicesHttpContributor::new(dom),
            ));
        }

        #[cfg(feature = "dom-share")]
        let share = {
            let dom = Arc::new(nodectl_dom_share::ShareDomain::new());
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(nodectl_dom_share::ShareHttpContributor::new(
                Arc::clone(&dom),
            )));
            dom
        };

        #[cfg(feature = "int-proxy-adapters")]
        {
            collector
                .runtime_adapters
                .push(Arc::new(nodectl_int_proxy_adapters::TuicAdapter));
            collector
                .runtime_adapters
                .push(Arc::new(nodectl_int_proxy_adapters::MtprotoAdapter));
            collector
                .runtime_adapters
                .push(Arc::new(nodectl_int_proxy_adapters::AmneziawgAdapter));
            collector
                .runtime_adapters
                .push(Arc::new(nodectl_int_proxy_adapters::MasqueAdapter));
        }

        let key_generator: Option<Arc<dyn KeyGeneratorPort>> = {
            #[cfg(feature = "int-infra")]
            {
                Some(Arc::new(nodectl_int_infra::XrayKeyGenerator::new(
                    Arc::clone(&runner),
                )))
            }
            #[cfg(not(feature = "int-infra"))]
            {
                None
            }
        };

        let dns_tls: Option<Arc<dyn nodectl_contracts::ports::DnsTlsProvisionPort>> = {
            #[cfg(feature = "int-infra")]
            {
                Some(Arc::new(nodectl_int_infra::InfraDnsTlsProvisioner::new(
                    Arc::clone(&runner),
                    store.state_dir.join("acme"),
                )))
            }
            #[cfg(not(feature = "int-infra"))]
            {
                None
            }
        };

        #[cfg(feature = "dom-fleet")]
        let fleet = {
            let dom = Arc::new(nodectl_dom_fleet::FleetDomain::new(
                store.clone(),
                Arc::clone(&runner),
            ));
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(nodectl_dom_fleet::FleetHttpContributor::new(
                Arc::clone(&dom),
            )));
            dom
        };

        #[cfg(feature = "dom-deploy")]
        let deploy = {
            let dom = Arc::new(
                nodectl_dom_deploy::DeployDomain::new(
                    store.clone(),
                    presets.clone(),
                    collector.downgrade_floors.clone(),
                    collector.render.clone(),
                    key_generator.clone(),
                    Some(Arc::clone(&network)),
                    Some(Arc::clone(&provisioner)),
                    Some(Arc::clone(&systemd)),
                )
                .with_dns_tls(dns_tls.clone()),
            );
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(nodectl_dom_deploy::DeployHttpContributor::new(
                Arc::clone(&dom),
            )));
            dom
        };

        #[cfg(feature = "dom-admin")]
        {
            let dom = Arc::new(nodectl_dom_admin::AdminShellDomain::with_downgrade_floors(
                collector.downgrade_floors.clone(),
            ));
            collector.register(dom.as_ref());
            http_contributors.push(Arc::new(nodectl_dom_admin::AdminShellHttpContributor::new(
                dom,
            )));
        }

        // Validate topological order and retain the live `KernelHost<Ready>` as the runtime
        // lifecycle governor on `Assembly` for deterministic reverse-topological shutdown.
        let bound_host = KernelHost::build(collector.units)?;
        let ready_host = bound_host.start(HostMode::Daemon)?;
        let host_diagnostics = ready_host.diagnostics();

        #[cfg(feature = "http-platform")]
        let routes_by_id: std::collections::BTreeMap<&'static str, Vec<String>> = http_contributors
            .iter()
            .map(|c| {
                let paths: Vec<String> = c.openapi().paths.paths.keys().cloned().collect();
                (c.id(), paths)
            })
            .collect();

        let module_snapshots: Vec<DomainDescriptorSnapshot> = collector
            .descriptors
            .iter()
            .map(|d| {
                #[cfg(feature = "http-platform")]
                let routes = routes_by_id.get(d.id).cloned().unwrap_or_default();
                #[cfg(not(feature = "http-platform"))]
                let routes = Vec::new();
                d.snapshot(routes)
            })
            .collect();

        let managed_systemd_units: Vec<String> = collector.managed_units.into_iter().collect();

        Ok(Self {
            store,
            runner,
            systemd,
            provisioner,
            host_diagnostics_port,
            self_updater,
            traffic_meter,
            shutdown,
            kernel_host: Mutex::new(Some(ready_host)),
            presets,
            render_contributors: collector.render,
            lifecycle_contributors: collector.lifecycle,
            health_contributors: collector.health,
            downgrade_floors: collector.downgrade_floors,
            renew_hooks: collector.renew_hooks,
            runtime_adapters: collector.runtime_adapters,
            managed_systemd_units,
            module_snapshots,
            host_diagnostics,
            key_generator,
            dns_tls,
            #[cfg(feature = "http-platform")]
            http_contributors,
            #[cfg(feature = "dom-deploy")]
            deploy,
            #[cfg(feature = "dom-fleet")]
            fleet,
            #[cfg(feature = "dom-proxy-access")]
            proxy_access,
            #[cfg(feature = "dom-share")]
            share,
        })
    }

    /// Stop the retained `KernelHost<Ready>` in reverse-topological LIFO order.
    pub fn stop_kernel_host(&self, timeout: Duration) -> Result<(), DomainError> {
        let host = self
            .kernel_host
            .lock()
            .map_err(|_| {
                DomainError::new(
                    nodectl_kernel::ErrorCode::Internal,
                    "kernel_host lock poisoned",
                )
            })?
            .take();
        if let Some(ready) = host {
            let _stopped = ready.stop(timeout)?;
        }
        Ok(())
    }

    pub fn default_preset_id(&self) -> String {
        self.presets
            .iter()
            .find(|p| p.descriptor().default_active)
            .map(|p| p.descriptor().id)
            .unwrap_or_else(|| "generic".into())
    }

    /// Build full `ApplyHooks` carrying all enabled lifecycle/health/adapter/host ports.
    pub fn apply_hooks(&self, execute_host_units: bool) -> ApplyHooks {
        #[cfg(feature = "http-platform")]
        let shared_nginx_conf = self.store.load_raw_inputs().ok().and_then(|(cfg, _)| {
            if !cfg.shared_console {
                return None;
            }
            let static_root = format!("{}/current", nodectl_http::DEFAULT_ADMIN_STATIC_ROOT);
            let hashes =
                nodectl_http::compute_static_dir_csp_hashes(std::path::Path::new(&static_root));
            Some(nodectl_http::render_shared_nginx_conf(
                &cfg.node.domain,
                &static_root,
                &hashes,
            ))
        });
        #[cfg(not(feature = "http-platform"))]
        let shared_nginx_conf: Option<String> = None;

        ApplyHooks {
            lifecycle: self.lifecycle_contributors.clone(),
            health: self.health_contributors.clone(),
            adapters: self.runtime_adapters.clone(),
            provisioner: Some(Arc::clone(&self.provisioner)),
            systemd: Some(Arc::clone(&self.systemd)),
            shared_nginx_conf,
            execute_host_units,
        }
    }

    /// Execute all registered `RenewHookContributor`s after ACME certificate renewal.
    pub fn run_renew_hooks(&self) -> Result<(), DomainError> {
        let (cfg, _) = self.store.load_raw_inputs()?;
        nodectl_tx::run_renew_hooks(&cfg, &self.renew_hooks)
    }

    #[cfg(feature = "http-platform")]
    pub fn admin_openapi_json(&self) -> Result<String, DomainError> {
        OpenApiComposer::to_json_pretty(&self.http_contributors)
    }

    #[cfg(feature = "http-platform")]
    pub fn build_http_runtime(
        &self,
        origin_policy: OriginPolicy,
        development: bool,
        static_dir: Option<PathBuf>,
    ) -> Arc<HttpRuntime> {
        let descriptors = self.presets.iter().map(|p| p.descriptor()).collect();
        #[cfg(feature = "dom-deploy")]
        let setup_port: Option<Arc<dyn nodectl_contracts::ports::SetupPort>> =
            Some(Arc::clone(&self.deploy) as Arc<dyn nodectl_contracts::ports::SetupPort>);
        #[cfg(not(feature = "dom-deploy"))]
        let setup_port: Option<Arc<dyn nodectl_contracts::ports::SetupPort>> = None;

        #[cfg(feature = "dom-fleet")]
        let (fleet_auth, fleet_forward) = (
            Some(Arc::clone(&self.fleet) as Arc<dyn nodectl_contracts::ports::FleetAuthPort>),
            Some(Arc::clone(&self.fleet) as Arc<dyn nodectl_contracts::ports::FleetForwardPort>),
        );
        #[cfg(not(feature = "dom-fleet"))]
        let (fleet_auth, fleet_forward): (
            Option<Arc<dyn nodectl_contracts::ports::FleetAuthPort>>,
            Option<Arc<dyn nodectl_contracts::ports::FleetForwardPort>>,
        ) = (None, None);

        #[cfg(all(feature = "dom-proxy-access", feature = "dom-deploy"))]
        let policy_reconciler: Option<
            Arc<dyn nodectl_contracts::ports::PolicyReconcilerPort>,
        > = Some(Arc::new(AssembledPolicyReconciler {
            store: self.store.clone(),
            proxy_access: Arc::clone(&self.proxy_access),
            deploy: Arc::clone(&self.deploy),
            lifecycle: self.lifecycle_contributors.clone(),
            health: self.health_contributors.clone(),
            adapters: self.runtime_adapters.clone(),
            provisioner: Arc::clone(&self.provisioner),
            systemd: Arc::clone(&self.systemd),
            static_dir: static_dir.clone(),
            execute_host_units: cfg!(target_os = "linux") && !development,
        }));
        #[cfg(not(all(feature = "dom-proxy-access", feature = "dom-deploy")))]
        let policy_reconciler: Option<
            Arc<dyn nodectl_contracts::ports::PolicyReconcilerPort>,
        > = None;

        let managed_units: Arc<dyn nodectl_contracts::ports::ManagedUnitsPort> =
            Arc::new(StaticManagedUnits::new(self.managed_systemd_units.clone()));
        let openapi_json = self.admin_openapi_json().unwrap_or_else(|_| "{}".into());

        Arc::new(
            HttpRuntime::new(
                self.store.clone(),
                origin_policy,
                development,
                descriptors,
                self.default_preset_id(),
                self.render_contributors.clone(),
                self.lifecycle_contributors.clone(),
                self.health_contributors.clone(),
                self.runtime_adapters.clone(),
                managed_units,
            )
            .with_setup(setup_port)
            .with_systemd(Some(Arc::clone(&self.systemd)))
            .with_provisioner(Some(Arc::clone(&self.provisioner)))
            .with_host_diagnostics(Some(Arc::clone(&self.host_diagnostics_port)))
            .with_self_updater(Some(Arc::clone(&self.self_updater)))
            .with_dns_tls(self.dns_tls.clone())
            .with_fleet(fleet_auth, fleet_forward)
            .with_traffic_meter(Some(Arc::clone(&self.traffic_meter)))
            .with_policy_reconciler(policy_reconciler)
            .with_diagnostics(
                self.module_snapshots.clone(),
                Some(self.host_diagnostics.clone()),
            )
            .with_openapi_json(openapi_json)
            .with_static_dir(static_dir),
        )
    }

    #[cfg(feature = "http-platform")]
    pub fn default_admin_static_root() -> &'static str {
        nodectl_http::DEFAULT_ADMIN_STATIC_ROOT
    }

    #[cfg(feature = "http-platform")]
    pub fn compute_static_dir_csp_hashes(static_dir: &std::path::Path) -> Vec<String> {
        nodectl_http::compute_static_dir_csp_hashes(static_dir)
    }

    #[cfg(feature = "http-platform")]
    pub fn issue_setup_claim(&self) -> Result<String, DomainError> {
        nodectl_http::issue_setup_claim(&self.store)
    }

    #[cfg(feature = "http-platform")]
    pub fn render_admin_service_unit(&self, spec: &AdminUnitSpec) -> String {
        nodectl_http::render_admin_service_unit(spec)
    }

    #[cfg(feature = "http-platform")]
    pub fn render_admin_service_unit_for_version(
        &self,
        spec: &AdminUnitSpec,
        notify_capable: bool,
    ) -> String {
        nodectl_http::render_admin_service_unit_for_version(spec, notify_capable)
    }

    #[cfg(feature = "http-platform")]
    pub fn render_shared_nginx_conf(
        &self,
        expected_host: &str,
        static_root: &str,
        csp_hashes: &[String],
    ) -> String {
        nodectl_http::render_shared_nginx_conf(expected_host, static_root, csp_hashes)
    }

    #[cfg(feature = "http-platform")]
    pub fn admin_install_archive(
        &self,
        archive: &std::path::Path,
        static_root: &std::path::Path,
        execute: bool,
    ) -> Result<nodectl_http::ConsoleInstallPlan, DomainError> {
        nodectl_http::install_from_archive(self.runner.as_ref(), archive, static_root, execute)
    }

    #[cfg(feature = "http-platform")]
    pub fn admin_reset_token(&self, force: bool) -> Result<Option<String>, DomainError> {
        nodectl_http::reset_token(&self.store, force)
    }

    #[cfg(feature = "http-platform")]
    pub fn admin_set_account(&self, username: &str, password: &str) -> Result<String, DomainError> {
        nodectl_http::set_admin_account(&self.store, username, password)
    }

    #[cfg(feature = "http-platform")]
    pub fn admin_router(
        &self,
        allowed_origin: String,
        development: bool,
        static_dir: Option<PathBuf>,
    ) -> (axum::Router, ShutdownCoordinator) {
        let policy = OriginPolicy::parse(&allowed_origin, development);
        let runtime = self.build_http_runtime(policy, development, static_dir);
        let shutdown = runtime.shutdown.clone();
        (
            build_platform_router(runtime, &self.http_contributors),
            shutdown,
        )
    }

    #[cfg(feature = "http-platform")]
    pub async fn serve_admin(
        &self,
        allowed_origin: String,
        development: bool,
        listen: String,
        static_dir: Option<PathBuf>,
        tls_cert: Option<PathBuf>,
        tls_key: Option<PathBuf>,
    ) -> Result<(), DomainError> {
        self.serve_admin_with_hooks(
            allowed_origin,
            development,
            listen,
            static_dir,
            tls_cert,
            tls_key,
            || {},
            || {},
        )
        .await
    }

    #[cfg(feature = "http-platform")]
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_admin_with_hooks(
        &self,
        allowed_origin: String,
        development: bool,
        listen: String,
        static_dir: Option<PathBuf>,
        tls_cert: Option<PathBuf>,
        tls_key: Option<PathBuf>,
        on_ready: impl FnOnce() + Send + 'static,
        on_stopping: impl FnOnce() + Send + 'static,
    ) -> Result<(), DomainError> {
        let tls = match (tls_cert, tls_key) {
            (Some(cert), Some(key)) => Some(nodectl_http::TlsPaths { cert, key }),
            (None, None) => None,
            _ => {
                return Err(DomainError::validation(
                    "both --tls-cert and --tls-key must be specified together",
                ));
            }
        };
        let (router, shutdown) = self.admin_router(allowed_origin, development, static_dir);
        let res = nodectl_http::serve_with_hooks(
            router,
            shutdown,
            nodectl_http::ServerConfig { listen, tls },
            on_ready,
            on_stopping,
        )
        .await;
        let stop_res = self.stop_kernel_host(Duration::from_secs(5));
        res.and(stop_res)
    }

    #[cfg(feature = "dom-share")]
    pub fn share_status(&self) -> serde_json::Value {
        nodectl_dom_share::ShareDomain::access_status(&self.store)
    }

    #[cfg(feature = "dom-share")]
    pub fn share_rotate_token(&self) -> Result<String, DomainError> {
        nodectl_dom_share::ShareDomain::rotate_token(&self.store)
    }

    #[cfg(feature = "dom-share")]
    pub fn share_reveal_token(&self) -> Result<String, DomainError> {
        nodectl_dom_share::ShareDomain::reveal_token(&self.store)
    }

    #[cfg(feature = "dom-share")]
    pub fn share_revoke_token(&self) -> Result<(), DomainError> {
        nodectl_dom_share::ShareDomain::revoke_token(&self.store)
    }

    #[cfg(feature = "dom-share")]
    pub fn share_router(&self) -> (axum::Router, ShutdownCoordinator) {
        let shutdown = ShutdownCoordinator::new();
        let blocking = nodectl_http::BlockingPool::new(shutdown.clone());
        #[cfg(feature = "dom-proxy-access")]
        let enrollment: Option<Arc<dyn nodectl_contracts::ports::EnrollmentPort>> = Some(
            Arc::clone(&self.proxy_access) as Arc<dyn nodectl_contracts::ports::EnrollmentPort>,
        );
        #[cfg(not(feature = "dom-proxy-access"))]
        let enrollment: Option<Arc<dyn nodectl_contracts::ports::EnrollmentPort>> = None;

        #[cfg(feature = "dom-proxy-access")]
        let clients: Option<Arc<dyn nodectl_contracts::ports::ProxyClientLookupPort>> =
            Some(Arc::clone(&self.proxy_access)
                as Arc<dyn nodectl_contracts::ports::ProxyClientLookupPort>);
        #[cfg(not(feature = "dom-proxy-access"))]
        let clients: Option<Arc<dyn nodectl_contracts::ports::ProxyClientLookupPort>> = None;

        let state = Arc::new(nodectl_dom_share::SharePortalState {
            store: self.store.clone(),
            enrollment,
            clients,
            shutdown: shutdown.clone(),
            blocking,
        });
        (nodectl_dom_share::build_share_router(state), shutdown)
    }

    #[cfg(all(feature = "dom-share", unix))]
    pub async fn serve_share(&self, socket_path: &std::path::Path) -> Result<(), DomainError> {
        self.serve_share_with_hooks(socket_path, || {}, || {}).await
    }

    #[cfg(all(feature = "dom-share", unix))]
    pub async fn serve_share_with_hooks(
        &self,
        socket_path: &std::path::Path,
        on_ready: impl FnOnce() + Send + 'static,
        on_stopping: impl FnOnce() + Send + 'static,
    ) -> Result<(), DomainError> {
        let (router, shutdown) = self.share_router();
        let res = nodectl_http::serve_unix_with_hooks(
            router,
            shutdown,
            socket_path,
            on_ready,
            on_stopping,
        )
        .await;
        let stop_res = self.stop_kernel_host(Duration::from_secs(5));
        res.and(stop_res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_cleanly_under_any_feature_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        assert!(!app.shutdown.is_quiescing());
        assert_eq!(app.host_diagnostics.state, "ready");
        assert_eq!(app.host_diagnostics.mode, HostMode::Daemon);
        assert!(
            app.kernel_host.lock().unwrap().is_some(),
            "KernelHost<Ready> must be retained on Assembly"
        );
        assert!(
            app.host_diagnostics
                .topo_order
                .contains(&"sys.store".to_owned())
        );
        app.stop_kernel_host(Duration::from_secs(2)).unwrap();
        assert!(app.kernel_host.lock().unwrap().is_none());
    }

    #[cfg(all(feature = "http-platform", not(feature = "dom-fleet")))]
    #[test]
    fn cold_profile_without_fleet_emits_zero_fleet_or_peer_openapi_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&app.admin_openapi_json().unwrap()).unwrap();
        let paths = doc["paths"].as_object().unwrap();
        for p in paths.keys() {
            assert!(
                !p.starts_with("/fleet") && !p.starts_with("/peer"),
                "removed dom-fleet leaked OpenAPI path {p}"
            );
        }
    }

    #[cfg(all(feature = "http-platform", not(feature = "dom-proxy-access")))]
    #[test]
    fn cold_profile_without_proxy_access_emits_zero_proxy_access_paths_and_units() {
        let tmp = tempfile::tempdir().unwrap();
        let app = Assembly::build(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&app.admin_openapi_json().unwrap()).unwrap();
        let paths = doc["paths"].as_object().unwrap();
        for p in paths.keys() {
            assert!(
                !p.starts_with("/proxy-access"),
                "removed dom-proxy-access leaked OpenAPI path {p}"
            );
        }
        assert!(
            !app.managed_systemd_units
                .contains(&"nodectl-proxy-access".to_owned()),
            "removed dom-proxy-access leaked managed systemd unit"
        );
    }

    #[cfg(all(
        feature = "http-platform",
        feature = "dom-admin",
        feature = "dom-proxy-access",
        feature = "dom-deploy"
    ))]
    #[test]
    fn closed_loop_reconciler_fires_once_per_quota_and_expiry_eviction() {
        use nodectl_contracts::ports::{
            DeviceTrafficEntry, PolicyReconcilerPort, TrafficLedgerView,
        };
        use nodectl_dom_admin::reconciler::{
            PolicyReconcileTracker, ReconcileDecision, ReconcileOutcome,
        };
        use std::{
            collections::BTreeMap,
            sync::atomic::{AtomicUsize, Ordering},
        };

        struct StubTrafficMeter {
            devices: Mutex<BTreeMap<String, DeviceTrafficEntry>>,
        }

        impl StubTrafficMeter {
            fn new() -> Self {
                Self {
                    devices: Mutex::new(BTreeMap::new()),
                }
            }
            fn set(&self, dev: &str, up: u64, down: u64) {
                self.devices.lock().unwrap().insert(
                    dev.to_owned(),
                    DeviceTrafficEntry {
                        up_bytes: up,
                        down_bytes: down,
                        last_active_at: Some(50_000),
                        online: true,
                    },
                );
            }
        }

        impl TrafficMeterPort for StubTrafficMeter {
            fn snapshot(&self, _now_unix: u64) -> TrafficLedgerView {
                TrafficLedgerView {
                    devices: self.devices.lock().unwrap().clone(),
                    ..Default::default()
                }
            }
            fn reset_devices(&self, device_ids: &[String]) -> Result<(), DomainError> {
                let mut g = self.devices.lock().unwrap();
                for id in device_ids {
                    g.remove(id);
                }
                Ok(())
            }
            fn reset_stats(
                &self,
                _scope: Option<&str>,
                _reset_period: Option<&str>,
                _device_ids: Option<&[String]>,
                now_unix: u64,
            ) -> Result<TrafficLedgerView, DomainError> {
                self.devices.lock().unwrap().clear();
                Ok(self.snapshot(now_unix))
            }
            fn collect_once(&self) -> Result<TrafficLedgerView, DomainError> {
                Ok(self.snapshot(50_000))
            }
        }

        struct CountingReconciler {
            proxy_access: Arc<nodectl_dom_proxy_access::ProxyAccessDomain>,
            reconcile_calls: AtomicUsize,
        }

        impl PolicyReconcilerPort for CountingReconciler {
            fn eligible_active_fingerprint(&self, now_unix: u64) -> Result<String, DomainError> {
                self.proxy_access.eligible_active_fingerprint_at(now_unix)
            }

            fn reconcile_policy_evictions(&self) -> Result<bool, DomainError> {
                self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let meter = Arc::new(StubTrafficMeter::new());
        let proxy_access = Arc::new(
            nodectl_dom_proxy_access::ProxyAccessDomain::new(store, None)
                .with_traffic_meter(Some(Arc::clone(&meter) as Arc<dyn TrafficMeterPort>)),
        );
        proxy_access
            .execute_action("enable", &serde_json::json!({}))
            .unwrap();

        let acct_quota = proxy_access
            .execute_action(
                "create_account",
                &serde_json::json!({
                    "username": "alice",
                    "password": "password123",
                    "quota_bytes": 2_048
                }),
            )
            .unwrap()
            .id
            .unwrap();
        let dev_quota = proxy_access
            .register_device(acct_quota, "phone")
            .unwrap()
            .to_string();

        let acct_expiry = proxy_access
            .execute_action(
                "create_account",
                &serde_json::json!({
                    "username": "bob",
                    "password": "password123",
                    "expires_at": 60_000
                }),
            )
            .unwrap()
            .id
            .unwrap();
        let _dev_expiry = proxy_access.register_device(acct_expiry, "laptop").unwrap();

        let reconciler = CountingReconciler {
            proxy_access,
            reconcile_calls: AtomicUsize::new(0),
        };
        let tracker = Arc::new(PolicyReconcileTracker::new(0));
        let run_tick = |now_unix: u64| match tracker.evaluate_tick(&reconciler, now_unix) {
            ReconcileDecision::NoAction(outcome) => outcome,
            ReconcileDecision::Dispatch(permit) => permit.execute(&reconciler),
        };

        // 1. Startup tick establishes baseline without reloading.
        meter.set(&dev_quota, 1_000, 1_000);
        assert_eq!(run_tick(50_000), ReconcileOutcome::BaselineInitialized);
        assert_eq!(reconciler.reconcile_calls.load(Ordering::SeqCst), 0);

        // 2. Traffic remains below quota_bytes (2047 < 2048) -> no reconciliation.
        meter.set(&dev_quota, 1_000, 1_047);
        assert_eq!(run_tick(50_015), ReconcileOutcome::Unchanged);
        assert_eq!(reconciler.reconcile_calls.load(Ordering::SeqCst), 0);

        // 3. Cumulative traffic crosses quota_bytes (2048 >= 2048) -> triggers exactly 1 reconciliation.
        meter.set(&dev_quota, 1_024, 1_024);
        assert_eq!(run_tick(50_030), ReconcileOutcome::Reconciled);
        assert_eq!(reconciler.reconcile_calls.load(Ordering::SeqCst), 1);

        // 4. Subsequent identical ticks do NOT re-trigger.
        assert_eq!(run_tick(50_045), ReconcileOutcome::Unchanged);
        assert_eq!(run_tick(50_060), ReconcileOutcome::Unchanged);
        assert_eq!(reconciler.reconcile_calls.load(Ordering::SeqCst), 1);

        // 5. Clock passes bob's expires_at (60_000) -> triggers exactly 1 more reconciliation.
        assert_eq!(run_tick(60_000), ReconcileOutcome::Reconciled);
        assert_eq!(reconciler.reconcile_calls.load(Ordering::SeqCst), 2);

        // 6. Subsequent identical ticks do NOT re-trigger.
        assert_eq!(run_tick(60_015), ReconcileOutcome::Unchanged);
        assert_eq!(reconciler.reconcile_calls.load(Ordering::SeqCst), 2);
    }
}
