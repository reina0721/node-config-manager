#![forbid(unsafe_code)]

//! Explicit static composition root for `nodectl`.
//!
//! Zero global singletons, zero `ctor`/`inventory` link-time magic.
//! All four quadrants and built-in presets wire deterministically here; compiling with
//! `--no-default-features` proves physical removability of every optional domain leaf.

#[cfg(feature = "dom-admin")]
use nodectl_contracts::{AdminUnitSpec, OriginPolicy};
use nodectl_contracts::{
    DowngradeFloorContributor, LifecycleContributor, PresetProvider, RenderContributor,
    RuntimeAdapter,
    ports::{HostProvisionerPort, KeyGeneratorPort, ProcessRunner, SystemdPort},
};
use nodectl_kernel::{DomainError, ShutdownCoordinator};
use nodectl_sys_host::{HostProcessRunner, HostProvisioner, HostSystemd};
use nodectl_sys_store::ReleaseStore;
use std::{path::PathBuf, sync::Arc};

/// Explicitly assembled immutable application graph.
pub struct Assembly {
    pub store: ReleaseStore,
    pub runner: Arc<dyn ProcessRunner>,
    pub systemd: Arc<dyn SystemdPort>,
    pub provisioner: Arc<dyn HostProvisionerPort>,
    pub shutdown: ShutdownCoordinator,
    pub presets: Vec<Arc<dyn PresetProvider>>,
    pub render_contributors: Vec<Arc<dyn RenderContributor>>,
    pub lifecycle_contributors: Vec<Arc<dyn LifecycleContributor>>,
    pub downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>>,
    pub runtime_adapters: Vec<Arc<dyn RuntimeAdapter>>,
    pub key_generator: Option<Arc<dyn KeyGeneratorPort>>,
    pub dns_tls: Option<Arc<dyn nodectl_contracts::ports::DnsTlsProvisionPort>>,
    #[cfg(feature = "dom-deploy")]
    pub deploy: Arc<nodectl_dom_deploy::DeployDomain>,
    #[cfg(feature = "dom-fleet")]
    pub fleet: Arc<nodectl_dom_fleet::FleetDomain>,
    #[cfg(feature = "dom-proxy-access")]
    pub proxy_access: Arc<nodectl_dom_proxy_access::ProxyAccessDomain>,
}

impl Assembly {
    #[allow(unused_mut)]
    pub fn build(config_dir: PathBuf, state_dir: PathBuf) -> Result<Self, DomainError> {
        let store = ReleaseStore::new(config_dir, state_dir)?;
        let runner: Arc<dyn ProcessRunner> = Arc::new(HostProcessRunner);
        let systemd: Arc<dyn SystemdPort> = Arc::new(HostSystemd::new());
        let provisioner: Arc<dyn HostProvisionerPort> = Arc::new(HostProvisioner::new());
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

        let mut render_contributors: Vec<Arc<dyn RenderContributor>> = Vec::new();
        let mut lifecycle_contributors: Vec<Arc<dyn LifecycleContributor>> = Vec::new();
        let mut downgrade_floors: Vec<Arc<dyn DowngradeFloorContributor>> = Vec::new();

        #[cfg(feature = "dom-catalogue")]
        {
            let dom = Arc::new(nodectl_dom_catalogue::CatalogueDomain::new());
            render_contributors.push(Arc::clone(&dom) as Arc<dyn RenderContributor>);
            lifecycle_contributors.push(dom as Arc<dyn LifecycleContributor>);
        }
        #[cfg(feature = "dom-egress")]
        {
            let dom = Arc::new(nodectl_dom_egress::EgressDomain::new());
            render_contributors.push(dom as Arc<dyn RenderContributor>);
        }
        #[cfg(feature = "dom-cn-warp")]
        {
            let dom = Arc::new(nodectl_dom_cn_warp::CnWarpDomain::new());
            render_contributors.push(Arc::clone(&dom) as Arc<dyn RenderContributor>);
            lifecycle_contributors.push(Arc::clone(&dom) as Arc<dyn LifecycleContributor>);
            downgrade_floors.push(dom as Arc<dyn DowngradeFloorContributor>);
        }
        #[cfg(feature = "dom-web-services")]
        {
            let dom = Arc::new(nodectl_dom_web_services::WebServicesDomain::new());
            render_contributors.push(Arc::clone(&dom) as Arc<dyn RenderContributor>);
            lifecycle_contributors.push(dom as Arc<dyn LifecycleContributor>);
        }
        #[cfg(feature = "dom-share")]
        {
            let dom = Arc::new(nodectl_dom_share::ShareDomain::new());
            render_contributors.push(Arc::clone(&dom) as Arc<dyn RenderContributor>);
            lifecycle_contributors.push(dom as Arc<dyn LifecycleContributor>);
        }

        let mut runtime_adapters: Vec<Arc<dyn RuntimeAdapter>> = Vec::new();
        #[cfg(feature = "int-proxy-adapters")]
        {
            runtime_adapters.push(Arc::new(nodectl_int_proxy_adapters::TuicAdapter));
            runtime_adapters.push(Arc::new(nodectl_int_proxy_adapters::MtprotoAdapter));
            runtime_adapters.push(Arc::new(nodectl_int_proxy_adapters::AmneziawgAdapter));
            runtime_adapters.push(Arc::new(nodectl_int_proxy_adapters::MasqueAdapter));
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
                )))
            }
            #[cfg(not(feature = "int-infra"))]
            {
                None
            }
        };

        #[cfg(feature = "dom-deploy")]
        let deploy = Arc::new(
            nodectl_dom_deploy::DeployDomain::new(
                store.clone(),
                presets.clone(),
                downgrade_floors.clone(),
                render_contributors.clone(),
                key_generator.clone(),
                Some(Arc::clone(&network)),
                Some(Arc::clone(&provisioner)),
                Some(Arc::clone(&systemd)),
            )
            .with_dns_tls(dns_tls.clone()),
        );

        #[cfg(feature = "dom-proxy-access")]
        let proxy_access = {
            #[cfg(feature = "dom-deploy")]
            let upgrade_port: Option<
                Arc<dyn nodectl_contracts::ports::UpgradeStatusPort>,
            > = Some(Arc::clone(&deploy) as Arc<dyn nodectl_contracts::ports::UpgradeStatusPort>);
            #[cfg(not(feature = "dom-deploy"))]
            let upgrade_port = None;

            let dom = Arc::new(nodectl_dom_proxy_access::ProxyAccessDomain::new(
                store.clone(),
                upgrade_port,
            ));
            lifecycle_contributors.push(Arc::clone(&dom) as Arc<dyn LifecycleContributor>);
            downgrade_floors.push(Arc::clone(&dom) as Arc<dyn DowngradeFloorContributor>);
            dom
        };

        #[cfg(feature = "dom-fleet")]
        let fleet = Arc::new(nodectl_dom_fleet::FleetDomain::new(
            store.clone(),
            Arc::clone(&runner),
        ));

        Ok(Self {
            store,
            runner,
            systemd,
            provisioner,
            shutdown,
            presets,
            render_contributors,
            lifecycle_contributors,
            downgrade_floors,
            runtime_adapters,
            key_generator,
            dns_tls,
            #[cfg(feature = "dom-deploy")]
            deploy,
            #[cfg(feature = "dom-fleet")]
            fleet,
            #[cfg(feature = "dom-proxy-access")]
            proxy_access,
        })
    }

    pub fn default_preset_id(&self) -> String {
        self.presets
            .iter()
            .find(|p| p.descriptor().default_active)
            .map(|p| p.descriptor().id)
            .unwrap_or_else(|| "generic".into())
    }

    #[cfg(feature = "dom-admin")]
    pub fn build_admin_state(
        &self,
        origin_policy: OriginPolicy,
        development: bool,
        static_dir: Option<PathBuf>,
    ) -> Arc<nodectl_dom_admin::AdminAppState> {
        let descriptors = self.presets.iter().map(|p| p.descriptor()).collect();
        #[cfg(feature = "dom-deploy")]
        let setup_port: Option<Arc<dyn nodectl_contracts::ports::SetupPort>> =
            Some(Arc::clone(&self.deploy) as Arc<dyn nodectl_contracts::ports::SetupPort>);
        #[cfg(not(feature = "dom-deploy"))]
        let setup_port: Option<Arc<dyn nodectl_contracts::ports::SetupPort>> = None;

        Arc::new(
            nodectl_dom_admin::AdminAppState::new(
                self.store.clone(),
                origin_policy,
                development,
                descriptors,
                self.default_preset_id(),
                self.render_contributors.clone(),
            )
            .with_setup(setup_port)
            .with_systemd(Some(Arc::clone(&self.systemd)))
            .with_provisioner(Some(Arc::clone(&self.provisioner)))
            .with_dns_tls(self.dns_tls.clone())
            .with_static_dir(static_dir),
        )
    }

    #[cfg(feature = "dom-admin")]
    pub fn default_admin_static_root() -> &'static str {
        nodectl_dom_admin::install::DEFAULT_ADMIN_STATIC_ROOT
    }

    #[cfg(feature = "dom-admin")]
    pub fn issue_setup_claim(&self) -> Result<String, DomainError> {
        nodectl_dom_admin::auth::issue_setup_claim(&self.store)
    }

    #[cfg(feature = "dom-admin")]
    pub fn render_admin_service_unit(&self, spec: &AdminUnitSpec) -> String {
        nodectl_dom_admin::install::render_admin_service_unit(spec)
    }

    #[cfg(feature = "dom-admin")]
    pub fn admin_install_archive(
        &self,
        archive: &std::path::Path,
        static_root: &std::path::Path,
        execute: bool,
    ) -> Result<nodectl_dom_admin::ConsoleInstallPlan, DomainError> {
        nodectl_dom_admin::install::install_from_archive(
            self.runner.as_ref(),
            archive,
            static_root,
            execute,
        )
    }

    #[cfg(feature = "dom-admin")]
    pub fn admin_reset_token(&self, force: bool) -> Result<Option<String>, DomainError> {
        nodectl_dom_admin::auth::reset_token(&self.store, force)
    }

    #[cfg(feature = "dom-admin")]
    pub fn admin_set_account(&self, username: &str, password: &str) -> Result<String, DomainError> {
        nodectl_dom_admin::auth::set_admin_account(&self.store, username, password)
    }

    #[cfg(feature = "dom-admin")]
    pub fn admin_openapi_json(&self) -> Result<String, DomainError> {
        nodectl_dom_admin::AdminApiDoc::to_json_pretty().map_err(|e| {
            DomainError::new(nodectl_kernel::ErrorCode::Internal, "serialize OpenAPI")
                .with_source(e)
        })
    }

    #[cfg(feature = "dom-admin")]
    pub fn admin_router(
        &self,
        allowed_origin: String,
        development: bool,
        static_dir: Option<PathBuf>,
    ) -> (axum::Router, ShutdownCoordinator) {
        let policy = OriginPolicy::parse(&allowed_origin, development);
        let state = self.build_admin_state(policy, development, static_dir);
        let shutdown = state.shutdown.clone();
        (nodectl_dom_admin::build_router(state), shutdown)
    }

    #[cfg(feature = "dom-admin")]
    pub async fn serve_admin(
        &self,
        allowed_origin: String,
        development: bool,
        listen: String,
        static_dir: Option<PathBuf>,
        tls_cert: Option<PathBuf>,
        tls_key: Option<PathBuf>,
    ) -> Result<(), DomainError> {
        let tls = match (tls_cert, tls_key) {
            (Some(cert), Some(key)) => Some(nodectl_dom_admin::TlsPaths { cert, key }),
            (None, None) => None,
            _ => {
                return Err(DomainError::validation(
                    "both --tls-cert and --tls-key must be specified together",
                ));
            }
        };
        let (router, shutdown) = self.admin_router(allowed_origin, development, static_dir);
        nodectl_dom_admin::server::serve(
            router,
            shutdown,
            nodectl_dom_admin::ServerConfig { listen, tls },
        )
        .await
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
    pub fn share_revoke_token(&self) -> Result<(), DomainError> {
        nodectl_dom_share::ShareDomain::revoke_token(&self.store)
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
    }
}
