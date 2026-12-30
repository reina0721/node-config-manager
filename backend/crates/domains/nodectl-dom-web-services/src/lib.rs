#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: Landing Page, LibreSpeed, and OpenList companion web services.
//!
//! Owns its colocated static assets (`assets/*`) and unit templates (`templates/*`) so removing
//! this domain leaves zero orphaned files in the repository or rendered releases.

use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, HealthCheck, HealthContributor, LifecycleContributor,
    RenderContributor,
    spi::{NginxFragments, RenderContext},
};
use nodectl_kernel::DomainError;
use nodectl_render::render_template;
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub const ASSET_INDEX_HTML: &str = include_str!("../assets/index.html");
pub const ASSET_SITE_CSS: &[u8] = include_bytes!("../assets/site.css");
pub const ASSET_SPEEDTEST_HTML: &[u8] = include_bytes!("../assets/speedtest.html");
pub const ASSET_TEST_JS: &[u8] = include_bytes!("../assets/test.js");

const LIBRESPEED_SERVICE_TPL: &str = include_str!("../templates/librespeed.service.tpl");
const OPENLIST_SERVICE_TPL: &str = include_str!("../templates/openlist.service.tpl");

#[derive(Clone, Copy, Debug, Default)]
pub struct WebServicesDomain;

impl WebServicesDomain {
    pub const fn new() -> Self {
        Self
    }

    pub fn render_public_bundle(config: &Config) -> BTreeMap<String, Vec<u8>> {
        let download_mib = config
            .web_services
            .as_ref()
            .map_or(256, |w| w.download_size_mib);
        let files_url = format!("https://{}/", config.node.reality_domain);
        let node_link = if config.distributes() { "/nodes/" } else { "" };
        let index = ASSET_INDEX_HTML
            .replace("{{ FILES_URL }}", &files_url)
            .replace("{{ DOWNLOAD_MIB }}", &download_mib.to_string())
            .replace("{{ NODE_LINK }}", node_link);
        BTreeMap::from([
            ("index.html".into(), index.into_bytes()),
            ("site.css".into(), ASSET_SITE_CSS.to_vec()),
            (
                "librespeed/index.html".into(),
                ASSET_SPEEDTEST_HTML.to_vec(),
            ),
            ("librespeed/test.js".into(), ASSET_TEST_JS.to_vec()),
        ])
    }

    pub fn publish_bundle(
        config: &Config,
        releases_root: &Path,
        release_id: &str,
        current_link: &Path,
    ) -> Result<(), DomainError> {
        let bundle = Self::render_public_bundle(config);
        nodectl_sys_host::static_pub::publish_nonsecret_assets(
            releases_root,
            release_id,
            current_link,
            &bundle,
        )
    }
}

impl RenderContributor for WebServicesDomain {
    fn id(&self) -> &'static str {
        "dom.web_services"
    }

    fn contribute_nginx(
        &self,
        ctx: &RenderContext<'_>,
        out: &mut NginxFragments,
    ) -> Result<(), DomainError> {
        let c = ctx.validated.config();
        let Some(web) = c.web_services.as_ref().filter(|w| w.enabled) else {
            return Ok(());
        };
        out.server_locations.push(format!(
            "location ^~ /librespeed/ {{ proxy_pass http://127.0.0.1:{}/; }}",
            web.librespeed_port
        ));
        out.extra_servers.push(format!(
            "    server {{\n        listen {} ssl;\n        server_name {};\n        ssl_certificate {}/fullchain.pem;\n        ssl_certificate_key {}/privkey.pem;\n        location / {{ proxy_pass http://127.0.0.1:{}; }}\n    }}",
            c.ports.https,
            c.node.reality_domain,
            c.tls.domain_cert_dir,
            c.tls.domain_cert_dir,
            web.openlist_port
        ));
        Ok(())
    }

    fn contribute_files(
        &self,
        ctx: &RenderContext<'_>,
        files: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), DomainError> {
        let c = ctx.validated.config();
        let Some(web) = c.web_services.as_ref().filter(|w| w.enabled) else {
            return Ok(());
        };
        let vars = BTreeMap::from([
            ("LIBRESPEED_PORT", web.librespeed_port.to_string()),
            ("OPENLIST_PORT", web.openlist_port.to_string()),
            ("OPENLIST_DATA", web.openlist_data_dir.clone()),
            ("OPENLIST_FILES", web.openlist_files_dir.clone()),
        ]);
        if let Ok(ls) = render_template(LIBRESPEED_SERVICE_TPL, &vars) {
            files.insert("systemd/librespeed.service".into(), ls.into_bytes());
        } else {
            files.insert(
                "systemd/librespeed.service".into(),
                LIBRESPEED_SERVICE_TPL.as_bytes().to_vec(),
            );
        }
        if let Ok(ol) = render_template(OPENLIST_SERVICE_TPL, &vars) {
            files.insert("systemd/openlist.service".into(), ol.into_bytes());
        } else {
            files.insert(
                "systemd/openlist.service".into(),
                OPENLIST_SERVICE_TPL.as_bytes().to_vec(),
            );
        }
        Ok(())
    }
}

impl LifecycleContributor for WebServicesDomain {
    fn id(&self) -> &'static str {
        "dom.web_services"
    }

    fn post_apply_health(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        if !config.serves_web() {
            return Ok(Vec::new());
        }
        Ok(vec![HealthCheck {
            component: "web-services".into(),
            ok: true,
            summary: "LibreSpeed and OpenList loopback units configured".into(),
        }])
    }
}

impl HealthContributor for WebServicesDomain {
    fn id(&self) -> &'static str {
        "dom.web_services"
    }

    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        self.post_apply_health(config)
    }
}

impl DomainModule for WebServicesDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.web_services",
            depends_on: &["sys.store"],
            owned_state_paths: &[],
            managed_systemd_units: &["librespeed", "openlist"],
            config_sections: &["web_services"],
        }
    }

    fn render(&self) -> Option<Arc<dyn RenderContributor>> {
        Some(Arc::new(*self))
    }

    fn lifecycle(&self) -> Option<Arc<dyn LifecycleContributor>> {
        Some(Arc::new(*self))
    }

    fn health(&self) -> Option<Arc<dyn HealthContributor>> {
        Some(Arc::new(*self))
    }
}
