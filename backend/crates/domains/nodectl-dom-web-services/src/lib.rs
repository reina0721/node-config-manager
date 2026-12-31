#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: Landing Page, LibreSpeed, and OpenList companion web services.
//!
//! Owns its colocated static assets (`assets/*`) and unit templates (`templates/*`) so removing
//! this domain leaves zero orphaned files in the repository or rendered releases.

pub mod dto;
pub mod http;

pub use dto::{
    NginxCertificatesSummary, NginxOverviewResponse, NginxReloadResponse, NginxRenderedQuery,
    NginxRenderedResponse, NginxSitesCommitRequest, NginxSitesCommitResponse, NginxTestRequest,
    NginxTestResponse,
};
pub use http::{WebServicesApiDoc, WebServicesHttpContributor};

use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, HealthCheck, HealthContributor, LifecycleContributor,
    RenderContributor,
    spi::{NginxFragments, RenderContext},
};
use nodectl_kernel::DomainError;
use nodectl_render::render_template;
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub const PUBLIC_ROOT: &str = "/var/www/nodectl-services";
const SHARE_SOCKET: &str = "/run/nodectl-share/api.sock";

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

    fn https_port_suffix(port: u16) -> String {
        if port == 443 {
            String::new()
        } else {
            format!(":{port}")
        }
    }

    pub fn render_public_bundle(config: &Config) -> Result<BTreeMap<String, Vec<u8>>, DomainError> {
        let download_mib = config
            .web_services
            .as_ref()
            .map_or(256, |w| w.download_size_mib);
        let port = Self::https_port_suffix(config.ports.https);
        let vars = BTreeMap::from([
            (
                "FILES_URL",
                format!("https://{}{port}/", config.node.reality_domain),
            ),
            ("DOWNLOAD_MIB", download_mib.to_string()),
            (
                "SHOW_NODE_LINK",
                if config.distributes() { "1" } else { "" }.into(),
            ),
        ]);
        let index = render_template(ASSET_INDEX_HTML, &vars)?;
        Ok(BTreeMap::from([
            ("index.html".into(), index.into_bytes()),
            ("site.css".into(), ASSET_SITE_CSS.to_vec()),
            ("speedtest.html".into(), ASSET_SPEEDTEST_HTML.to_vec()),
            ("test.js".into(), ASSET_TEST_JS.to_vec()),
        ]))
    }

    pub fn publish_bundle(
        config: &Config,
        releases_root: &Path,
        release_id: &str,
        current_link: &Path,
    ) -> Result<(), DomainError> {
        let bundle = Self::render_public_bundle(config)?;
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
        if nodectl_render::edge_sites_enabled(ctx.template_version) {
            return Ok(());
        }
        let c = ctx.validated.config();
        let Some(web) = c.web_services.as_ref().filter(|w| w.enabled) else {
            return Ok(());
        };

        out.exclude_primary_domains
            .push(c.node.reality_domain.clone());
        out.force_safe_log_format = true;
        out.http_limits.push(
            "limit_conn_zone $binary_remote_addr zone=website_connections:10m;\n    limit_req_zone $binary_remote_addr zone=website_auth:10m rate=2r/s;"
                .into(),
        );

        out.server_locations.push(format!(
            r#"location = / {{ root {PUBLIC_ROOT}/current; try_files /index.html =404; default_type text/html; }}
        location = /site.css {{ alias {PUBLIC_ROOT}/current/site.css; default_type text/css; }}
        location = /librespeed/ {{ root {PUBLIC_ROOT}/current; try_files /speedtest.html =404; default_type text/html; add_header Cache-Control no-store always; }}
        location = /librespeed/test.js {{ alias {PUBLIC_ROOT}/current/test.js; default_type application/javascript; }}
        location = /librespeed/getIP.php {{ return 404; }}
        location = /librespeed/getIP {{ return 404; }}
        location = /librespeed/backend/getIP.php {{ return 404; }}
        location = /librespeed/backend/getIP {{ return 404; }}
        location ^~ /librespeed/ {{
            limit_conn website_connections 32;
            limit_conn_status 429;
            proxy_pass http://127.0.0.1:{librespeed_port};
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_max_temp_file_size 0;
            client_max_body_size 64m;
            client_body_timeout 60s;
            proxy_read_timeout 60s;
            proxy_send_timeout 60s;
            gzip off;
            add_header Cache-Control no-store always;
        }}
        location = /downloads/test.bin {{
            limit_conn website_connections 8;
            limit_conn_status 429;
            alias {PUBLIC_ROOT}/downloads/test.bin;
            gzip off;
            max_ranges 1;
            add_header Content-Disposition 'attachment; filename="test.bin"';
        }}"#,
            librespeed_port = web.librespeed_port
        ));

        let files_share = if c.distributes() {
            let port = Self::https_port_suffix(c.ports.https);
            let mut routes = format!(
                "location = /nodes/ {{ return 302 https://{}{port}/nodes/; }}\n        location ^~ /nodes/ {{ return 404; }}",
                c.node.domain
            );
            for format in ["xray", "mihomo"] {
                routes.push_str(&format!(
                    "\n        location = /nodes/sub/{format} {{\n            limit_req zone=node_distribution burst=10 nodelay;\n            limit_conn node_distribution_connections 10;\n            proxy_pass http://unix:{SHARE_SOCKET};\n            proxy_set_header Host $host;\n            proxy_set_header X-Forwarded-Proto https;\n        }}"
                ));
            }
            routes
        } else {
            String::new()
        };

        let server_tpl = format!(
            r#"    server {{
{{{{ DOMAIN_LISTEN }}}}
        server_name {reality_domain};
        error_log /dev/null;
        ssl_certificate {{{{ DOMAIN_CERT }}}}/fullchain.pem;
        ssl_certificate_key {{{{ DOMAIN_CERT }}}}/privkey.pem;
        {{{{ ALT_SVC }}}}
        {files_share}
{{{{ TRANSPORT_ROUTES }}}}
        location / {{
            if (-f /var/lib/nodectl-web-guard/active) {{ return 503; }}
            limit_conn website_connections 32;
            limit_conn_status 429;
            proxy_pass http://127.0.0.1:{openlist_port};
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            client_max_body_size 0;
            client_body_timeout 1h;
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_max_temp_file_size 0;
            proxy_read_timeout 1h;
            proxy_send_timeout 1h;
            add_header Referrer-Policy no-referrer always;
            add_header X-Content-Type-Options nosniff always;
            location ~ ^/(d|p|ad|ap|ae|sd|sad|dav|s3)(/|$) {{
                if (-f /var/lib/nodectl-web-guard/active) {{ return 503; }}
                proxy_pass http://127.0.0.1:{openlist_port};
                proxy_hide_header Content-Disposition;
                add_header Content-Disposition attachment always;
                add_header Content-Security-Policy "sandbox; default-src 'none'; frame-ancestors 'none'" always;
                add_header X-Content-Type-Options nosniff always;
                add_header Referrer-Policy no-referrer always;
            }}
            location ~ ^/api/auth/(login|login/hash|login/ldap)$ {{
                if (-f /var/lib/nodectl-web-guard/active) {{ return 503; }}
                proxy_pass http://127.0.0.1:{openlist_port};
                limit_req zone=website_auth burst=5 nodelay;
                limit_req_status 429;
            }}
        }}
    }}"#,
            reality_domain = c.node.reality_domain,
            openlist_port = web.openlist_port
        );
        out.extra_server_templates.push(server_tpl);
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

        for (name, bytes) in Self::render_public_bundle(c)? {
            files.insert(format!("website/{name}"), bytes);
        }

        files.insert(
            "web/librespeed.toml".into(),
            format!(
                "bind_address=\"127.0.0.1\"\nlisten_port={}\nurl_base=\"/librespeed\"\nproxyprotocol_port=0\nserver_lat=1\nserver_lng=1\ndatabase_type=\"none\"\nstatistics_password=\"\"\nredact_ip_addresses=true\nenable_tls=false\nenable_http2=false\n",
                web.librespeed_port
            )
            .into_bytes(),
        );

        files.insert(
            "systemd/librespeed.service".into(),
            LIBRESPEED_SERVICE_TPL.as_bytes().to_vec(),
        );

        let vars = BTreeMap::from([
            ("OPENLIST_DATA", web.openlist_data_dir.clone()),
            ("OPENLIST_FILES", web.openlist_files_dir.clone()),
        ]);
        let openlist_unit = render_template(OPENLIST_SERVICE_TPL, &vars)?;
        files.insert(
            "systemd/openlist.service".into(),
            openlist_unit.into_bytes(),
        );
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
        let published = Path::new(PUBLIC_ROOT).join("current/index.html").is_file();
        let (check_id, summary) = if published {
            (
                "web_services_published",
                "Network Lab camouflage site, LibreSpeed, and OpenList published",
            )
        } else {
            (
                "web_services_configured",
                "LibreSpeed and OpenList loopback units configured",
            )
        };
        Ok(vec![
            HealthCheck::new("web-services", true, summary).with_check_id(check_id),
        ])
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
            config_sections: &["web_services", "edge"],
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

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        Secrets, ValidatedConfig,
        config::{
            Clients, Distribution, Node, Ports, Reality, Runtime, Tls, Transport, Warp,
            WebServices, Website, Ws, Xhttp,
        },
    };
    use utoipa::OpenApi;

    fn sample_config(distributes: bool) -> (Config, Secrets) {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "speedtest.example.com".into(),
                aliases: vec![],
                reality_domain: "files.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: "2001:db8::10".into(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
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
                domain_cert_dir: "/etc/ssl/dmit/domain".into(),
                ip_cert_dir: "/etc/ssl/dmit/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec!["/.well-known/".into()],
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
            distribution: Some(Distribution {
                enabled: distributes,
                ..Default::default()
            }),
            cn_warp: None,
            web_services: Some(WebServices::default_managed(true)),
            management: None,
            auth_portal: None,
            shared_console: true,
            preset: Some("dmit".into()),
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
        (cfg, secrets)
    }

    #[test]
    fn renders_network_lab_camouflage_files_and_full_nginx_routes() {
        let (cfg, secrets) = sample_config(true);
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors: Vec<Arc<dyn RenderContributor>> =
            vec![Arc::new(WebServicesDomain::new())];
        let files = nodectl_render::render_files(&validated, &contributors, "5").unwrap();

        let index_html = String::from_utf8(files["website/index.html"].clone()).unwrap();
        assert!(index_html.contains("Network Lab"));
        assert!(index_html.contains("https://files.example.com/"));
        assert!(index_html.contains("256 MiB"));
        assert!(index_html.contains("<a href=\"/nodes/\">"));
        assert!(files.contains_key("website/site.css"));
        assert!(files.contains_key("website/speedtest.html"));
        assert!(files.contains_key("website/test.js"));

        let ls_toml = String::from_utf8(files["web/librespeed.toml"].clone()).unwrap();
        assert!(ls_toml.contains("bind_address=\"127.0.0.1\""));
        assert!(ls_toml.contains("listen_port=8989"));
        assert!(ls_toml.contains("url_base=\"/librespeed\""));

        let nginx = String::from_utf8(files["nginx.conf"].clone()).unwrap();
        // Primary server excludes reality_domain and serves Network Lab camouflage landing page!
        assert!(nginx.contains("server_name speedtest.example.com;"));
        assert!(!nginx.contains("server_name files.example.com speedtest.example.com;"));
        assert!(nginx.contains(
            "location = / { root /var/www/nodectl-services/current; try_files /index.html =404;"
        ));
        assert!(nginx.contains("location = /librespeed/getIP.php { return 404; }"));
        assert!(nginx.contains("proxy_pass http://127.0.0.1:8989;"));
        assert!(!nginx.contains("proxy_pass http://127.0.0.1:8989/;"));
        assert!(nginx.contains("location = /downloads/test.bin"));
        // Secondary server for reality_domain keeps H2/H3/IPv6, TRANSPORT_ROUTES, and OpenList hardening!
        assert!(nginx.contains("server_name files.example.com;"));
        assert!(
            nginx.contains("limit_conn_zone $binary_remote_addr zone=website_connections:10m;")
        );
        assert!(nginx.contains("limit_req zone=website_auth burst=5 nodelay;"));
        assert!(nginx.contains("proxy_pass http://127.0.0.1:5244;"));
        assert!(nginx.contains(
            "Content-Security-Policy \"sandbox; default-src 'none'; frame-ancestors 'none'\""
        ));
        // Both server blocks carry XHTTP/WS transport routes!
        assert_eq!(
            nginx
                .matches("/assets/modules/6b91d4e8a37fc205/stream/")
                .count(),
            2
        );
    }

    #[test]
    fn v8_skips_legacy_nginx_fragments_and_exposes_all_4_openapi_endpoints() {
        let (cfg, secrets) = sample_config(true);
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors: Vec<Arc<dyn RenderContributor>> =
            vec![Arc::new(WebServicesDomain::new())];
        let files = nodectl_render::render_files(&validated, &contributors, "8").unwrap();
        let nginx = String::from_utf8(files["nginx.conf"].clone()).unwrap();
        assert!(nginx.contains("server_name speedtest.example.com;"));
        assert!(nginx.contains("server_name files.example.com;"));
        assert!(!nginx.contains("alias "));

        let doc = WebServicesApiDoc::openapi();
        for path in [
            "/web/nginx/overview",
            "/web/nginx/sites/commit",
            "/web/nginx/rendered",
            "/web/nginx/test",
            "/web/nginx/reload",
        ] {
            assert!(
                doc.paths.paths.contains_key(path),
                "OpenAPI missing expected path {path}"
            );
        }
    }

    #[test]
    fn reorder_sites_edit_reorders_compiled_nginx_server_blocks() {
        use nodectl_contracts::edge::{
            EdgeEdit, apply_edge_edits, materialize_legacy_v1_into_edge, seed_edge_site_uuid,
        };

        let (mut cfg, secrets) = sample_config(true);
        materialize_legacy_v1_into_edge(&mut cfg);
        let primary_id = seed_edge_site_uuid("primary");
        let companion_id = seed_edge_site_uuid("companion-openlist");
        let ip_default_id = seed_edge_site_uuid("ip-default");

        apply_edge_edits(
            &mut cfg,
            &[EdgeEdit::ReorderSites {
                order: vec![companion_id, primary_id, ip_default_id],
            }],
        )
        .unwrap();

        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors: Vec<Arc<dyn RenderContributor>> =
            vec![Arc::new(WebServicesDomain::new())];
        let files = nodectl_render::render_files(&validated, &contributors, "8").unwrap();
        let nginx = String::from_utf8(files["nginx.conf"].clone()).unwrap();

        let companion_pos = nginx
            .find("server_name files.example.com;")
            .expect("companion server block");
        let primary_pos = nginx
            .find("server_name speedtest.example.com;")
            .expect("primary server block");
        assert!(
            companion_pos < primary_pos,
            "reordered companion site must appear before primary site"
        );
        assert_eq!(nginx.matches("quic reuseport").count(), 2);
    }
}
