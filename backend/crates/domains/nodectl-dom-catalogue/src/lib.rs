#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: multi-protocol inbound/host/group catalogue.
//!
//! Zero direct dependencies on sibling domain crates; plugs into `nodectl-render`
//! via `RenderContributor` and `nodectl-http` via `CatalogueHttpContributor`.

pub mod dto;
pub mod http;

pub use http::{CatalogueApiDoc, CatalogueHttpContributor};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, LifecycleContributor, RenderContributor, Secrets,
    catalogue::{
        Listener, Protocol, Transport, derive_inbound_password, derive_inbound_secret_bytes,
        derive_inbound_ss2022_key, derive_inbound_uuid,
    },
    ports::{KeyGeneratorPort, ProxyClientLookupPort},
    spi::{NginxFragments, RenderContext},
};
use nodectl_kernel::DomainError;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct CatalogueDomain {
    pub clients: Option<Arc<dyn ProxyClientLookupPort>>,
    pub key_generator: Option<Arc<dyn KeyGeneratorPort>>,
}

impl CatalogueDomain {
    pub fn new() -> Self {
        Self {
            clients: None,
            key_generator: None,
        }
    }

    pub fn with_clients(clients: Option<Arc<dyn ProxyClientLookupPort>>) -> Self {
        Self {
            clients,
            key_generator: None,
        }
    }

    pub fn with_key_generator(mut self, key_generator: Option<Arc<dyn KeyGeneratorPort>>) -> Self {
        self.key_generator = key_generator;
        self
    }

    /// Derive deterministic per-inbound secret material without persisting duplicate secrets.
    pub fn derive_listener_secret(secrets: &Secrets, inbound_id: Uuid, purpose: &str) -> Vec<u8> {
        derive_inbound_secret_bytes(secrets, inbound_id, purpose).to_vec()
    }

    /// Derive deterministic WireGuard / AmneziaWG x25519 keypair from master secret + inbound ID.
    pub fn derive_wireguard_keys(secrets: &Secrets, inbound_id: Uuid) -> (String, String) {
        let digest = Self::derive_listener_secret(secrets, inbound_id, "wireguard-key");
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&digest[..32]);
        let secret = x25519_dalek::StaticSecret::from(raw);
        let public = x25519_dalek::PublicKey::from(&secret);
        (
            URL_SAFE_NO_PAD.encode(secret.to_bytes()),
            URL_SAFE_NO_PAD.encode(public.as_bytes()),
        )
    }

    /// Collect dependency closure for cross-node/local resource copying (pure graph traversal).
    pub fn copy_closure(config: &Config, requested_groups: &[Uuid]) -> BTreeSet<Uuid> {
        let mut selected = BTreeSet::new();
        let Some(m) = &config.management else {
            return selected;
        };
        for group_id in requested_groups {
            if let Some(group) = m.groups.get(group_id) {
                selected.extend(group.inbounds.iter().copied());
                for host_id in &group.hosts {
                    if let Some(host) = m.hosts.get(host_id)
                        && let Ok(ib_id) = Uuid::parse_str(&host.inbound)
                    {
                        selected.insert(ib_id);
                    }
                }
            }
        }
        selected
    }
}

impl RenderContributor for CatalogueDomain {
    fn id(&self) -> &'static str {
        "dom.catalogue"
    }

    fn contribute_nginx(
        &self,
        ctx: &RenderContext<'_>,
        out: &mut NginxFragments,
    ) -> Result<(), DomainError> {
        if nodectl_render::unified_inbounds_enabled(ctx.template_version) {
            return Ok(());
        }
        let Some(m) = &ctx.validated.config().management else {
            return Ok(());
        };
        for (id, ib) in &m.inbounds {
            if !ib.enabled || !ib.uses_nginx() {
                continue;
            }
            let Some(stack) = ib.checked_stack() else {
                continue;
            };
            let socket = format!("/tmp/nodectl-ib-{}.sock", id.simple());
            let block = match stack.transport {
                Transport::Xhttp => format!(
                    "        location ^~ {} {{ grpc_pass grpc://unix:{}; }}",
                    ib.path, socket
                ),
                Transport::Ws | Transport::Httpupgrade => format!(
                    "        location = {} {{ proxy_pass http://unix:{}; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection \"upgrade\"; }}",
                    ib.path, socket
                ),
                _ => continue,
            };
            out.transport_routes.push(block);
        }
        Ok(())
    }

    fn contribute_xray(
        &self,
        ctx: &RenderContext<'_>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        if nodectl_render::unified_inbounds_enabled(ctx.template_version) {
            return Ok(());
        }
        let Some(m) = &ctx.validated.config().management else {
            return Ok(());
        };
        let secrets = ctx.validated.secrets();
        let stats_enabled = nodectl_render::xray_stats_enabled(ctx.template_version);
        let inbounds = xray_json["inbounds"].as_array_mut();
        let Some(inbounds) = inbounds else {
            return Ok(());
        };
        for (id, ib) in &m.inbounds {
            if !ib.enabled {
                continue;
            }
            let Some(stack) = ib.checked_stack() else {
                continue;
            };
            // External runtime adapters (TUIC/MTProto) run outside core Xray.
            if matches!(ib.protocol, Protocol::Tuic | Protocol::Mtproto) {
                continue;
            }
            let tag = format!("managed-{}", id.simple());
            let settings = match ib.protocol {
                Protocol::Vless => {
                    let mut client = json!({ "id": derive_inbound_uuid(secrets, *id).to_string() });
                    if stats_enabled {
                        client["email"] = json!(format!("node-default:{tag}"));
                        client["level"] = json!(0);
                    }
                    json!({
                        "clients": [client],
                        "decryption": "none"
                    })
                }
                Protocol::Vmess => {
                    json!({ "id": derive_inbound_uuid(secrets, *id).to_string() })
                }
                Protocol::Trojan | Protocol::Hysteria2 => {
                    json!({ "password": derive_inbound_password(secrets, *id) })
                }
                Protocol::Shadowsocks => json!({
                    "method": "chacha20-ietf-poly1305",
                    "password": derive_inbound_password(secrets, *id)
                }),
                Protocol::Shadowsocks2022 => json!({
                    "method": "2022-blake3-aes-128-gcm",
                    "password": derive_inbound_ss2022_key(secrets, *id)
                }),
                _ => {
                    let secret_hex =
                        hex::encode(&Self::derive_listener_secret(secrets, *id, "client")[..16]);
                    json!({ "id": secret_hex })
                }
            };
            let mut node = json!({
                "tag": tag,
                "protocol": format!("{:?}", ib.protocol).to_ascii_lowercase(),
                "settings": settings,
                "streamSettings": { "network": format!("{:?}", stack.transport).to_ascii_lowercase() }
            });
            match stack.listener {
                Listener::SharedHttps => {
                    node["listen"] = json!(format!("/tmp/nodectl-ib-{}.sock,0660", id.simple()));
                }
                Listener::Dedicated => {
                    if ib.port == 0
                        && let Some(sock) = ib.uds_socket.as_deref().filter(|s| !s.is_empty())
                    {
                        node["listen"] = json!(format!("{sock},0660"));
                    } else {
                        let listen_addr = ib.listen.as_deref().unwrap_or("0.0.0.0");
                        node["listen"] = json!(listen_addr);
                        node["port"] = json!(ib.port);
                    }
                }
                Listener::Fallback | Listener::Namespace => {}
            }
            if stats_enabled && ib.sniffing != Some(false) {
                node["sniffing"] = json!({
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                });
            }
            inbounds.push(node);
        }
        Ok(())
    }
}

impl LifecycleContributor for CatalogueDomain {
    fn id(&self) -> &'static str {
        "dom.catalogue"
    }
}

impl DomainModule for CatalogueDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.catalogue",
            depends_on: &["sys.store"],
            owned_state_paths: &[],
            managed_systemd_units: &[],
            config_sections: &["management"],
        }
    }

    fn render(&self) -> Option<Arc<dyn RenderContributor>> {
        Some(Arc::new(self.clone()))
    }

    fn lifecycle(&self) -> Option<Arc<dyn LifecycleContributor>> {
        Some(Arc::new(self.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        ValidatedConfig,
        catalogue::{Catalogue, Inbound, Security, SubSortMode},
        config::{
            Clients, Node, Ports, Reality, Runtime, Tls, Transport as CfgTransport, Warp, Website,
            Ws, Xhttp,
        },
    };
    use std::collections::BTreeMap;

    fn sample_validated_with_managed_inbounds() -> ValidatedConfig {
        let mut fp = BTreeMap::new();
        fp.insert("chrome".into(), 5);
        let ib_default_sniff = "11111111-1111-4111-8111-111111111111".parse().unwrap();
        let ib_no_sniff = "22222222-2222-4222-8222-222222222222".parse().unwrap();
        let mut cat = Catalogue {
            sub_sort_mode: SubSortMode::InboundGrouped,
            ..Default::default()
        };
        cat.inbounds.insert(
            ib_default_sniff,
            Inbound {
                remark: "vless-managed".into(),
                protocol: Protocol::Vless,
                path: "/assets/custom/stream/".into(),
                port: 0,
                enabled: true,
                transport: Some(Transport::Xhttp),
                security: Some(Security::Tls),
                listener: Some(Listener::SharedHttps),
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
            },
        );
        cat.inbounds.insert(
            ib_no_sniff,
            Inbound {
                remark: "trojan-no-sniff".into(),
                protocol: Protocol::Trojan,
                path: String::new(),
                port: 10443,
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
                sniffing: Some(false),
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
            },
        );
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
            management: Some(cat),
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
        ValidatedConfig::try_new(cfg, secrets).unwrap()
    }

    #[test]
    fn contribute_xray_preserves_v5_parity_and_enables_v6_stats_and_sniffing() {
        let validated = sample_validated_with_managed_inbounds();
        let domain = Arc::new(CatalogueDomain::new());
        let contributors: Vec<Arc<dyn RenderContributor>> = vec![domain];

        let v5 = nodectl_render::render_xray(&validated, &contributors, "5").unwrap();
        let v5_inbounds = v5["inbounds"].as_array().unwrap();
        let v5_vless = v5_inbounds
            .iter()
            .find(|ib| ib["tag"] == "managed-11111111111141118111111111111111")
            .unwrap();
        assert!(v5_vless.get("sniffing").is_none());
        assert!(v5_vless["settings"]["clients"][0].get("email").is_none());

        let v6 = nodectl_render::render_xray(&validated, &contributors, "6").unwrap();
        let v6_inbounds = v6["inbounds"].as_array().unwrap();
        let v6_vless = v6_inbounds
            .iter()
            .find(|ib| ib["tag"] == "managed-11111111111141118111111111111111")
            .unwrap();
        assert_eq!(
            v6_vless["settings"]["clients"][0]["email"],
            "node-default:managed-11111111111141118111111111111111"
        );
        assert_eq!(v6_vless["settings"]["clients"][0]["level"], 0);
        assert_eq!(
            v6_vless["sniffing"],
            json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] })
        );

        let v6_no_sniff = v6_inbounds
            .iter()
            .find(|ib| ib["tag"] == "managed-22222222222242228222222222222222")
            .unwrap();
        assert!(
            v6_no_sniff.get("sniffing").is_none(),
            "managed inbound with sniffing=Some(false) must omit sniffing"
        );

        let v7 = nodectl_render::render_xray(&validated, &contributors, "7").unwrap();
        let v7_inbounds = v7["inbounds"].as_array().unwrap();
        let v7_vless_count = v7_inbounds
            .iter()
            .filter(|ib| ib["tag"] == "managed-11111111111141118111111111111111")
            .count();
        assert_eq!(
            v7_vless_count, 1,
            "v7 unified compiler emits managed inbounds once; CatalogueDomain::contribute_xray must not duplicate them"
        );
    }
}
