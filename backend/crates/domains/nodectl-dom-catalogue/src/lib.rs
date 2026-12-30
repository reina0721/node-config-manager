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
        Listener, Protocol, Transport, derive_inbound_password, derive_inbound_ss2022_key,
        derive_inbound_uuid,
    },
    ports::ProxyClientLookupPort,
    spi::{NginxFragments, RenderContext},
};
use nodectl_kernel::DomainError;
use ring::hmac;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct CatalogueDomain {
    pub clients: Option<Arc<dyn ProxyClientLookupPort>>,
}

impl CatalogueDomain {
    pub fn new() -> Self {
        Self { clients: None }
    }

    pub fn with_clients(clients: Option<Arc<dyn ProxyClientLookupPort>>) -> Self {
        Self { clients }
    }

    /// Derive deterministic per-inbound secret material without persisting duplicate secrets.
    pub fn derive_listener_secret(secrets: &Secrets, inbound_id: Uuid, purpose: &str) -> Vec<u8> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secrets.reality_private_key.as_bytes());
        let msg = format!("nodectl-catalogue:{purpose}:{inbound_id}");
        hmac::sign(&key, msg.as_bytes()).as_ref().to_vec()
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
        let Some(m) = &ctx.validated.config().management else {
            return Ok(());
        };
        let secrets = ctx.validated.secrets();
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
                Protocol::Vless => json!({
                    "clients": [{ "id": derive_inbound_uuid(secrets, *id).to_string() }],
                    "decryption": "none"
                }),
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
                    node["listen"] = json!("0.0.0.0");
                    node["port"] = json!(ib.port);
                }
                Listener::Fallback | Listener::Namespace => {}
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
