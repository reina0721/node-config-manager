#![forbid(unsafe_code)]

//! Built-in default DMIT VPS preset (`PresetProvider`).
//!
//! Encapsulates all proven DMIT defaults (TLS 1.3 + H2/H3 + dual UDS XHTTP/WS +
//! 8443 XHTTP REALITY + 80/15/5 weights + 5/2/3/1 fingerprints + non-default-route WARP +
//! optional CN WARP & companion web services) cleanly **outside** the generic engine.
//!
//! Operators receive a fully tuned DMIT setup out-of-the-box on deploy, while every
//! materialized field lives in standard generic `Config` and remains customizable.

use nodectl_contracts::{
    Config, PresetDescriptor, PresetProvider, PresetSeed, SafetyPolicy,
    config::{
        Clients, CnWarp, Distribution, Node, Ports, Reality, Runtime, Tls, Transport, Vless, Warp,
        WebServices, Website, Ws, Xhttp,
    },
    spi::WizardDefaults,
};
use std::collections::BTreeMap;

pub const PRESET_ID: &str = "dmit";
pub const DEFAULT_CONFIG_DIR: &str = "/etc/dmit-node";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/dmit-node";
pub const EXAMPLE_TOML: &str = include_str!("../examples/node.example.toml");

#[derive(Clone, Copy, Debug, Default)]
pub struct DmitPreset;

impl DmitPreset {
    pub const fn new() -> Self {
        Self
    }

    pub fn safety_policy() -> SafetyPolicy {
        let mut policy = SafetyPolicy::standard();
        policy.profile = PRESET_ID.into();
        policy.require_http3 = true;
        policy
    }

    pub fn example_config() -> Config {
        let seed = PresetSeed {
            domain: "speedtest.example.com".into(),
            reality_domain: "files.example.com".into(),
            ipv4: "203.0.113.10".into(),
            ipv6: "2001:db8::10".into(),
            enable_warp: true,
            enable_cn_warp: true,
            enable_web_services: true,
            enable_distribution: true,
            enable_shared_console: false,
            enable_vless_encryption: true,
        };
        let mut cfg = Self::new().materialize(&seed);
        cfg.transport.xhttp.path = "/assets/modules/6b91d4e8a37fc205/stream/".into();
        cfg.transport.ws.path = "/api/events/c84f20a7d693be51/channel".into();
        cfg.transport.reality.path = "/assets/modules/a720d96c1e58fb34/stream/".into();
        cfg.management = None;
        cfg.preset = None;
        cfg.policy = None;
        cfg.edge = None;
        cfg.xray = None;
        cfg
    }
}

impl PresetProvider for DmitPreset {
    fn descriptor(&self) -> PresetDescriptor {
        PresetDescriptor {
            id: PRESET_ID.into(),
            display_name: "DMIT Optimized Stack".into(),
            summary: "Default out-of-the-box TLS 1.3 + H2/H3 + dual-UDS XHTTP/WS + 8443 REALITY + non-hijacking WARP + optional CN WARP & web services (all fields remain customizable)".into(),
            default_active: true,
            policy: Self::safety_policy(),
            wizard_defaults: self.wizard_defaults(),
        }
    }

    fn wizard_defaults(&self) -> WizardDefaults {
        WizardDefaults {
            primary_prefix: "speedtest".into(),
            reality_prefix: "files".into(),
            http_port: 80,
            https_port: 443,
            reality_port: 8443,
            xhttp_weight: 80,
            ws_weight: 15,
            reality_weight: 5,
            enable_warp: true,
            enable_cn_warp: true,
            enable_web_services: true,
            enable_distribution: true,
            enable_vless_encryption: true,
            enable_shared_console: true,
        }
    }

    fn default_safety_policy(&self) -> SafetyPolicy {
        Self::safety_policy()
    }

    fn materialize(&self, seed: &PresetSeed) -> Config {
        let mut fingerprint_weights = BTreeMap::new();
        fingerprint_weights.insert("chrome".into(), 5);
        fingerprint_weights.insert("firefox".into(), 3);
        fingerprint_weights.insert("ios".into(), 2);
        fingerprint_weights.insert("qq".into(), 1);

        let mut cfg = Config {
            schema_version: 1,
            node: Node {
                domain: seed.domain.clone(),
                aliases: Vec::new(),
                reality_domain: seed.reality_domain.clone(),
                ipv4: seed.ipv4.clone(),
                ipv6: seed.ipv6.clone(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
                xhttp: Xhttp {
                    path: "/assets/modules/0000000000000001/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/0000000000000002/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/0000000000000003/stream/".into(),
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
                fingerprint_weights,
            },
            warp: Warp {
                enabled: seed.enable_warp,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: seed
                .enable_vless_encryption
                .then_some(Vless { encryption: true }),
            distribution: Some(Distribution {
                enabled: seed.enable_distribution,
                ..Default::default()
            }),
            cn_warp: Some(CnWarp::default_managed(seed.enable_cn_warp)),
            web_services: Some(WebServices::default_managed(seed.enable_web_services)),
            management: None,
            auth_portal: None,
            shared_console: seed.enable_shared_console,
            preset: Some(PRESET_ID.into()),
            policy: Some(Self::safety_policy()),
            edge: None,
            xray: None,
        };
        nodectl_contracts::catalogue::materialize_legacy_v1_into_catalogue(&mut cfg);
        nodectl_contracts::edge::materialize_legacy_v1_into_edge(&mut cfg);
        cfg
    }
}

/// Generic baseline preset with zero provider-specific conventions (proving engine generality).
#[derive(Clone, Copy, Debug, Default)]
pub struct GenericPreset;

impl PresetProvider for GenericPreset {
    fn descriptor(&self) -> PresetDescriptor {
        PresetDescriptor {
            id: "generic".into(),
            display_name: "Generic Bare-Metal Node".into(),
            summary:
                "Provider-neutral configuration with standard safety policy and optional HTTP/3"
                    .into(),
            default_active: false,
            policy: SafetyPolicy::standard(),
            wizard_defaults: self.wizard_defaults(),
        }
    }

    fn wizard_defaults(&self) -> WizardDefaults {
        WizardDefaults {
            primary_prefix: "node".into(),
            reality_prefix: "edge".into(),
            http_port: 80,
            https_port: 443,
            reality_port: 8443,
            xhttp_weight: 60,
            ws_weight: 20,
            reality_weight: 20,
            enable_warp: false,
            enable_cn_warp: false,
            enable_web_services: false,
            enable_distribution: true,
            enable_vless_encryption: true,
            enable_shared_console: true,
        }
    }

    fn default_safety_policy(&self) -> SafetyPolicy {
        SafetyPolicy::standard()
    }

    fn materialize(&self, seed: &PresetSeed) -> Config {
        let mut cfg = DmitPreset::new().materialize(seed);
        cfg.tls.domain_cert_dir = "/etc/ssl/nodectl/domain".into();
        cfg.tls.ip_cert_dir = "/etc/ssl/nodectl/ip".into();
        cfg.clients.xhttp_weight = 60;
        cfg.clients.ws_weight = 20;
        cfg.clients.reality_weight = 20;
        cfg.preset = Some("generic".into());
        cfg.policy = Some(SafetyPolicy::standard());
        cfg.management = None;
        cfg.edge = None;
        nodectl_contracts::catalogue::materialize_legacy_v1_into_catalogue(&mut cfg);
        nodectl_contracts::edge::materialize_legacy_v1_into_edge(&mut cfg);
        cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{Secrets, ValidatedConfig, evaluate_mutation};

    fn sample_secrets() -> Secrets {
        Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            master_seed: None,
            vless: None,
            upstreams: Default::default(),
            inbounds: Default::default(),
        }
    }

    #[test]
    fn materialize_emits_materialized_builtins_with_3_inbounds_and_6_hosts() {
        use nodectl_contracts::catalogue::seed_inbound_uuid;

        let seed = PresetSeed {
            domain: "speedtest.example.com".into(),
            reality_domain: "files.example.com".into(),
            ipv4: "203.0.113.10".into(),
            ipv6: "2001:db8::10".into(),
            enable_warp: false,
            enable_cn_warp: false,
            enable_web_services: false,
            enable_distribution: true,
            enable_shared_console: true,
            enable_vless_encryption: false,
        };
        for cfg in [
            DmitPreset::new().materialize(&seed),
            GenericPreset.materialize(&seed),
        ] {
            let m = cfg
                .management
                .as_ref()
                .expect("materialize must populate management catalogue");
            assert!(m.materialized_builtins);
            assert_eq!(m.inbounds.len(), 3);
            assert!(m.inbounds.contains_key(&seed_inbound_uuid("xhttp")));
            assert!(m.inbounds.contains_key(&seed_inbound_uuid("ws")));
            assert!(m.inbounds.contains_key(&seed_inbound_uuid("reality")));
            assert_eq!(m.hosts.len(), 6);
            let expected_ids = [
                seed_inbound_uuid("xhttp").to_string(),
                seed_inbound_uuid("ws").to_string(),
                seed_inbound_uuid("reality").to_string(),
            ];
            assert!(
                m.hosts.values().all(|h| expected_ids.contains(&h.inbound)),
                "materialized hosts must reference canonical inbound UUIDs"
            );
            ValidatedConfig::try_new(cfg, sample_secrets())
                .expect("materialized preset must validate");
        }
    }

    #[test]
    fn dmit_preset_matches_canonical_example_and_remains_overridable() {
        let from_example: Config = toml::from_str(EXAMPLE_TOML).unwrap();
        let from_preset = DmitPreset::example_config();
        assert_eq!(from_example, from_preset);

        // Operator can freely customize weights, ports, and even disable HTTP/3 by relaxing policy!
        let mut customized = from_preset.clone();
        customized.vless = None;
        customized.clients.xhttp_weight = 50;
        customized.clients.ws_weight = 30;
        customized.clients.reality_weight = 20;
        customized.ports.reality = 9444;
        customized.tls.http3 = false;
        customized.tls.alt_svc_max_age = 0;
        let mut custom_policy = DmitPreset::safety_policy();
        custom_policy.require_http3 = false;
        customized.policy = Some(custom_policy.clone());

        let validated = ValidatedConfig::try_new(customized.clone(), sample_secrets()).unwrap();
        assert_eq!(validated.config().ports.reality, 9444);

        // Under strict DMIT default policy, turning off HTTP/3 is flagged by policy (not a hardcoded engine crash);
        // under operator's relaxed policy, mutation succeeds cleanly with advanced unlock.
        let mut baseline = from_preset;
        baseline.vless = None;
        assert!(
            evaluate_mutation(&baseline, &customized, &DmitPreset::safety_policy(), true).is_err()
        );
        assert!(evaluate_mutation(&baseline, &customized, &custom_policy, true).is_ok());
    }
}
