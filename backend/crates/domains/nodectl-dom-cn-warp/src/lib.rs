#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: isolated CN-only WARP tunnel and fail-closed RPDB policy routing.
//!
//! Uses `nodectl-sys-host::static_pub` for asset publishing instead of importing `dom-web-services`.

use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, DowngradeFloorContributor, HealthCheck,
    HealthContributor, LifecycleContributor, RenderContributor,
    spi::{NginxFragments, RenderContext},
};
use nodectl_kernel::DomainError;
use nodectl_render::render_template;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path, sync::Arc};

const USQUE_CN_SERVICE_TPL: &str = include_str!("../templates/usque-cn.service.tpl");
pub const RUNTIME_ASSETS_DIR: &str = "/var/lib/nodectl-cn-assets/current";

#[derive(Clone, Copy, Debug, Default)]
pub struct CnWarpDomain;

impl CnWarpDomain {
    pub const fn new() -> Self {
        Self
    }
}

impl RenderContributor for CnWarpDomain {
    fn id(&self) -> &'static str {
        "dom.cn_warp"
    }

    fn contribute_nginx(
        &self,
        ctx: &RenderContext<'_>,
        out: &mut NginxFragments,
    ) -> Result<(), DomainError> {
        if ctx.validated.config().routes_cn() {
            out.xray_unit_deps
                .push("Wants=usque-cn.service\nAfter=usque-cn.service".into());
            out.xray_unit_env.push(format!(
                "Environment=XRAY_LOCATION_ASSET={RUNTIME_ASSETS_DIR}\nCapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW"
            ));
        }
        Ok(())
    }

    fn contribute_xray(
        &self,
        ctx: &RenderContext<'_>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        let c = ctx.validated.config();
        let Some(cn) = c.cn_warp.as_ref().filter(|cn| cn.enabled) else {
            return Ok(());
        };

        let cn_outbound = json!({
            "tag": "cn-warp",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "interface": cn.interface,
                    "mark": cn.socket_mark,
                    "domainStrategy": "ForceIP"
                }
            }
        });

        if !xray_json["outbounds"].is_array() {
            xray_json["outbounds"] = json!([]);
        }
        if let Some(outbounds) = xray_json["outbounds"].as_array_mut() {
            // Route-time resolution alone does not replace Freedom's later OS lookup.
            // Resolve direct sockets through the same tagged DNS model without marks
            // or device binding so non-CN queries remain on the native exit.
            if let Some(direct) = outbounds.iter_mut().find(|o| o["tag"] == "direct") {
                if !direct["streamSettings"].is_object() {
                    direct["streamSettings"] = json!({});
                }
                if !direct["streamSettings"]["sockopt"].is_object() {
                    direct["streamSettings"]["sockopt"] = json!({});
                }
                direct["streamSettings"]["sockopt"]["domainStrategy"] = json!("ForceIP");
            }
            if let Some(existing_cn) = outbounds.iter_mut().find(|o| o["tag"] == "cn-warp") {
                *existing_cn = cn_outbound;
            } else {
                outbounds.push(cn_outbound);
            }
        }

        // Non-destructively merge CN DNS servers into any pre-existing `dns` object.
        if !xray_json["dns"].is_object() {
            xray_json["dns"] = json!({});
        }
        if let Some(dns_obj) = xray_json["dns"].as_object_mut() {
            let default_query_strategy = if c.node.ipv6.is_empty() {
                "UseIPv4"
            } else {
                "UseIP"
            };
            dns_obj
                .entry("queryStrategy".to_owned())
                .or_insert_with(|| json!(default_query_strategy));
            dns_obj
                .entry("disableFallbackIfMatch".to_owned())
                .or_insert_with(|| json!(true));
            dns_obj
                .entry("useSystemHosts".to_owned())
                .or_insert_with(|| json!(false));

            let servers_val = dns_obj
                .entry("servers".to_owned())
                .or_insert_with(|| json!([]));
            if !servers_val.is_array() {
                *servers_val = json!([]);
            }
            if let Some(servers) = servers_val.as_array_mut() {
                let has_dns_cn = servers.iter().any(|s| {
                    s.get("tag").and_then(Value::as_str) == Some("dns-cn")
                        || s.get("domains")
                            .and_then(Value::as_array)
                            .is_some_and(|ds| ds.iter().any(|d| d == "geosite:cn"))
                });
                if !has_dns_cn {
                    servers.push(json!({
                        "address": "223.5.5.5",
                        "domains": ["geosite:cn"],
                        "skipFallback": true,
                        "finalQuery": true,
                        "tag": "dns-cn"
                    }));
                }

                let has_dns_direct = servers
                    .iter()
                    .any(|s| s.get("tag").and_then(Value::as_str) == Some("dns-direct"));
                if !has_dns_direct {
                    servers.push(json!({
                        "address": "1.1.1.1",
                        "tag": "dns-direct"
                    }));
                }
            }
        }

        // Non-destructively merge CN routing rules while preserving existing rules, balancers,
        // and respecting `Config.xray.domain_strategy`.
        if !xray_json["routing"].is_object() {
            xray_json["routing"] = json!({});
        }
        if let Some(routing_obj) = xray_json["routing"].as_object_mut() {
            if let Some(xray_cfg) = &c.xray {
                routing_obj.insert(
                    "domainStrategy".to_owned(),
                    json!(xray_cfg.domain_strategy.as_str()),
                );
            } else {
                routing_obj
                    .entry("domainStrategy".to_owned())
                    .or_insert_with(|| json!("IPIfNonMatch"));
            }

            let rules_val = routing_obj
                .entry("rules".to_owned())
                .or_insert_with(|| json!([]));
            if !rules_val.is_array() {
                *rules_val = json!([]);
            }
            if let Some(rules) = rules_val.as_array_mut() {
                let default_cn_rules = [
                    json!({ "type": "field", "inboundTag": ["dns-cn"], "outboundTag": "cn-warp" }),
                    json!({ "type": "field", "inboundTag": ["dns-direct"], "outboundTag": "direct" }),
                    json!({ "type": "field", "domain": ["geosite:cn"], "outboundTag": "cn-warp" }),
                    json!({ "type": "field", "ip": ["geoip:cn"], "outboundTag": "cn-warp" }),
                ];
                for rule in default_cn_rules {
                    if !rules.iter().any(|existing| existing == &rule) {
                        rules.push(rule);
                    }
                }
            }
        }

        Ok(())
    }

    fn contribute_files(
        &self,
        ctx: &RenderContext<'_>,
        files: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), DomainError> {
        let c = ctx.validated.config();
        let Some(cn) = c.cn_warp.as_ref().filter(|cn| cn.enabled) else {
            return Ok(());
        };
        let cn_dir = Path::new(&cn.config_file)
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "/etc/usque-cn".into());
        let vars = BTreeMap::from([
            ("USQUE_BINARY", c.runtime.usque_binary.clone()),
            ("CN_CONFIG", cn.config_file.clone()),
            ("CN_DIR", cn_dir),
            ("CN_INTERFACE", cn.interface.clone()),
            ("CN_TABLE", cn.routing_table.to_string()),
            ("CN_PRIORITY", cn.rule_priority.to_string()),
            ("CN_MARK", cn.socket_mark.to_string()),
        ]);
        let unit = render_template(USQUE_CN_SERVICE_TPL, &vars)?;
        files.insert("systemd/usque-cn.service".into(), unit.into_bytes());
        Ok(())
    }
}

impl LifecycleContributor for CnWarpDomain {
    fn id(&self) -> &'static str {
        "dom.cn_warp"
    }

    fn post_apply_health(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        if !config.routes_cn() {
            return Ok(Vec::new());
        }
        let assets_ready = Path::new(RUNTIME_ASSETS_DIR).join("geoip.dat").is_file()
            && Path::new(RUNTIME_ASSETS_DIR).join("geosite.dat").is_file();
        let (check_id, summary) = if assets_ready {
            (
                "cn_warp_ready",
                "CN WARP fail-closed routing and geodata assets ready",
            )
        } else {
            (
                "cn_warp_configured",
                "CN WARP policy configured fail-closed",
            )
        };
        Ok(vec![
            HealthCheck::new("cn-warp", true, summary).with_check_id(check_id),
        ])
    }
}

impl DowngradeFloorContributor for CnWarpDomain {
    fn id(&self) -> &'static str {
        "dom.cn_warp"
    }

    fn minimum_version(&self, _state_dir: &Path) -> Result<Option<(u32, u32, u32)>, DomainError> {
        Ok(Some((0, 5, 0)))
    }
}

impl HealthContributor for CnWarpDomain {
    fn id(&self) -> &'static str {
        "dom.cn_warp"
    }

    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        self.post_apply_health(config)
    }
}

impl DomainModule for CnWarpDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.cn_warp",
            depends_on: &["sys.store"],
            owned_state_paths: &[],
            managed_systemd_units: &["usque-cn", "usque-warp"],
            config_sections: &["warp", "cn_warp"],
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

    fn downgrade_floor(&self) -> Option<Arc<dyn DowngradeFloorContributor>> {
        Some(Arc::new(*self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::{
        Secrets, ValidatedConfig,
        config::{
            Clients, CnWarp, Node, Ports, Reality, Runtime, Tls, Transport, Warp, Website, Ws,
            Xhttp,
        },
    };

    #[test]
    fn cn_and_its_dns_have_bound_marked_outbound_and_no_fallback() {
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
                enabled: true,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: Some(CnWarp::default_managed(true)),
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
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
        let validated = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let contributors: Vec<Arc<dyn RenderContributor>> = vec![Arc::new(CnWarpDomain::new())];
        let rendered = nodectl_render::render_xray(&validated, &contributors, "5").unwrap();

        assert_eq!(rendered["outbounds"][0]["tag"], "direct");
        assert_eq!(
            rendered["outbounds"][0]["streamSettings"]["sockopt"],
            json!({ "domainStrategy": "ForceIP" })
        );
        let cn_out = rendered["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "cn-warp")
            .unwrap();
        assert_eq!(
            cn_out["streamSettings"]["sockopt"],
            json!({ "interface": "warp-cn", "mark": 5271, "domainStrategy": "ForceIP" })
        );
        assert_eq!(rendered["dns"]["queryStrategy"], "UseIP");
        assert_eq!(rendered["dns"]["disableFallbackIfMatch"], true);
        assert_eq!(rendered["dns"]["useSystemHosts"], false);
        assert_eq!(rendered["dns"]["servers"][0]["skipFallback"], true);
        assert_eq!(rendered["dns"]["servers"][0]["finalQuery"], true);
        assert_eq!(rendered["dns"]["servers"][0]["tag"], "dns-cn");
        assert_eq!(
            rendered["routing"]["rules"][0]["inboundTag"],
            json!(["dns-cn"])
        );
        assert_eq!(rendered["routing"]["rules"][0]["outboundTag"], "cn-warp");
        assert_eq!(
            rendered["routing"]["rules"][1]["inboundTag"],
            json!(["dns-direct"])
        );
        assert_eq!(rendered["routing"]["rules"][1]["outboundTag"], "direct");
        assert_eq!(
            rendered["routing"]["rules"][2]["domain"],
            json!(["geosite:cn"])
        );
        assert_eq!(rendered["routing"]["rules"][3]["ip"], json!(["geoip:cn"]));
    }

    #[test]
    fn contribute_xray_is_non_destructive_and_preserves_custom_routing_balancers_and_dns() {
        use nodectl_contracts::config::{XrayDomainStrategy, XrayRuntimeConfig};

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
                enabled: true,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: None,
            cn_warp: Some(CnWarp::default_managed(true)),
            web_services: None,
            management: None,
            auth_portal: None,
            shared_console: false,
            preset: Some("dmit".into()),
            policy: None,
            edge: None,
            xray: Some(XrayRuntimeConfig {
                domain_strategy: XrayDomainStrategy::IPOnDemand,
                ..XrayRuntimeConfig::default()
            }),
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
        let ctx = RenderContext {
            validated: &validated,
            template_version: "8",
        };

        let mut xray_json = json!({
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "custom-upstream", "protocol": "vless" }
            ],
            "dns": {
                "queryStrategy": "UseIPv4",
                "hosts": { "internal.example": "127.0.0.1" },
                "servers": ["https://9.9.9.9/dns-query"]
            },
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "balancers": [
                    { "tag": "balancer-pool", "selector": ["custom-upstream"] }
                ],
                "rules": [
                    { "type": "field", "domain": ["example.org"], "outboundTag": "custom-upstream" }
                ]
            }
        });

        let dom = CnWarpDomain::new();
        dom.contribute_xray(&ctx, &mut xray_json).unwrap();
        // Calling a second time must remain idempotent without duplicating outbounds/rules/servers.
        dom.contribute_xray(&ctx, &mut xray_json).unwrap();

        let outbounds = xray_json["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 3);
        assert!(outbounds.iter().any(|o| o["tag"] == "custom-upstream"));
        assert_eq!(
            outbounds.iter().filter(|o| o["tag"] == "cn-warp").count(),
            1
        );

        // Existing DNS settings & custom servers preserved; CN servers merged once.
        assert_eq!(xray_json["dns"]["queryStrategy"], "UseIPv4");
        assert_eq!(xray_json["dns"]["hosts"]["internal.example"], "127.0.0.1");
        let dns_servers = xray_json["dns"]["servers"].as_array().unwrap();
        assert_eq!(dns_servers.len(), 3);
        assert_eq!(dns_servers[0], "https://9.9.9.9/dns-query");
        assert_eq!(dns_servers[1]["tag"], "dns-cn");
        assert_eq!(dns_servers[2]["tag"], "dns-direct");

        // Custom routing rule & balancer preserved; domainStrategy respects Config.xray.
        assert_eq!(xray_json["routing"]["domainStrategy"], "IPOnDemand");
        assert_eq!(xray_json["routing"]["balancers"][0]["tag"], "balancer-pool");
        let rules = xray_json["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0]["outboundTag"], "custom-upstream");
        assert_eq!(rules[1]["inboundTag"], json!(["dns-cn"]));
        assert_eq!(rules[4]["ip"], json!(["geoip:cn"]));
    }
}
