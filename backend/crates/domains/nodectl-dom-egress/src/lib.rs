#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: egress upstreams, post-authentication routing rules,
//! deterministic route-match simulator, and async outbound diagnostics.

pub mod dto;
pub mod http;

pub use dto::{
    EgressProbeRequest, EgressProbeResponse, EgressProbeTarget, OutboundProbeResult,
    OutboundTestRequest, RoutingMatchRequest, RoutingMatchResponse,
};
pub use http::{EgressApiDoc, EgressHttpContributor};

use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, HealthCheck, HealthContributor, RenderContributor,
    egress::EgressProtocol, spi::RenderContext,
};
use nodectl_kernel::DomainError;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct EgressDomain {
    probe_semaphore: Arc<tokio::sync::Semaphore>,
}

impl Default for EgressDomain {
    fn default() -> Self {
        Self::new()
    }
}

impl EgressDomain {
    pub fn new() -> Self {
        Self {
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
        }
    }

    pub fn probe_semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.probe_semaphore
    }

    pub fn needs_ingress(config: &Config) -> bool {
        config.management.as_ref().is_some_and(|m| {
            m.rules.values().any(|r| r.enabled) || m.upstreams.values().any(|u| u.enabled)
        })
    }

    /// Deterministic first-match routing preview evaluating `config.management.rules`
    /// in ascending `order`, falling back to configured CN-WARP / WARP / direct policy.
    pub fn match_route(config: &Config, req: &RoutingMatchRequest) -> RoutingMatchResponse {
        let domain_lower = req.domain.trim().to_ascii_lowercase();
        if let Some(m) = &config.management {
            let mut ordered: Vec<(Uuid, &nodectl_contracts::egress::Rule)> = m
                .rules
                .iter()
                .filter(|(_, r)| r.enabled)
                .map(|(&id, r)| (id, r))
                .collect();
            ordered.sort_by_key(|(_, r)| r.order);

            for (id, rule) in ordered {
                if !rule.inbounds.is_empty() && !rule.inbounds.contains(&req.inbound) {
                    continue;
                }
                if let Some(net) = rule.network
                    && net != req.network
                {
                    continue;
                }
                if let Some(min) = rule.port_min
                    && req.port < min
                {
                    continue;
                }
                if let Some(max) = rule.port_max
                    && req.port > max
                {
                    continue;
                }
                if !rule.domains.is_empty()
                    && !rule.domains.iter().any(|d| {
                        let pat = d.trim().to_ascii_lowercase();
                        domain_lower == pat || domain_lower.ends_with(&format!(".{pat}"))
                    })
                {
                    continue;
                }
                if !rule.ips.is_empty() && !rule.ips.iter().any(|ip| ip == &req.ip) {
                    continue;
                }
                return RoutingMatchResponse {
                    matched_rule: Some(id),
                    rule_name: Some(rule.name.clone()),
                    outbound: rule.outbound.clone(),
                };
            }
        }

        if config.cn_warp.as_ref().is_some_and(|w| w.enabled) && domain_lower.ends_with(".cn") {
            return RoutingMatchResponse {
                matched_rule: None,
                rule_name: Some("cn-warp-geosite".into()),
                outbound: "cn-warp".into(),
            };
        }

        RoutingMatchResponse {
            matched_rule: None,
            rule_name: Some("direct-default".into()),
            outbound: "direct".into(),
        }
    }
}

impl DomainModule for EgressDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.egress",
            depends_on: &["sys.store"],
            owned_state_paths: &[],
            managed_systemd_units: &[],
            config_sections: &["management"],
        }
    }

    fn render(&self) -> Option<Arc<dyn RenderContributor>> {
        Some(Arc::new(self.clone()))
    }

    fn health(&self) -> Option<Arc<dyn HealthContributor>> {
        Some(Arc::new(self.clone()))
    }
}

impl RenderContributor for EgressDomain {
    fn id(&self) -> &'static str {
        "dom.egress"
    }

    fn contribute_xray(
        &self,
        ctx: &RenderContext<'_>,
        xray_json: &mut Value,
    ) -> Result<(), DomainError> {
        let Some(m) = &ctx.validated.config().management else {
            return Ok(());
        };
        if let Some(outbounds) = xray_json["outbounds"].as_array_mut() {
            for (id, upstream) in &m.upstreams {
                if !upstream.enabled || upstream.protocol == EgressProtocol::RoundRobin {
                    continue;
                }
                outbounds.push(json!({
                    "tag": format!("upstream-{}", id.simple()),
                    "protocol": format!("{:?}", upstream.protocol).to_ascii_lowercase(),
                    "settings": {
                        "address": upstream.address,
                        "port": upstream.port
                    }
                }));
            }
        }
        let mut ordered_rules: Vec<&nodectl_contracts::egress::Rule> =
            m.rules.values().filter(|r| r.enabled).collect();
        ordered_rules.sort_by_key(|r| r.order);
        if !ordered_rules.is_empty() {
            if !xray_json["routing"].is_object() {
                xray_json["routing"] = json!({
                    "domainStrategy": "IPIfNonMatch",
                    "rules": []
                });
            }
            if let Some(rules_arr) = xray_json["routing"]["rules"].as_array_mut() {
                for rule in ordered_rules {
                    let mut entry = json!({
                        "type": "field",
                        "outboundTag": rule.outbound,
                    });
                    if !rule.inbounds.is_empty() {
                        entry["inboundTag"] = json!(rule.inbounds);
                    }
                    if !rule.domains.is_empty() {
                        entry["domain"] = json!(rule.domains);
                    }
                    if !rule.ips.is_empty() {
                        entry["ip"] = json!(rule.ips);
                    }
                    if let Some(net) = rule.network {
                        entry["network"] = json!(format!("{net:?}").to_ascii_lowercase());
                    }
                    match (rule.port_min, rule.port_max) {
                        (Some(min), Some(max)) => entry["port"] = json!(format!("{min}-{max}")),
                        (Some(p), None) | (None, Some(p)) => entry["port"] = json!(p.to_string()),
                        (None, None) => {}
                    }
                    rules_arr.push(entry);
                }
            }
        }
        Ok(())
    }
}

impl HealthContributor for EgressDomain {
    fn id(&self) -> &'static str {
        "dom.egress"
    }

    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        let active_upstreams = config
            .management
            .as_ref()
            .map(|m| m.upstreams.values().filter(|u| u.enabled).count())
            .unwrap_or(0);
        let active_rules = config
            .management
            .as_ref()
            .map(|m| m.rules.values().filter(|r| r.enabled).count())
            .unwrap_or(0);
        Ok(vec![
            HealthCheck::new(
                "egress",
                true,
                format!("{active_upstreams} upstream(s), {active_rules} routing rule(s)"),
            )
            .with_check_id("egress_summary")
            .with_param("upstreams", active_upstreams.to_string())
            .with_param("rules", active_rules.to_string()),
        ])
    }
}
