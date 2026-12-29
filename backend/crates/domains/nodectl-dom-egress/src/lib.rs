#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: egress upstreams and post-authentication routing rules.

use nodectl_contracts::{
    Config, HealthCheck, HealthContributor, RenderContributor,
    api_dto::{RoutingMatchRequest, RoutingMatchResponse},
    egress::EgressProtocol,
    spi::RenderContext,
};
use nodectl_kernel::DomainError;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default)]
pub struct EgressDomain;

impl EgressDomain {
    pub const fn new() -> Self {
        Self
    }

    pub fn needs_ingress(config: &Config) -> bool {
        config.management.as_ref().is_some_and(|m| {
            m.rules.values().any(|r| r.enabled) || m.upstreams.values().any(|u| u.enabled)
        })
    }

    /// Deterministic first-match routing preview for console & API diagnostics.
    pub fn match_route(config: &Config, req: &RoutingMatchRequest) -> RoutingMatchResponse {
        let Some(m) = &config.management else {
            return RoutingMatchResponse {
                matched_rule: None,
                rule_name: None,
                outbound: "direct".into(),
            };
        };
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
                && !rule
                    .domains
                    .iter()
                    .any(|d| req.domain == *d || req.domain.ends_with(&format!(".{d}")))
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

        RoutingMatchResponse {
            matched_rule: None,
            rule_name: None,
            outbound: "direct".into(),
        }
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
        let Some(outbounds) = xray_json["outbounds"].as_array_mut() else {
            return Ok(());
        };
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
        Ok(())
    }
}

impl HealthContributor for EgressDomain {
    fn id(&self) -> &'static str {
        "dom.egress"
    }

    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        let active = config
            .management
            .as_ref()
            .map(|m| m.upstreams.values().filter(|u| u.enabled).count())
            .unwrap_or(0);
        Ok(vec![HealthCheck {
            component: "egress".into(),
            ok: true,
            summary: format!("{active} active upstream(s)"),
        }])
    }
}
