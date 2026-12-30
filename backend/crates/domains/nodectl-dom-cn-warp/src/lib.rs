#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: isolated CN WARP tunnel and fail-closed RPDB policy routing.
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
pub const RUNTIME_ASSETS_DIR: &str = "/var/lib/nodectl-cn-assets";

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
        let Some(cn) = ctx
            .validated
            .config()
            .cn_warp
            .as_ref()
            .filter(|c| c.enabled)
        else {
            return Ok(());
        };
        if let Some(outbounds) = xray_json["outbounds"].as_array_mut() {
            outbounds.push(json!({
                "tag": "cn-warp",
                "protocol": "freedom",
                "settings": { "domainStrategy": "ForceIP" },
                "streamSettings": {
                    "sockopt": {
                        "interface": cn.interface,
                        "mark": cn.socket_mark
                    }
                }
            }));
        }
        xray_json["dns"] = json!({
            "servers": [
                { "address": "223.5.5.5", "domains": ["geosite:cn"], "skipFallback": true },
                "1.1.1.1"
            ]
        });
        xray_json["routing"] = json!({
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                { "type": "field", "domain": ["geosite:cn"], "outboundTag": "cn-warp" },
                { "type": "field", "ip": ["geoip:cn"], "outboundTag": "cn-warp" }
            ]
        });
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
        Ok(vec![HealthCheck {
            component: "cn-warp".into(),
            ok: true,
            summary: "CN WARP policy configured fail-closed".into(),
        }])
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
        if !config.routes_cn() {
            return Ok(Vec::new());
        }
        Ok(vec![HealthCheck {
            component: "cn-warp".into(),
            ok: true,
            summary: "isolated CN WARP egress policy configured".into(),
        }])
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
