use crate::config::{CnWarp, Config, WebServices};
use nodectl_kernel::{DomainError, ErrorCode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Generic, operator-inspectable and customizable safety policy.
///
/// Presets supply sensible defaults while operators retain full visibility and control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SafetyPolicy {
    pub profile: String,
    pub protect_default_route: bool,
    pub require_tls13: bool,
    pub require_http2: bool,
    pub require_http3: bool,
    pub reserved_ports: Vec<u16>,
    pub safe_editable_fields: Vec<String>,
}

impl SafetyPolicy {
    /// Generic universal safety baseline (zero provider lock-in).
    pub fn standard() -> Self {
        Self {
            profile: "standard".into(),
            protect_default_route: true,
            require_tls13: true,
            require_http2: true,
            require_http3: false,
            reserved_ports: vec![22, 9080, 9443],
            safe_editable_fields: vec![
                "node.domain".into(),
                "node.reality_domain".into(),
                "node.aliases".into(),
                "node.ipv4".into(),
                "node.ipv6".into(),
                "clients.xhttp_weight".into(),
                "clients.ws_weight".into(),
                "clients.reality_weight".into(),
            ],
        }
    }

    pub fn is_safe_editable(&self, field: &str) -> bool {
        let is_catalogue = field == "management"
            || ["hosts", "inbounds", "groups", "upstreams", "rules"]
                .iter()
                .any(|name| {
                    let prefix = format!("management.{name}");
                    field == prefix
                        || field
                            .strip_prefix(&prefix)
                            .is_some_and(|tail| tail.starts_with('.'))
                });
        let is_edge = field == "edge" || field.starts_with("edge.");
        let is_xray = field == "xray" || field.starts_with("xray.");
        let is_dist_meta = matches!(
            field,
            "distribution"
                | "distribution.enabled"
                | "distribution.profile_title"
                | "distribution.update_interval_hours"
                | "distribution.default_format"
                | "distribution.public_base_url"
                | "distribution.support_url"
        );
        is_catalogue
            || is_edge
            || is_xray
            || is_dist_meta
            || self.safe_editable_fields.iter().any(|f| f == field)
    }
}

/// Build the self-describing 13-section configuration catalog derived directly from `SafetyPolicy`.
pub fn build_config_catalog(policy: &SafetyPolicy) -> Vec<crate::api_dto::ConfigSectionMeta> {
    use crate::api_dto::{ConfigFieldMeta, ConfigSectionMeta};

    let f = |path: &str, kind: &str, unit: Option<&str>, reload_impact: &str| ConfigFieldMeta {
        path: path.into(),
        kind: kind.into(),
        unit: unit.map(str::to_owned),
        protected: !policy.is_safe_editable(path),
        reload_impact: reload_impact.into(),
    };

    vec![
        ConfigSectionMeta {
            id: "node".into(),
            category: "core".into(),
            icon: "globe".into(),
            optional_block: false,
            fields: vec![
                f("node.domain", "string", None, "full_apply"),
                f("node.reality_domain", "string", None, "full_apply"),
                f("node.aliases", "string_list", None, "reload_nginx"),
                f("node.ipv4", "string", None, "full_apply"),
                f("node.ipv6", "string", None, "full_apply"),
                f("shared_console", "boolean", None, "reload_nginx"),
            ],
        },
        ConfigSectionMeta {
            id: "ports".into(),
            category: "network".into(),
            icon: "sliders".into(),
            optional_block: false,
            fields: vec![
                f("ports.http", "number", Some("port"), "reload_nginx"),
                f("ports.https", "number", Some("port"), "full_apply"),
                f("ports.reality", "number", Some("port"), "restart_xray"),
            ],
        },
        ConfigSectionMeta {
            id: "transport".into(),
            category: "network".into(),
            icon: "radio".into(),
            optional_block: false,
            fields: vec![
                f("transport.xhttp.path", "string", None, "full_apply"),
                f("transport.xhttp.mode", "string", None, "restart_xray"),
                f("transport.xhttp.socket", "string", None, "full_apply"),
                f("transport.ws.path", "string", None, "full_apply"),
                f("transport.ws.socket", "string", None, "full_apply"),
                f("transport.reality.path", "string", None, "restart_xray"),
                f("transport.reality.mode", "string", None, "restart_xray"),
            ],
        },
        ConfigSectionMeta {
            id: "tls".into(),
            category: "network".into(),
            icon: "lock".into(),
            optional_block: false,
            fields: vec![
                f("tls.http2", "boolean", None, "reload_nginx"),
                f("tls.http3", "boolean", None, "reload_nginx"),
                f("tls.alt_svc_max_age", "number", Some("s"), "reload_nginx"),
                f("tls.domain_cert_dir", "string", None, "reload_nginx"),
                f("tls.ip_cert_dir", "string", None, "reload_nginx"),
            ],
        },
        ConfigSectionMeta {
            id: "clients".into(),
            category: "clients".into(),
            icon: "git-branch".into(),
            optional_block: false,
            fields: vec![
                f("clients.xhttp_weight", "number", Some("%"), "none"),
                f("clients.ws_weight", "number", Some("%"), "none"),
                f("clients.reality_weight", "number", Some("%"), "none"),
                f("clients.fingerprint_weights", "weight_map", None, "none"),
            ],
        },
        ConfigSectionMeta {
            id: "vless".into(),
            category: "clients".into(),
            icon: "shield-check".into(),
            optional_block: true,
            fields: vec![f("vless.encryption", "boolean", None, "restart_xray")],
        },
        ConfigSectionMeta {
            id: "warp".into(),
            category: "addons".into(),
            icon: "shield".into(),
            optional_block: false,
            fields: vec![
                f("warp.enabled", "boolean", None, "full_apply"),
                f("warp.config_file", "string", None, "full_apply"),
                f(
                    "warp.take_over_default_route",
                    "boolean",
                    None,
                    "full_apply",
                ),
            ],
        },
        ConfigSectionMeta {
            id: "cn_warp".into(),
            category: "addons".into(),
            icon: "network".into(),
            optional_block: true,
            fields: vec![
                f("cn_warp.enabled", "boolean", None, "full_apply"),
                f("cn_warp.interface", "string", None, "full_apply"),
                f("cn_warp.routing_table", "number", None, "full_apply"),
                f("cn_warp.rule_priority", "number", None, "full_apply"),
                f("cn_warp.socket_mark", "number", None, "full_apply"),
                f("cn_warp.geodata_dir", "string", None, "restart_xray"),
            ],
        },
        ConfigSectionMeta {
            id: "website".into(),
            category: "addons".into(),
            icon: "layout-grid".into(),
            optional_block: false,
            fields: vec![
                f("website.root", "string", None, "reload_nginx"),
                f(
                    "website.reserved_paths",
                    "string_list",
                    None,
                    "reload_nginx",
                ),
            ],
        },
        ConfigSectionMeta {
            id: "web_services".into(),
            category: "addons".into(),
            icon: "layers".into(),
            optional_block: true,
            fields: vec![
                f("web_services.enabled", "boolean", None, "full_apply"),
                f(
                    "web_services.librespeed_port",
                    "number",
                    Some("port"),
                    "full_apply",
                ),
                f(
                    "web_services.openlist_port",
                    "number",
                    Some("port"),
                    "full_apply",
                ),
                f(
                    "web_services.download_size_mib",
                    "number",
                    Some("MiB"),
                    "full_apply",
                ),
            ],
        },
        ConfigSectionMeta {
            id: "distribution".into(),
            category: "clients".into(),
            icon: "download".into(),
            optional_block: true,
            fields: vec![f("distribution.enabled", "boolean", None, "reload_nginx")],
        },
        ConfigSectionMeta {
            id: "auth_portal".into(),
            category: "clients".into(),
            icon: "key".into(),
            optional_block: true,
            fields: vec![
                f("auth_portal.root_domain", "string", None, "reload_nginx"),
                f("auth_portal.prefix", "string", None, "reload_nginx"),
            ],
        },
        ConfigSectionMeta {
            id: "policy".into(),
            category: "policy".into(),
            icon: "lock".into(),
            optional_block: false,
            fields: vec![
                f("policy.protect_default_route", "boolean", None, "none"),
                f("policy.require_tls13", "boolean", None, "none"),
                f("policy.require_http2", "boolean", None, "none"),
                f("policy.require_http3", "boolean", None, "none"),
            ],
        },
    ]
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FieldDiff {
    pub field: String,
    pub before: Value,
    pub after: Value,
    pub protected: bool,
}

fn collect_changes(
    a: &Value,
    b: &Value,
    prefix: &str,
    policy: &SafetyPolicy,
    result: &mut Vec<FieldDiff>,
) {
    if a == b {
        return;
    }
    if let (Some(a), Some(b)) = (a.as_object(), b.as_object()) {
        let mut keys: Vec<_> = a.keys().chain(b.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let next = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            collect_changes(
                a.get(key).unwrap_or(&Value::Null),
                b.get(key).unwrap_or(&Value::Null),
                &next,
                policy,
                result,
            );
        }
    } else {
        result.push(FieldDiff {
            field: prefix.to_owned(),
            before: a.clone(),
            after: b.clone(),
            protected: !policy.is_safe_editable(prefix),
        });
    }
}

/// Evaluate a candidate web/API mutation against the active `SafetyPolicy`.
pub fn evaluate_mutation(
    old: &Config,
    new: &Config,
    policy: &SafetyPolicy,
    advanced_unlocked: bool,
) -> Result<Vec<FieldDiff>, DomainError> {
    let a = serde_json::to_value(old).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "serialize old config").with_source(e)
    })?;
    let b = serde_json::to_value(new).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "serialize new config").with_source(e)
    })?;

    let mut diffs = Vec::new();
    collect_changes(&a, &b, "", policy, &mut diffs);

    if !advanced_unlocked && diffs.iter().any(|d| d.protected) {
        return Err(DomainError::policy(
            ErrorCode::ProtectedField,
            "modifying protected fields requires step-up advanced unlock",
        ));
    }

    // Security boundaries preventing arbitrary privileged execution or host file escape.
    for key in ["schema_version", "runtime", "website"] {
        if a[key] != b[key] {
            return Err(DomainError::policy(
                ErrorCode::ImmutableBoundary,
                format!("field `{key}` cannot be mutated remotely"),
            ));
        }
    }
    if let Some(cn) = &new.cn_warp {
        let baseline = old
            .cn_warp
            .clone()
            .unwrap_or_else(|| CnWarp::default_managed(false));
        if cn.config_file != baseline.config_file || cn.geodata_dir != baseline.geodata_dir {
            return Err(DomainError::policy(
                ErrorCode::ImmutableBoundary,
                "CN WARP privileged host paths cannot be mutated remotely",
            ));
        }
    }
    if let Some(web) = &new.web_services {
        let baseline = old
            .web_services
            .clone()
            .unwrap_or_else(|| WebServices::default_managed(false));
        if web.openlist_data_dir != baseline.openlist_data_dir
            || web.openlist_files_dir != baseline.openlist_files_dir
        {
            return Err(DomainError::policy(
                ErrorCode::ImmutableBoundary,
                "OpenList privileged host paths cannot be mutated remotely",
            ));
        }
        if [web.librespeed_port, web.openlist_port]
            .iter()
            .any(|p| policy.reserved_ports.contains(p))
        {
            return Err(DomainError::policy(
                ErrorCode::ReservedPort,
                "website port collides with reserved host port",
            ));
        }
    }
    if new.tls.domain_cert_dir != old.tls.domain_cert_dir
        || new.tls.ip_cert_dir != old.tls.ip_cert_dir
        || new.warp.config_file != old.warp.config_file
        || new.transport.xhttp.socket != old.transport.xhttp.socket
        || new.transport.ws.socket != old.transport.ws.socket
    {
        return Err(DomainError::policy(
            ErrorCode::ImmutableBoundary,
            "privileged certificate, credential, or UDS socket paths cannot be mutated remotely",
        ));
    }

    if policy.protect_default_route && new.warp.take_over_default_route {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "WARP default-route takeover violates active safety policy",
        ));
    }
    if policy.require_tls13 && new.tls.protocols != ["TLSv1.3"] {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "TLSv1.3 is required by active safety policy",
        ));
    }
    if policy.require_http2 && !new.tls.http2 {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "HTTP/2 is required by active safety policy",
        ));
    }
    if policy.require_http3 && !new.tls.http3 {
        return Err(DomainError::policy(
            ErrorCode::PolicyViolation,
            "HTTP/3 is required by active safety policy",
        ));
    }
    if [new.ports.http, new.ports.https, new.ports.reality]
        .iter()
        .any(|p| policy.reserved_ports.contains(p))
    {
        return Err(DomainError::policy(
            ErrorCode::ReservedPort,
            "service port collides with reserved host port",
        ));
    }

    Ok(diffs)
}
