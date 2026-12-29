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
        is_catalogue || self.safe_editable_fields.iter().any(|f| f == field)
    }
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
