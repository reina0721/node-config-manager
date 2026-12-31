#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: protected node distribution and claim portal.
//!
//! Sole owner of `distribution/access.json`, the UDS `/nodes/` HTTP portal, and `/share/*`
//! management endpoints. Communicates with enrollment strictly through `EnrollmentPort`
//! (zero direct dependency on `nodectl-dom-proxy-access`).

pub mod dto;
pub mod http;
pub mod uds_server;

pub use http::{ShareApiDoc, ShareHttpContributor};
pub use uds_server::{SharePortalState, build_share_router};

use nodectl_contracts::{
    Config, DomainDescriptor, DomainModule, HealthCheck, HealthContributor, LifecycleContributor,
    RenderContributor,
    spi::{NginxFragments, RenderContext},
};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use nodectl_sys_store::ReleaseStore;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, sync::Arc};
use subtle::ConstantTimeEq;

pub const SHARE_INDEX_HTML: &[u8] = include_bytes!("../assets/index.html");
pub const SHARE_APP_JS: &[u8] = include_bytes!("../assets/app.js");
pub const SHARE_APP_CSS: &[u8] = include_bytes!("../assets/app.css");
pub const SHARE_CLAIM_HTML: &[u8] = include_bytes!("../assets/claim.html");
pub const SHARE_CLAIM_JS: &[u8] = include_bytes!("../assets/claim.js");
pub const SHARE_SERVICE_TPL: &[u8] = include_bytes!("../templates/nodectl-share.service.tpl");

pub const SHARE_SOCKET: &str = "/run/nodectl-share/api.sock";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessRecord {
    token_sha256: String,
    revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_token: Option<String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ShareDomain;

impl ShareDomain {
    pub const fn new() -> Self {
        Self
    }

    pub fn nginx_route() -> String {
        format!(
            "location ^~ /nodes/ {{\n            limit_req zone=node_distribution burst=10 nodelay;\n            limit_conn node_distribution_connections 10;\n            proxy_pass http://unix:{SHARE_SOCKET};\n            proxy_set_header Host $host;\n            proxy_set_header X-Forwarded-Proto https;\n        }}"
        )
    }

    pub fn rotate_token(store: &ReleaseStore) -> Result<String, DomainError> {
        let dir = store.state_dir.join("distribution");
        private_dir(&dir)?;
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let record = AccessRecord {
            token_sha256: digest_bytes(token.as_bytes()),
            revoked: false,
            sealed_token: Some(token.clone()),
        };
        let bytes = serde_json::to_vec_pretty(&record).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode access.json").with_source(e)
        })?;
        atomic_write(&dir.join("access.json"), &bytes)?;
        Ok(token)
    }

    /// Reveal the active owner-only distribution token for root SSH recovery (`nodectl share reveal`).
    pub fn reveal_token(store: &ReleaseStore) -> Result<String, DomainError> {
        let path = store.state_dir.join("distribution/access.json");
        check_private(&path, false)?;
        let raw = fs::read(&path).map_err(|e| DomainError::io("read access.json", e))?;
        let record: AccessRecord = serde_json::from_slice(&raw).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "corrupt access.json").with_source(e)
        })?;
        if record.revoked {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                "distribution token is revoked; run `nodectl share rotate` to issue a new token",
            ));
        }
        record.sealed_token.ok_or_else(|| {
            DomainError::new(
                ErrorCode::NotFound,
                "legacy digest-only token cannot be revealed; run `nodectl share rotate`",
            )
        })
    }

    pub fn revoke_token(store: &ReleaseStore) -> Result<(), DomainError> {
        let dir = store.state_dir.join("distribution");
        private_dir(&dir)?;
        let record = AccessRecord {
            token_sha256: String::new(),
            revoked: true,
            sealed_token: None,
        };
        let bytes = serde_json::to_vec_pretty(&record).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode access.json").with_source(e)
        })?;
        atomic_write(&dir.join("access.json"), &bytes)
    }

    pub fn verify_token(store: &ReleaseStore, token: &str) -> bool {
        let path = store.state_dir.join("distribution/access.json");
        if check_private(&path, false).is_err() {
            return false;
        }
        let Ok(raw) = fs::read(&path) else {
            return false;
        };
        let Ok(record) = serde_json::from_slice::<AccessRecord>(&raw) else {
            return false;
        };
        if record.revoked || token.len() != 64 {
            return false;
        }
        let digest = digest_bytes(token.as_bytes());
        bool::from(record.token_sha256.as_bytes().ct_eq(digest.as_bytes()))
    }

    pub fn access_status(store: &ReleaseStore) -> Value {
        let path = store.state_dir.join("distribution/access.json");
        let record = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<AccessRecord>(&b).ok());
        match record {
            Some(r) if !r.revoked && !r.token_sha256.is_empty() => {
                json!({ "configured": true, "revoked": false })
            }
            Some(_) => json!({ "configured": false, "revoked": true }),
            None => json!({ "configured": false, "revoked": false }),
        }
    }
}

impl DomainModule for ShareDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.share",
            depends_on: &["sys.store"],
            owned_state_paths: &["distribution/access.json"],
            managed_systemd_units: &["nodectl-share"],
            config_sections: &["distribution"],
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

impl RenderContributor for ShareDomain {
    fn id(&self) -> &'static str {
        "dom.share"
    }

    fn contribute_nginx(
        &self,
        ctx: &RenderContext<'_>,
        out: &mut NginxFragments,
    ) -> Result<(), DomainError> {
        if ctx.validated.config().distributes() {
            out.share_route = Some(Self::nginx_route());
        }
        Ok(())
    }

    fn contribute_files(
        &self,
        ctx: &RenderContext<'_>,
        files: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), DomainError> {
        if ctx.validated.config().distributes() {
            files.insert(
                "systemd/nodectl-share.service".into(),
                SHARE_SERVICE_TPL.to_vec(),
            );
        }
        Ok(())
    }
}

impl LifecycleContributor for ShareDomain {
    fn id(&self) -> &'static str {
        "dom.share"
    }
}

impl HealthContributor for ShareDomain {
    fn id(&self) -> &'static str {
        "dom.share"
    }

    fn check(&self, config: &Config) -> Result<Vec<HealthCheck>, DomainError> {
        if !config.distributes() {
            return Ok(Vec::new());
        }
        Ok(vec![
            HealthCheck::new(
                "share",
                true,
                format!("protected /nodes/ UDS distribution configured ({SHARE_SOCKET})"),
            )
            .with_check_id("share_uds_configured")
            .with_param("socket", SHARE_SOCKET),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_reveals_verifies_and_revokes_distribution_token() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let token = ShareDomain::rotate_token(&store).unwrap();
        assert_eq!(ShareDomain::reveal_token(&store).unwrap(), token);
        assert!(ShareDomain::verify_token(&store, &token));
        assert!(!ShareDomain::verify_token(&store, "wrong"));
        ShareDomain::revoke_token(&store).unwrap();
        assert!(!ShareDomain::verify_token(&store, &token));
        assert!(ShareDomain::reveal_token(&store).is_err());

        let tpl = String::from_utf8_lossy(SHARE_SERVICE_TPL);
        assert!(tpl.contains("Group=www-data"));
    }
}
