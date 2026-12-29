#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: protected node distribution and claim portal.
//!
//! Owns colocated `assets/*` and `templates/nodectl-share.service.tpl`. Communicates
//! with enrollment strictly through `nodectl_contracts::ports::EnrollmentPort` (zero direct
//! dependency on `nodectl-dom-proxy-access`).

use nodectl_contracts::{
    LifecycleContributor, RenderContributor,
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
use std::{collections::BTreeMap, fs};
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
        };
        let bytes = serde_json::to_vec_pretty(&record).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode access.json").with_source(e)
        })?;
        atomic_write(&dir.join("access.json"), &bytes)?;
        Ok(token)
    }

    pub fn revoke_token(store: &ReleaseStore) -> Result<(), DomainError> {
        let dir = store.state_dir.join("distribution");
        private_dir(&dir)?;
        let record = AccessRecord {
            token_sha256: String::new(),
            revoked: true,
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
        if ctx.validated.config().distribution.is_some() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_verifies_and_revokes_distribution_token() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let token = ShareDomain::rotate_token(&store).unwrap();
        assert!(ShareDomain::verify_token(&store, &token));
        assert!(!ShareDomain::verify_token(&store, "wrong"));
        ShareDomain::revoke_token(&store).unwrap();
        assert!(!ShareDomain::verify_token(&store, &token));
    }
}
