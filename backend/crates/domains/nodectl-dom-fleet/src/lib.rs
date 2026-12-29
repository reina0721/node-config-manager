#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: multi-node fleet federation and pinned HTTPS peer forwarding.

use nodectl_contracts::ports::{CommandSpec, FleetForwardPort, ProcessRunner};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use nodectl_sys_store::ReleaseStore;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MAX_GRANTS: usize = 32;
const MAX_PEERS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerScope {
    Read,
    Manage,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetGrant {
    pub id: Uuid,
    pub name: String,
    pub scope: PeerScope,
    pub digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetPeer {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub address: String,
    pub port: u16,
    pub token: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FleetState {
    pub grants: Vec<FleetGrant>,
    pub peers: Vec<FleetPeer>,
}

pub struct FleetDomain {
    store: ReleaseStore,
    runner: Arc<dyn ProcessRunner>,
}

impl FleetDomain {
    pub fn new(store: ReleaseStore, runner: Arc<dyn ProcessRunner>) -> Self {
        Self { store, runner }
    }

    fn state_path(&self) -> PathBuf {
        self.store.state_dir.join("admin/fleet.json")
    }

    pub fn load(&self) -> Result<FleetState, DomainError> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(FleetState::default());
        }
        check_private(&path, false)?;
        let bytes = fs::read(&path).map_err(|e| DomainError::io("read fleet.json", e))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::new(ErrorCode::ValidationFailed, "corrupt fleet.json").with_source(e)
        })
    }

    fn save(&self, state: &FleetState) -> Result<(), DomainError> {
        private_dir(&self.store.state_dir.join("admin"))?;
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode fleet.json").with_source(e)
        })?;
        atomic_write(&self.state_path(), &bytes)
    }

    pub fn list(&self) -> Result<Value, DomainError> {
        let state = self.load()?;
        Ok(json!({
            "grants": state.grants.iter().map(|g| json!({
                "id": g.id, "name": g.name, "scope": g.scope
            })).collect::<Vec<_>>(),
            "peers": state.peers.iter().map(|p| json!({
                "id": p.id, "name": p.name, "hostname": p.hostname, "address": p.address, "port": p.port
            })).collect::<Vec<_>>()
        }))
    }

    pub fn create_grant(
        &self,
        name: &str,
        scope: PeerScope,
    ) -> Result<(Uuid, String), DomainError> {
        let mut state = self.load()?;
        if state.grants.len() >= MAX_GRANTS || name.trim().is_empty() || name.len() > 80 {
            return Err(DomainError::validation(
                "invalid grant name or grant limit reached",
            ));
        }
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let id = Uuid::new_v4();
        state.grants.push(FleetGrant {
            id,
            name: name.trim().to_owned(),
            scope,
            digest: digest_bytes(token.as_bytes()),
        });
        self.save(&state)?;
        Ok((id, token))
    }

    pub fn register_peer(
        &self,
        name: &str,
        hostname: &str,
        address: &str,
        port: u16,
        token: &str,
    ) -> Result<Uuid, DomainError> {
        let mut state = self.load()?;
        if state.peers.len() >= MAX_PEERS
            || name.trim().is_empty()
            || !nodectl_contracts::config::domain(hostname)
            || address.parse::<IpAddr>().is_err()
            || port == 0
            || token.len() != 64
        {
            return Err(DomainError::validation("invalid peer registration fields"));
        }
        let id = Uuid::new_v4();
        state.peers.push(FleetPeer {
            id,
            name: name.trim().to_owned(),
            hostname: hostname.to_owned(),
            address: address.to_owned(),
            port,
            token: token.to_owned(),
        });
        self.save(&state)?;
        Ok(id)
    }

    pub fn remove(&self, id: Uuid, is_grant: bool) -> Result<(), DomainError> {
        let mut state = self.load()?;
        let removed = if is_grant {
            let before = state.grants.len();
            state.grants.retain(|g| g.id != id);
            state.grants.len() != before
        } else {
            let before = state.peers.len();
            state.peers.retain(|p| p.id != id);
            state.peers.len() != before
        };
        if !removed {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                "fleet entry not found",
            ));
        }
        self.save(&state)
    }

    pub fn authenticate_bearer(&self, token: &str) -> Result<PeerScope, DomainError> {
        if token.len() != 64 {
            return Err(DomainError::new(
                ErrorCode::PeerDenied,
                "invalid peer bearer token",
            ));
        }
        let state = self.load()?;
        let candidate = digest_bytes(token.as_bytes());
        for grant in &state.grants {
            if bool::from(grant.digest.as_bytes().ct_eq(candidate.as_bytes())) {
                return Ok(grant.scope);
            }
        }
        Err(DomainError::new(
            ErrorCode::PeerDenied,
            "unknown peer grant",
        ))
    }
}

impl FleetForwardPort for FleetDomain {
    fn forward(
        &self,
        peer_id: Uuid,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), DomainError> {
        let state = self.load()?;
        let peer = state
            .peers
            .iter()
            .find(|p| p.id == peer_id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "unknown fleet peer"))?;
        let url = format!(
            "https://{}:{}/nc/api/peer/{}",
            peer.hostname,
            peer.port,
            path.trim_start_matches('/')
        );
        let resolve = format!("{}:{}:{}", peer.hostname, peer.port, peer.address);
        let mut cfg = format!("header = \"Authorization: Bearer {}\"\n", peer.token);
        if let Some(bytes) = body {
            let text = String::from_utf8_lossy(bytes);
            cfg.push_str("header = \"Content-Type: application/json\"\n");
            cfg.push_str(&format!(
                "data-raw = {}\n",
                serde_json::to_string(text.as_ref()).unwrap_or_default()
            ));
        }
        let spec = CommandSpec::new(
            "/usr/bin/curl",
            [
                "--disable",
                "--proto",
                "=https",
                "--tlsv1.3",
                "--silent",
                "--show-error",
                "--connect-timeout",
                "10",
                "--max-time",
                "25",
                "--resolve",
                &resolve,
                "-X",
                method,
                "--config",
                "-",
                &url,
            ],
        )
        .with_timeout(Duration::from_secs(30))
        .with_stdin(cfg.into_bytes());
        let out = self
            .runner
            .run(&spec)
            .map_err(|_| DomainError::new(ErrorCode::PeerUnreachable, "fleet peer unreachable"))?;
        Ok((200, out.stdout))
    }
}
