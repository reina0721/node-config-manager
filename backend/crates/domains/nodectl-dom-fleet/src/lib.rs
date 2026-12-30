#![forbid(unsafe_code)]

//! Quadrant 3 autonomous domain leaf: multi-node fleet federation and pinned HTTPS peer forwarding.
//!
//! Sole owner of `admin/fleet.json`, `/fleet/*` management routes, and `/peer/*` incoming
//! Bearer-authenticated federation routes.

pub mod dto;
pub mod http;

pub use http::{FleetApiDoc, FleetHttpContributor};
pub use nodectl_contracts::ports::PeerScope;

use nodectl_contracts::{
    DomainDescriptor, DomainModule, DowngradeFloorContributor,
    ports::{CommandSpec, FleetAuthPort, FleetForwardPort, ProcessRunner},
};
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
        let trimmed_addr = address.trim();
        let trimmed_host = hostname.trim().to_ascii_lowercase();
        let valid_host = nodectl_contracts::config::domain(&trimmed_host)
            || trimmed_host == "localhost"
            || trimmed_host.parse::<IpAddr>().is_ok();
        if state.peers.len() >= MAX_PEERS
            || name.trim().is_empty()
            || !valid_host
            || trimmed_addr.parse::<IpAddr>().is_err()
            || port == 0
            || token.len() != 64
            || !token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(DomainError::validation("invalid peer registration fields"));
        }
        let id = Uuid::new_v4();
        state.peers.push(FleetPeer {
            id,
            name: name.trim().to_owned(),
            hostname: trimmed_host,
            address: trimmed_addr.to_owned(),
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
}

struct FleetDowngradeFloor;

impl DowngradeFloorContributor for FleetDowngradeFloor {
    fn id(&self) -> &'static str {
        "dom.fleet"
    }

    fn minimum_version(
        &self,
        state_dir: &std::path::Path,
    ) -> Result<Option<(u32, u32, u32)>, DomainError> {
        if state_dir.join("admin/fleet.json").exists() {
            Ok(Some((0, 19, 0)))
        } else {
            Ok(None)
        }
    }

    fn reason(&self) -> &'static str {
        "persisted fleet grants/peers require nodectl >= v0.19.0"
    }
}

impl DomainModule for FleetDomain {
    fn descriptor(&self) -> DomainDescriptor {
        DomainDescriptor {
            id: "dom.fleet",
            depends_on: &["sys.store"],
            owned_state_paths: &["admin/fleet.json"],
            managed_systemd_units: &[],
            config_sections: &[],
        }
    }

    fn downgrade_floor(&self) -> Option<Arc<dyn DowngradeFloorContributor>> {
        Some(Arc::new(FleetDowngradeFloor))
    }
}

impl FleetAuthPort for FleetDomain {
    fn authenticate_bearer(&self, token: &str) -> Result<PeerScope, DomainError> {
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
                "--write-out",
                "\n%{http_code}",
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

        let raw = out.stdout;
        if let Some(pos) = raw.iter().rposition(|&b| b == b'\n')
            && let Ok(code_str) = std::str::from_utf8(&raw[pos + 1..])
            && let Ok(status) = code_str.trim().parse::<u16>()
        {
            return Ok((status, raw[..pos].to_vec()));
        }
        Ok((200, raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::ports::CommandOutput;

    struct DummyRunner;
    impl ProcessRunner for DummyRunner {
        fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            Ok(CommandOutput {
                exit_code: 0,
                stdout: b"{\"version\":\"0.19.0\"}\n200".to_vec(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn grant_digest_auth_and_peer_registration_work_and_never_store_plaintext_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ReleaseStore::new(tmp.path().join("cfg"), tmp.path().join("state")).unwrap();
        let dom = FleetDomain::new(store.clone(), Arc::new(DummyRunner));

        let (gid, token) = dom.create_grant("controller", PeerScope::Manage).unwrap();
        let raw_disk = fs::read_to_string(store.state_dir.join("admin/fleet.json")).unwrap();
        assert!(
            !raw_disk.contains(&token),
            "grant token must never be stored in plaintext"
        );
        assert_eq!(dom.authenticate_bearer(&token).unwrap(), PeerScope::Manage);
        assert!(dom.authenticate_bearer("bad").is_err());

        let pid = dom
            .register_peer("sg-1", "sg.example.com", "203.0.113.10", 443, &token)
            .unwrap();
        let (code, body) = dom.forward(pid, "GET", "/overview", None).unwrap();
        assert_eq!(code, 200);
        assert!(String::from_utf8_lossy(&body).contains("0.19.0"));

        dom.remove(gid, true).unwrap();
        assert!(dom.authenticate_bearer(&token).is_err());
    }
}
