#![forbid(unsafe_code)]

//! Quadrant 4 optional patched proxy runtime adapters (`RuntimeAdapter` SPI).

use nodectl_contracts::{Config, RuntimeAdapter, catalogue::Protocol};
use nodectl_kernel::DomainError;
use nodectl_sys_host::{artifacts::component_digest, trusted_binary};
use std::path::Path;

pub const AMNEZIAWG_PARAMETERS: &str = include_str!("../assets/amneziawg-parameters.conf");

pub const SING_BOX_BINARY: &str = "/usr/local/bin/nodectl-sing-box";
pub const MTG_BINARY: &str = "/usr/local/bin/nodectl-mtg";
pub const AMNEZIAWG_BINARY: &str = "/usr/local/bin/nodectl-xray-amneziawg";
pub const MASQUE_BINARY: &str = "/usr/local/bin/nodectl-xray-masque";

fn has_enabled_protocol(config: &Config, target: Protocol) -> bool {
    config.management.as_ref().is_some_and(|m| {
        m.inbounds
            .values()
            .any(|ib| ib.enabled && ib.protocol == target)
    })
}

fn verify_locked_binary(component: &str, binary_path: &str) -> Result<(), DomainError> {
    let path = Path::new(binary_path);
    trusted_binary(path)?;
    let expected = component_digest(component)?;
    let observed = nodectl_kernel::digest_file(path)?;
    if observed != expected {
        return Err(DomainError::new(
            nodectl_kernel::ErrorCode::PolicyViolation,
            format!("adapter binary `{component}` digest mismatch"),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TuicAdapter;
impl RuntimeAdapter for TuicAdapter {
    fn name(&self) -> &'static str {
        "sing-box"
    }
    fn is_active(&self, config: &Config) -> bool {
        has_enabled_protocol(config, Protocol::Tuic)
    }
    fn verify_binary(&self) -> Result<(), DomainError> {
        verify_locked_binary("sing-box", SING_BOX_BINARY)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MtprotoAdapter;
impl RuntimeAdapter for MtprotoAdapter {
    fn name(&self) -> &'static str {
        "mtg-multi"
    }
    fn is_active(&self, config: &Config) -> bool {
        has_enabled_protocol(config, Protocol::Mtproto)
    }
    fn verify_binary(&self) -> Result<(), DomainError> {
        verify_locked_binary("mtg-multi", MTG_BINARY)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AmneziawgAdapter;
impl RuntimeAdapter for AmneziawgAdapter {
    fn name(&self) -> &'static str {
        "xray-amneziawg"
    }
    fn is_active(&self, config: &Config) -> bool {
        has_enabled_protocol(config, Protocol::Amneziawg)
    }
    fn verify_binary(&self) -> Result<(), DomainError> {
        verify_locked_binary("xray-amneziawg", AMNEZIAWG_BINARY)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MasqueAdapter;
impl RuntimeAdapter for MasqueAdapter {
    fn name(&self) -> &'static str {
        "xray-masque"
    }
    fn is_active(&self, config: &Config) -> bool {
        has_enabled_protocol(config, Protocol::Masque)
    }
    fn verify_binary(&self) -> Result<(), DomainError> {
        verify_locked_binary("xray-masque", MASQUE_BINARY)
    }
}
