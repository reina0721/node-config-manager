#![forbid(unsafe_code)]

//! Quadrant 4 external infrastructure adapters.
//!
//! Strictly decoupled from TTY prompts and domain orchestration: tokens and inputs
//! are injected explicitly via narrow arguments and `ProcessRunner` / `KeyGeneratorPort`.

pub mod acme;
pub mod cloudflare;
pub mod xray_keygen;

pub use acme::{InfraDnsTlsProvisioner, verify_certificate_chain};
pub use cloudflare::{CloudflareClient, DnsChange, DnsRecordSpec};
pub use xray_keygen::XrayKeyGenerator;
