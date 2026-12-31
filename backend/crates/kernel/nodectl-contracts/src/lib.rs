#![forbid(unsafe_code)]

//! Shared narrow contracts for `nodectl`.
//!
//! This crate is 100% pure: zero subprocess execution, zero systemd calls,
//! zero HTTP servers, and zero hardcoded deployment-provider presets.

pub mod api_dto;
pub mod auth;
pub mod catalogue;
pub mod config;
pub mod edge;
pub mod egress;
pub mod lifecycle;
pub mod policy;
pub mod ports;
pub mod spi;

pub use config::{Config, Secrets, ValidatedConfig};
pub use lifecycle::{
    AdminUnitSpec, JobStep, JobStepStatus, NodePhase, OriginPolicy, TlsBootstrapMode,
};
pub use policy::{FieldDiff, SafetyPolicy, build_config_catalog, evaluate_mutation};
pub use spi::{
    DomainDescriptor, DomainDescriptorSnapshot, DomainModule, DowngradeFloorContributor,
    HealthCheck, HealthContributor, LifecycleContributor, PresetDescriptor, PresetProvider,
    PresetSeed, RenderContributor, RenewHookContributor, RuntimeAdapter,
};
