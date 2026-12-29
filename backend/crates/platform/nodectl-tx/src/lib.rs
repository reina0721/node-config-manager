#![forbid(unsafe_code)]

//! Quadrant 2 transactional lifecycle engine, Plan/Job staging runner, and HTTP security policy.

pub mod http_policy;
pub mod jobs;
pub mod transaction;

pub use http_policy::{error_response, security_headers};
pub use jobs::{JobRecord, JobRunner, PlanCache, StagedPlan};
pub use transaction::{Applied, Checked, Committed, Prepared, ReferenceClient, Transaction};
