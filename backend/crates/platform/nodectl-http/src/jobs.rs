use nodectl_contracts::{
    Config, JobStep, JobStepStatus, Secrets, api_dto::JobStatusResponse, policy::FieldDiff,
};
use nodectl_kernel::{
    DomainError, ErrorCode, digest_bytes,
    fs_atomic::{atomic_write, private_dir},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_PLANS: usize = 16;
const PLAN_TTL_SECS: u64 = 600;
const MAX_JOBS: usize = 100;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug)]
pub struct StagedPlan {
    pub id: String,
    pub created: u64,
    pub revision: String,
    pub config: Config,
    pub secrets: Secrets,
    pub changes: Vec<FieldDiff>,
    pub checked_release: Option<String>,
}

/// Bounded 10-minute TTL staging cache for configuration preview -> check -> apply plans.
#[derive(Default)]
pub struct PlanCache {
    plans: BTreeMap<String, StagedPlan>,
}

impl PlanCache {
    pub fn insert(&mut self, mut plan: StagedPlan) -> String {
        let now = now_secs();
        self.plans
            .retain(|_, p| now.saturating_sub(p.created) < PLAN_TTL_SECS);
        while self.plans.len() >= MAX_PLANS {
            if let Some(oldest) = self
                .plans
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(k, _)| k.clone())
            {
                self.plans.remove(&oldest);
            } else {
                break;
            }
        }
        plan.created = now;
        let id = plan.id.clone();
        self.plans.insert(id.clone(), plan);
        id
    }

    pub fn get(&mut self, id: &str) -> Result<&StagedPlan, DomainError> {
        let now = now_secs();
        self.plans
            .retain(|_, p| now.saturating_sub(p.created) < PLAN_TTL_SECS);
        self.plans
            .get(id)
            .ok_or_else(|| DomainError::new(ErrorCode::StaleRevision, "plan expired or not found"))
    }

    pub fn get_mut(&mut self, id: &str) -> Result<&mut StagedPlan, DomainError> {
        let now = now_secs();
        self.plans
            .retain(|_, p| now.saturating_sub(p.created) < PLAN_TTL_SECS);
        self.plans
            .get_mut(id)
            .ok_or_else(|| DomainError::new(ErrorCode::StaleRevision, "plan expired or not found"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub kind: String,
    pub started: u64,
    pub finished: Option<u64>,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub message: Option<String>,
    pub result: Option<Value>,
    #[serde(default)]
    pub steps: Vec<JobStep>,
}

impl From<&JobRecord> for JobStatusResponse {
    fn from(value: &JobRecord) -> Self {
        Self {
            id: value.id.clone(),
            kind: value.kind.clone(),
            started: value.started,
            finished: value.finished,
            ok: value.ok,
            error: value.error.clone(),
            message: value.message.clone(),
            result: value.result.clone(),
            steps: value.steps.clone(),
        }
    }
}

/// Persistent single-slot background job tracker (`admin/jobs.json`, bounded to 100 entries).
pub struct JobRunner {
    state_dir: PathBuf,
    jobs: Vec<JobRecord>,
}

impl JobRunner {
    pub fn load(admin_state_dir: PathBuf) -> Self {
        let path = admin_state_dir.join("jobs.json");
        let mut jobs = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<JobRecord>>(&b).ok())
            .unwrap_or_default();
        let mut recovered = false;
        let now = now_secs();
        for job in &mut jobs {
            if job.finished.is_none() {
                job.finished = Some(now);
                job.ok = Some(false);
                job.error = Some(ErrorCode::InterruptedTransaction.as_str().to_owned());
                job.message = Some("process restarted while job was in progress".into());
                for step in &mut job.steps {
                    if step.status == JobStepStatus::Running {
                        step.status = JobStepStatus::Failed;
                        step.detail = Some("interrupted by process restart".into());
                    }
                }
                recovered = true;
            }
        }
        let runner = Self {
            state_dir: admin_state_dir,
            jobs,
        };
        if recovered {
            // best-effort: startup crash recovery persists terminal states if storage is writable.
            let _ = runner.persist();
        }
        runner
    }

    pub fn is_busy(&self) -> bool {
        self.jobs.iter().any(|j| j.finished.is_none())
    }

    pub fn start(&mut self, kind: &str) -> Result<JobRecord, DomainError> {
        self.start_with_steps(kind, &[])
    }

    pub fn start_with_steps(
        &mut self,
        kind: &str,
        step_ids: &[&str],
    ) -> Result<JobRecord, DomainError> {
        if self.is_busy() {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "another asynchronous operation is currently running",
            ));
        }
        let seed = format!("{}:{}:{}", kind, now_secs(), uuid::Uuid::new_v4());
        let steps = step_ids
            .iter()
            .map(|id| JobStep {
                id: (*id).to_owned(),
                status: JobStepStatus::Pending,
                detail: None,
            })
            .collect();
        let record = JobRecord {
            id: digest_bytes(seed.as_bytes()),
            kind: kind.to_owned(),
            started: now_secs(),
            finished: None,
            ok: None,
            error: None,
            message: None,
            result: None,
            steps,
        };
        self.jobs.push(record.clone());
        if self.jobs.len() > MAX_JOBS {
            let drain = self.jobs.len() - MAX_JOBS;
            self.jobs.drain(0..drain);
        }
        self.persist()?;
        Ok(record)
    }

    pub fn update_step(
        &mut self,
        job_id: &str,
        step_id: &str,
        status: JobStepStatus,
        detail: Option<String>,
    ) -> Result<(), DomainError> {
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == job_id) else {
            return Err(DomainError::new(ErrorCode::NotFound, "job not found"));
        };
        if let Some(step) = job.steps.iter_mut().find(|s| s.id == step_id) {
            step.status = status;
            step.detail = detail;
        } else {
            job.steps.push(JobStep {
                id: step_id.to_owned(),
                status,
                detail,
            });
        }
        self.persist()
    }

    pub fn finish(
        &mut self,
        id: &str,
        outcome: Result<Value, DomainError>,
    ) -> Result<(), DomainError> {
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) else {
            return Err(DomainError::new(ErrorCode::NotFound, "job not found"));
        };
        job.finished = Some(now_secs());
        match outcome {
            Ok(val) => {
                job.ok = Some(true);
                job.result = Some(val);
            }
            Err(err) => {
                job.ok = Some(false);
                job.error = Some(err.code.as_str().to_owned());
                job.message = Some(err.detail);
            }
        }
        self.persist()
    }

    pub fn get(&self, id: &str) -> Option<&JobRecord> {
        self.jobs.iter().find(|j| j.id == id)
    }

    pub fn recent(&self, limit: usize) -> Vec<JobRecord> {
        let mut out = self.jobs.clone();
        out.reverse();
        out.truncate(limit);
        out
    }

    fn persist(&self) -> Result<(), DomainError> {
        private_dir(&self.state_dir)?;
        let bytes = serde_json::to_vec_pretty(&self.jobs).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode jobs.json").with_source(e)
        })?;
        atomic_write(&self.state_dir.join("jobs.json"), &bytes)
    }
}
