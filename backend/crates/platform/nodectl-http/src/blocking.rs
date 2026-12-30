use crate::auth::{ScopedBlockingClientIp, current_task_client_ip};
use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const DEFAULT_STATIC_READ_LIMIT: usize = 8;
pub const DEFAULT_PEER_FORWARD_LIMIT: usize = 4;
pub const DEFAULT_BACKGROUND_JOBS_LIMIT: usize = 2;

/// Three-bulkhead blocking-work executor backed by `tokio::task::spawn_blocking`,
/// isolated `Semaphore` lanes (`static_read`, `peer_forward`, `background_jobs`),
/// and `ShutdownCoordinator` admission guards.
///
/// Isolating `static_read`, `peer_forward`, and `background_jobs` guarantees that slow
/// cross-node peer forwards or multi-minute ACME/provisioning jobs can never starve `/nc/`
/// static asset reads or local control-plane requests, while in-flight tasks across all
/// lanes drain cleanly on shutdown.
#[derive(Clone)]
pub struct BlockingPool {
    static_read: Arc<Semaphore>,
    peer_forward: Arc<Semaphore>,
    background_jobs: Arc<Semaphore>,
    shutdown: ShutdownCoordinator,
}

impl BlockingPool {
    pub fn new(shutdown: ShutdownCoordinator) -> Self {
        Self::with_bulkheads(
            shutdown,
            DEFAULT_STATIC_READ_LIMIT,
            DEFAULT_PEER_FORWARD_LIMIT,
            DEFAULT_BACKGROUND_JOBS_LIMIT,
        )
    }

    pub fn with_limit(shutdown: ShutdownCoordinator, max_concurrent: usize) -> Self {
        let primary = max_concurrent.max(1);
        let peer = (primary / 2).max(1);
        let jobs = (primary / 4).max(1);
        Self::with_bulkheads(shutdown, primary, peer, jobs)
    }

    pub fn with_bulkheads(
        shutdown: ShutdownCoordinator,
        static_read_limit: usize,
        peer_forward_limit: usize,
        background_jobs_limit: usize,
    ) -> Self {
        Self {
            static_read: Arc::new(Semaphore::new(static_read_limit.max(1))),
            peer_forward: Arc::new(Semaphore::new(peer_forward_limit.max(1))),
            background_jobs: Arc::new(Semaphore::new(background_jobs_limit.max(1))),
            shutdown,
        }
    }

    async fn run_on_lane<T, F>(
        &self,
        lane: &Arc<Semaphore>,
        lane_name: &'static str,
        f: F,
    ) -> Result<T, DomainError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, DomainError> + Send + 'static,
    {
        let Some(in_flight) = self.shutdown.try_admit() else {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "server is shutting down; new operations are rejected",
            ));
        };
        let client_ip = current_task_client_ip();
        let permit = lane.clone().acquire_owned().await.map_err(|_| {
            DomainError::new(
                ErrorCode::Busy,
                format!("blocking executor bulkhead `{lane_name}` is closed"),
            )
        })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _guard = in_flight;
            let _ip_guard = ScopedBlockingClientIp::enter(client_ip);
            f()
        })
        .await
        .map_err(|err| {
            DomainError::new(ErrorCode::Internal, "blocking worker task panicked").with_source(err)
        })?
    }

    /// Execute a fast local read/write or `/nc/` static asset operation on the `static_read` bulkhead.
    pub async fn run_static<T, F>(&self, f: F) -> Result<T, DomainError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, DomainError> + Send + 'static,
    {
        self.run_on_lane(&self.static_read, "static_read", f).await
    }

    /// Execute a cross-node `X-Nodectl-Peer` federation call on the isolated `peer_forward` bulkhead.
    pub async fn run_peer<T, F>(&self, f: F) -> Result<T, DomainError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, DomainError> + Send + 'static,
    {
        self.run_on_lane(&self.peer_forward, "peer_forward", f)
            .await
    }

    /// Execute a heavy background job step on the isolated `background_jobs` bulkhead.
    pub async fn run_job<T, F>(&self, f: F) -> Result<T, DomainError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, DomainError> + Send + 'static,
    {
        self.run_on_lane(&self.background_jobs, "background_jobs", f)
            .await
    }

    /// Default local control-plane execution lane (routes to `static_read` bulkhead).
    pub async fn run<T, F>(&self, f: F) -> Result<T, DomainError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, DomainError> + Send + 'static,
    {
        self.run_static(f).await
    }

    /// Spawn a fire-and-forget background blocking task tracked by `ShutdownCoordinator`
    /// and isolated inside the `background_jobs` bulkhead (e.g. asynchronous config/DNS/probe jobs).
    pub fn spawn_background<F>(&self, f: F) -> Result<(), DomainError>
    where
        F: FnOnce() + Send + 'static,
    {
        let Some(in_flight) = self.shutdown.try_admit() else {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "server is shutting down; cannot schedule background task",
            ));
        };
        let sem = Arc::clone(&self.background_jobs);
        let client_ip = current_task_client_ip();
        tokio::spawn(async move {
            let Ok(permit) = sem.acquire_owned().await else {
                drop(in_flight);
                return;
            };
            let _ = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _guard = in_flight;
                let _ip_guard = ScopedBlockingClientIp::enter(client_ip);
                f();
            })
            .await;
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[tokio::test]
    async fn blocking_pool_executes_and_rejects_after_quiesce() {
        let sd = ShutdownCoordinator::new();
        let pool = BlockingPool::new(sd.clone());
        let val = pool.run(|| Ok(42usize)).await.unwrap();
        assert_eq!(val, 42);
        assert_eq!(sd.in_flight(), 0);

        sd.begin_quiesce();
        let err = pool.run(|| Ok(1usize)).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn saturating_background_jobs_and_peer_forward_never_starves_static_read() {
        let sd = ShutdownCoordinator::new();
        let pool = BlockingPool::with_bulkheads(sd.clone(), 4, 2, 2);

        // Saturate all 2 `background_jobs` permits.
        let (job_ready_tx, job_ready_rx) = mpsc::channel();
        let (job_rel_tx1, job_rel_rx1) = mpsc::channel();
        let (job_rel_tx2, job_rel_rx2) = mpsc::channel();
        let jr1 = job_ready_tx.clone();
        pool.spawn_background(move || {
            let _ = jr1.send(());
            let _ = job_rel_rx1.recv();
        })
        .unwrap();
        let jr2 = job_ready_tx.clone();
        pool.spawn_background(move || {
            let _ = jr2.send(());
            let _ = job_rel_rx2.recv();
        })
        .unwrap();
        job_ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        job_ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Saturate all 2 `peer_forward` permits.
        let (peer_ready_tx, peer_ready_rx) = mpsc::channel();
        let (peer_rel_tx1, peer_rel_rx1) = mpsc::channel();
        let (peer_rel_tx2, peer_rel_rx2) = mpsc::channel();
        let p1 = pool.clone();
        let pr1 = peer_ready_tx.clone();
        let peer_h1 = tokio::spawn(async move {
            p1.run_peer(move || {
                let _ = pr1.send(());
                let _ = peer_rel_rx1.recv();
                Ok(())
            })
            .await
        });
        let p2 = pool.clone();
        let pr2 = peer_ready_tx.clone();
        let peer_h2 = tokio::spawn(async move {
            p2.run_peer(move || {
                let _ = pr2.send(());
                let _ = peer_rel_rx2.recv();
                Ok(())
            })
            .await
        });
        peer_ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        peer_ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Confirm `peer_forward` and `background_jobs` lanes are genuinely saturated.
        assert!(
            tokio::time::timeout(Duration::from_millis(40), pool.run_peer(|| Ok(1)))
                .await
                .is_err(),
            "peer_forward lane should be saturated"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(40), pool.run_job(|| Ok(1)))
                .await
                .is_err(),
            "background_jobs lane should be saturated"
        );

        // Meanwhile, `static_read` (`run_static` and default `run`) completes immediately!
        for i in 0..8usize {
            let fast = tokio::time::timeout(
                Duration::from_millis(500),
                pool.run_static(move || Ok(i * 10)),
            )
            .await
            .expect("static_read must NOT be starved by saturated peer/job lanes")
            .unwrap();
            assert_eq!(fast, i * 10);
        }

        // Release all held tasks and verify clean quiescent drain.
        let _ = job_rel_tx1.send(());
        let _ = job_rel_tx2.send(());
        let _ = peer_rel_tx1.send(());
        let _ = peer_rel_tx2.send(());
        peer_h1.await.unwrap().unwrap();
        peer_h2.await.unwrap().unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while sd.in_flight() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sd.in_flight(), 0);
    }
}
