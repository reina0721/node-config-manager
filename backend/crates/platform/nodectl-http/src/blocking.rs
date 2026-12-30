use nodectl_kernel::{DomainError, ErrorCode, ShutdownCoordinator};
use std::sync::Arc;
use tokio::sync::Semaphore;

const DEFAULT_MAX_BLOCKING_OPS: usize = 8;

/// Bounded blocking-work executor backed by `tokio::task::spawn_blocking`, a concurrency
/// `Semaphore`, and `ShutdownCoordinator` admission guards.
///
/// Prevents synchronous filesystem, PBKDF2, or subprocess operations from starving Tokio
/// async worker threads and guarantees in-flight blocking tasks drain cleanly on shutdown.
#[derive(Clone)]
pub struct BlockingPool {
    semaphore: Arc<Semaphore>,
    shutdown: ShutdownCoordinator,
}

impl BlockingPool {
    pub fn new(shutdown: ShutdownCoordinator) -> Self {
        Self::with_limit(shutdown, DEFAULT_MAX_BLOCKING_OPS)
    }

    pub fn with_limit(shutdown: ShutdownCoordinator, max_concurrent: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            shutdown,
        }
    }

    /// Execute a blocking closure on Tokio's blocking thread pool with backpressure and drain safety.
    pub async fn run<T, F>(&self, f: F) -> Result<T, DomainError>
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
        let permit =
            self.semaphore.clone().acquire_owned().await.map_err(|_| {
                DomainError::new(ErrorCode::Busy, "blocking executor pool is closed")
            })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _guard = in_flight;
            f()
        })
        .await
        .map_err(|err| {
            DomainError::new(ErrorCode::Internal, "blocking worker task panicked").with_source(err)
        })?
    }

    /// Spawn a fire-and-forget background blocking task tracked by `ShutdownCoordinator`
    /// and bounded by the pool semaphore (e.g. asynchronous config/DNS/probe jobs).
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
        let sem = Arc::clone(&self.semaphore);
        tokio::spawn(async move {
            let Ok(permit) = sem.acquire_owned().await else {
                drop(in_flight);
                return;
            };
            let _ = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _guard = in_flight;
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
}
