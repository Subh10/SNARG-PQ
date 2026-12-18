use std::{sync::Arc, time::Duration as StdDuration};

use chrono::Duration;
use tokio::{sync::watch, task::JoinSet, time::MissedTickBehavior};

use crate::telemetry_outbox_dispatch::TelemetryOutboxRepository;

use super::telemetry_outbox_worker::{dispatch_once, DispatchError, TelemetrySink};
use super::telemetry_outbox_worker_metrics::WorkerMetrics;

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    /// Number of independent polling loops. Each loop has at most one active
    /// delivery, so this is also the maximum in-flight sink calls.
    pub concurrency: usize,
    pub poll_interval: StdDuration,
    pub lease_duration: Duration,
    pub max_attempts: i32,
    pub shutdown_grace: StdDuration,
}

#[derive(Debug)]
pub enum WorkerError {
    InvalidConfiguration,
    Dispatch(DispatchError),
    Task(tokio::task::JoinError),
    WorkerExitedUnexpectedly,
}

impl From<DispatchError> for WorkerError {
    fn from(error: DispatchError) -> Self { Self::Dispatch(error) }
}

/// Runs a bounded set of polling workers until the watch channel signals
/// shutdown (true) or its sender is dropped. Shutdown stops new claims and
/// allows in-flight dispatches to finish up to the configured grace period.
/// If the grace period expires, remaining tasks are aborted; an interrupted
/// sink call may be redelivered after its lease expires. Sink idempotency is
/// therefore still mandatory.
///
/// This host deliberately has no autonomous-response capability. It only
/// delivers already-authorized telemetry events to the configured sink.
struct WorkerActivityGuard(Arc<WorkerMetrics>);

impl WorkerActivityGuard {
    fn start(metrics: Arc<WorkerMetrics>) -> Self {
        metrics.worker_started();
        Self(metrics)
    }
}

impl Drop for WorkerActivityGuard {
    fn drop(&mut self) {
        self.0.worker_stopped();
    }
}

pub async fn run_worker<S: TelemetrySink + 'static>(
    repository: TelemetryOutboxRepository,
    sink: Arc<S>,
    worker_id_prefix: &str,
    config: WorkerConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), WorkerError> {
    run_worker_with_metrics(
        repository, sink, worker_id_prefix, config, shutdown,
        Arc::new(WorkerMetrics::default()),
    ).await
}

/// Runs the managed worker and updates the supplied metrics object. The
/// metrics object is shared with the host adapter for health/readiness checks.
pub async fn run_worker_with_metrics<S: TelemetrySink + 'static>(
    repository: TelemetryOutboxRepository,
    sink: Arc<S>,
    worker_id_prefix: &str,
    config: WorkerConfig,
    mut shutdown: watch::Receiver<bool>,
    metrics: Arc<WorkerMetrics>,
) -> Result<(), WorkerError> {
    if config.concurrency == 0
        || config.concurrency > 64
        || config.poll_interval.is_zero()
        || config.poll_interval > StdDuration::from_secs(300)
        || config.lease_duration <= Duration::zero()
        || config.lease_duration > Duration::minutes(15)
        || !(1..=100).contains(&config.max_attempts)
        || config.shutdown_grace.is_zero()
        || worker_id_prefix.trim().is_empty()
        || worker_id_prefix.len() + 4 > 200
    {
        return Err(WorkerError::InvalidConfiguration);
    }

    let mut tasks = JoinSet::new();
    for index in 0..config.concurrency {
        let repository = repository.clone();
        let sink = Arc::clone(&sink);
        let worker_id = format!("{worker_id_prefix}-{index}");
        let mut worker_shutdown = shutdown.clone();
        let poll_interval = config.poll_interval;
        let lease_duration = config.lease_duration;
        let max_attempts = config.max_attempts;
        let worker_metrics = Arc::clone(&metrics);

        tasks.spawn(async move {
            let _activity = WorkerActivityGuard::start(worker_metrics.clone());
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    changed = worker_shutdown.changed() => {
                        if changed.is_err() || *worker_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        // Each loop awaits its own dispatch before polling
                        // again; no loop can accumulate unbounded queued work.
                        match dispatch_once(
                            &repository,
                            sink.as_ref(),
                            &worker_id,
                            lease_duration,
                            max_attempts,
                        ).await {
                            Ok(outcome) => worker_metrics.record_dispatch(&outcome),
                            Err(error) => {
                                worker_metrics.record_dispatch_error();
                                return Err(error);
                            }
                        }
                    }
                }
            }
            Ok::<(), DispatchError>(())
        });
    }

    metrics.mark_ready();

    // The caller owns the sender and decides when to initiate shutdown.
    // A dropped sender is treated exactly like an explicit shutdown signal.
    if !*shutdown.borrow() {
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    // An explicit true value or a dropped sender both initiate
                    // shutdown. A spurious notification with false continues.
                    if changed.is_err() || *shutdown.borrow() {
                        metrics.mark_stopping();
                        break;
                    }
                }
                result = tasks.join_next() => {
                    match result {
                        Some(Ok(Ok(()))) => {
                            // Worker loops only return normally after shutdown.
                            if !*shutdown.borrow() {
                                tasks.abort_all();
                                metrics.mark_failed();
                                return Err(WorkerError::WorkerExitedUnexpectedly);
                            }
                        }
                        Some(Ok(Err(error))) => {
                            tasks.abort_all();
                            while tasks.join_next().await.is_some() {}
                            metrics.mark_failed();
                            return Err(WorkerError::Dispatch(error));
                        }
                        Some(Err(error)) => {
                            tasks.abort_all();
                            while tasks.join_next().await.is_some() {}
                            metrics.mark_failed();
                            return Err(WorkerError::Task(error));
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    metrics.mark_stopping();
    let drain = async {
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tasks.abort_all();
                    return Err(WorkerError::Dispatch(error));
                }
                Err(error) => {
                    tasks.abort_all();
                    return Err(WorkerError::Task(error));
                }
            }
        }
        Ok(())
    };

    match tokio::time::timeout(config.shutdown_grace, drain).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            metrics.mark_failed();
            Err(error)
        },
        Err(_) => {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            Ok(())
        }
    }
}
