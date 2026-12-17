//! Low-cardinality operational telemetry for the managed outbox worker.
//!
//! This module intentionally exposes counters and a minimal readiness state,
//! not a network endpoint or a metrics exporter. A service adapter can scrape
//! snapshots without exposing event payloads, tenant identifiers, credentials,
//! or raw sink errors.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::telemetry_outbox_worker::DispatchOutcome;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerMetricsSnapshot {
    pub ready: bool,
    pub failed: bool,
    pub active_workers: u64,
    pub dispatch_attempts: u64,
    pub published: u64,
    pub idle_polls: u64,
    pub retries_scheduled: u64,
    pub dead_lettered: u64,
    pub lease_lost: u64,
    pub dispatch_errors: u64,
}

#[derive(Default)]
pub struct WorkerMetrics {
    ready: AtomicBool,
    failed: AtomicBool,
    active_workers: AtomicU64,
    dispatch_attempts: AtomicU64,
    published: AtomicU64,
    idle_polls: AtomicU64,
    retries_scheduled: AtomicU64,
    dead_lettered: AtomicU64,
    lease_lost: AtomicU64,
    dispatch_errors: AtomicU64,
}

impl WorkerMetricsSnapshot {
    /// Render a Prometheus text exposition with fixed metric names and no
    /// labels. This prevents tenant/event cardinality and sensitive metadata
    /// from entering the metrics surface.
    pub fn to_prometheus_text(self) -> String {
        let values = [
            ("snarg_telemetry_worker_ready", u64::from(self.ready), "Worker readiness (1=ready)."),
            ("snarg_telemetry_worker_failed", u64::from(self.failed), "Worker failure state (1=failed)."),
            ("snarg_telemetry_worker_active", self.active_workers, "Currently active worker loops."),
            ("snarg_telemetry_dispatch_attempts_total", self.dispatch_attempts, "Total outbox dispatch attempts."),
            ("snarg_telemetry_published_total", self.published, "Total successfully published events."),
            ("snarg_telemetry_idle_polls_total", self.idle_polls, "Total polls that found no event."),
            ("snarg_telemetry_retries_scheduled_total", self.retries_scheduled, "Total scheduled delivery retries."),
            ("snarg_telemetry_dead_lettered_total", self.dead_lettered, "Total events moved to dead letter."),
            ("snarg_telemetry_lease_lost_total", self.lease_lost, "Total dispatches that lost their lease."),
            ("snarg_telemetry_dispatch_errors_total", self.dispatch_errors, "Total dispatch errors."),
        ];
        let mut output = String::new();
        for (name, value, help) in values {
            output.push_str("# HELP ");
            output.push_str(name);
            output.push(' ');
            output.push_str(help);
            output.push_str("\\n# TYPE ");
            output.push_str(name);
            output.push_str(if name.ends_with("_total") { " counter\\n" } else { " gauge\\n" });
            output.push_str(name);
            output.push(' ');
            output.push_str(&value.to_string());
            output.push('\\n');
        }
        output
    }
}

impl WorkerMetrics {
    /// Readiness is true only after startup has completed and before shutdown.
    pub fn mark_ready(&self) {
        self.failed.store(false, Ordering::Release);
        self.ready.store(true, Ordering::Release);
    }

    /// Remove readiness before stopping claim loops or draining deliveries.
    pub fn mark_stopping(&self) {
        self.ready.store(false, Ordering::Release);
    }

    /// Mark the worker unhealthy after an unrecoverable host/dispatch error.
    pub fn mark_failed(&self) {
        self.ready.store(false, Ordering::Release);
        self.failed.store(true, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && !self.failed.load(Ordering::Acquire)
    }

    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn worker_started(&self) {
        self.active_workers.fetch_add(1, Ordering::Relaxed);
    }

    pub fn worker_stopped(&self) {
        let _ = self.active_workers.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |active| Some(active.saturating_sub(1)),
        );
    }

    pub fn record_dispatch(&self, outcome: &DispatchOutcome) {
        self.dispatch_attempts.fetch_add(1, Ordering::Relaxed);
        match outcome {
            DispatchOutcome::Idle => {
                self.idle_polls.fetch_add(1, Ordering::Relaxed);
            }
            DispatchOutcome::Published { .. } => {
                self.published.fetch_add(1, Ordering::Relaxed);
            }
            DispatchOutcome::RetryScheduled { .. } => {
                self.retries_scheduled.fetch_add(1, Ordering::Relaxed);
            }
            DispatchOutcome::DeadLettered { .. } => {
                self.dead_lettered.fetch_add(1, Ordering::Relaxed);
            }
            DispatchOutcome::LeaseLost { .. } => {
                self.lease_lost.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_dispatch_error(&self) {
        self.dispatch_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> WorkerMetricsSnapshot {
        WorkerMetricsSnapshot {
            ready: self.is_ready(),
            failed: self.is_failed(),
            active_workers: self.active_workers.load(Ordering::Relaxed),
            dispatch_attempts: self.dispatch_attempts.load(Ordering::Relaxed),
            published: self.published.load(Ordering::Relaxed),
            idle_polls: self.idle_polls.load(Ordering::Relaxed),
            retries_scheduled: self.retries_scheduled.load(Ordering::Relaxed),
            dead_lettered: self.dead_lettered.load(Ordering::Relaxed),
            lease_lost: self.lease_lost.load(Ordering::Relaxed),
            dispatch_errors: self.dispatch_errors.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_fails_closed_during_shutdown_and_after_failure() {
        let metrics = WorkerMetrics::default();
        assert!(!metrics.is_ready());
        metrics.mark_ready();
        assert!(metrics.is_ready());
        metrics.mark_stopping();
        assert!(!metrics.is_ready());
        metrics.mark_ready();
        metrics.mark_failed();
        assert!(!metrics.is_ready());
        assert!(metrics.is_failed());
    }

    #[test]
    fn prometheus_exposition_has_fixed_unlabelled_series() {
        let metrics = WorkerMetrics::default();
        metrics.mark_ready();
        metrics.record_dispatch(&DispatchOutcome::Published {
            outbox_id: uuid::Uuid::nil(),
        });
        let exposition = metrics.snapshot().to_prometheus_text();
        assert!(exposition.contains("# TYPE snarg_telemetry_published_total counter"));
        assert!(exposition.contains("snarg_telemetry_worker_ready 1"));
        assert!(exposition.contains("snarg_telemetry_published_total 1"));
        assert!(!exposition.contains("tenant"));
        assert!(!exposition.contains("event_id"));
        assert!(!exposition.contains("{"));
    }

    #[test]
    fn records_low_cardinality_dispatch_outcomes() {
        let metrics = WorkerMetrics::default();
        metrics.worker_started();
        metrics.record_dispatch(&DispatchOutcome::Idle);
        metrics.record_dispatch(&DispatchOutcome::Published {
            outbox_id: uuid::Uuid::nil(),
        });
        metrics.record_dispatch(&DispatchOutcome::RetryScheduled {
            outbox_id: uuid::Uuid::nil(),
        });
        metrics.record_dispatch(&DispatchOutcome::DeadLettered {
            outbox_id: uuid::Uuid::nil(),
        });
        metrics.record_dispatch(&DispatchOutcome::LeaseLost {
            outbox_id: uuid::Uuid::nil(),
        });
        metrics.record_dispatch_error();
        metrics.worker_stopped();

        assert_eq!(
            metrics.snapshot(),
            WorkerMetricsSnapshot {
                ready: false,
                failed: false,
                active_workers: 0,
                dispatch_attempts: 5,
                published: 1,
                idle_polls: 1,
                retries_scheduled: 1,
                dead_lettered: 1,
                lease_lost: 1,
                dispatch_errors: 1,
            }
        );
    }
}
