use std::{future::Future, pin::Pin};

use chrono::Duration;

use crate::telemetry_outbox_dispatch::{
    DeliveryFailureOutcome, LeasedTelemetryEvent, TelemetryOutboxRepository,
};

/// A sink must deduplicate repeated deliveries using the supplied stable key.
/// The dispatcher deliberately provides at-least-once, not exactly-once, delivery.
pub trait TelemetrySink: Send + Sync {
    fn publish<'a>(
        &'a self,
        event: &'a LeasedTelemetryEvent,
        idempotency_key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), SinkFailure>> + Send + 'a>>;
}

/// A bounded, non-sensitive error classification. Never place raw sink errors
/// or credentials in this value; it is persisted to the outbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SinkFailure {
    pub code: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchOutcome {
    Idle,
    Published { outbox_id: uuid::Uuid },
    RetryScheduled { outbox_id: uuid::Uuid },
    DeadLettered { outbox_id: uuid::Uuid },
    LeaseLost { outbox_id: uuid::Uuid },
}

#[derive(Debug)]
pub enum DispatchError {
    Repository(sqlx::Error),
    InvalidSinkFailureCode,
}

impl From<sqlx::Error> for DispatchError {
    fn from(error: sqlx::Error) -> Self { Self::Repository(error) }
}

/// Executes one bounded unit of work. The caller controls scheduling, worker
/// shutdown, concurrency, and process lifecycle. A fresh lease is claimed for
/// every call; tenant identity comes only from the PostgreSQL LOGIN session.
pub async fn dispatch_once<S: TelemetrySink>(
    repository: &TelemetryOutboxRepository,
    sink: &S,
    worker_id: &str,
    lease_duration: Duration,
    max_attempts: i32,
) -> Result<DispatchOutcome, DispatchError> {
    let Some(event) = repository
        .claim_one(worker_id, lease_duration, max_attempts)
        .await?
    else {
        return Ok(DispatchOutcome::Idle);
    };

    let outbox_id = event.outbox_id;
    // Stable across retries and worker replacement. Sinks must persist this
    // key atomically with their side effect to suppress duplicate delivery.
    let idempotency_key = format!("snarg-pq:telemetry:{}", event.event_id);

    match sink.publish(&event, &idempotency_key).await {
        Ok(()) => {
            if repository.mark_published(&event).await? {
                Ok(DispatchOutcome::Published { outbox_id })
            } else {
                // The external sink may already have accepted the event. The
                // next lease may redeliver it, hence sink idempotency is vital.
                Ok(DispatchOutcome::LeaseLost { outbox_id })
            }
        }
        Err(failure) => {
            if failure.code.is_empty()
                || failure.code.len() > 200
                || !failure.code.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || b"._-".contains(&b)
                })
            {
                return Err(DispatchError::InvalidSinkFailureCode);
            }
            match repository.record_failure(&event, &failure.code, max_attempts).await? {
                Some(DeliveryFailureOutcome::RetryScheduled) =>
                    Ok(DispatchOutcome::RetryScheduled { outbox_id }),
                Some(DeliveryFailureOutcome::DeadLettered) =>
                    Ok(DispatchOutcome::DeadLettered { outbox_id }),
                None => Ok(DispatchOutcome::LeaseLost { outbox_id }),
            }
        }
    }
}
