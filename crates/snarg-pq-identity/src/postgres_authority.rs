//! PostgreSQL-backed implementation of the identity authority boundary.
//!
//! The adapter calls only the narrow SECURITY DEFINER read functions installed
//! by migration 0015. It never reads tables directly or trusts tenant GUCs.
//! Connections are established here with peer-verified TLS; callers should
//! additionally configure a private CA when the database uses a private PKI.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, watch};

use chrono::{DateTime, FixedOffset};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;
use serde::Deserialize;
use serde_json::Value;

use async_trait::async_trait;
use tokio_postgres::{Client, Config, Error as PostgresError, config::SslMode};

use crate::broker::{
    AuthorityError, AuthorityRole, AuthorizationSnapshot, FederatedPrincipal, IdentityAuthority,
};
use crate::{MembershipState, PrincipalKind, PrincipalState, TenantState};

const SERVER_STATEMENT_TIMEOUT: &str = "4500ms";
const POOL_ACQUIRE_DEADLINE: Duration = Duration::from_secs(1);
const CLIENT_QUERY_DEADLINE: Duration = Duration::from_secs(5);

/// A database-backed identity authority using the least-privilege
/// `snarg_identity_broker` capability role.
pub struct PostgresIdentityAuthority {
    clients: Vec<Mutex<Client>>,
    health: Vec<watch::Receiver<bool>>,
    next_client: AtomicUsize,
}

#[derive(Debug)]
pub enum PostgresAuthorityConnectError {
    TlsConfiguration,
    Connection(PostgresError),
}

impl PostgresIdentityAuthority {
    /// Connect using TLS with certificate-chain and hostname verification.
    ///
    /// The supplied Config must identify the broker LOGIN that is a member of
    /// `snarg_identity_broker`. Do not use a superuser, table owner, or
    /// BYPASSRLS role. Configure a private trust root on the host when needed.
    pub async fn connect(config: &mut Config) -> Result<Self, PostgresAuthorityConnectError> {
        Self::connect_pool(config, 1).await
    }

    /// Establish a bounded pool of independently authenticated broker
    /// connections. Every connection uses peer-verified TLS and explicitly
    /// assumes the least-privilege capability role.
    ///
    /// Each session receives a 4.5-second PostgreSQL statement_timeout, shorter
    /// than the five-second client deadline, so the server cancels a statement
    /// before the client abandons its query future. Pool size is capped to
    /// prevent connection amplification. Failed connections are marked
    /// unhealthy and requests fail closed; this adapter does not silently
    /// reconnect or replay work.
    pub async fn connect_pool(
        config: &mut Config,
        pool_size: usize,
    ) -> Result<Self, PostgresAuthorityConnectError> {
        const MAX_POOL_SIZE: usize = 32;
        if pool_size == 0 || pool_size > MAX_POOL_SIZE {
            return Err(PostgresAuthorityConnectError::TlsConfiguration);
        }
        let mut clients = Vec::with_capacity(pool_size);
        let mut health = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            let mut connection_config = config.clone();
            connection_config.ssl_mode(SslMode::Require);
            let mut builder = SslConnector::builder(SslMethod::tls_client())
                .map_err(|_| PostgresAuthorityConnectError::TlsConfiguration)?;
            builder
                .set_default_verify_paths()
                .map_err(|_| PostgresAuthorityConnectError::TlsConfiguration)?;
            builder.set_verify(SslVerifyMode::PEER);
            let tls = MakeTlsConnector::new(builder.build());
            let (client, connection) = connection_config
                .connect(tls)
                .await
                .map_err(PostgresAuthorityConnectError::Connection)?;
            let (health_tx, health_rx) = watch::channel(true);
            tokio::spawn(async move {
                let _ = connection.await;
                let _ = health_tx.send(false);
            });
            client
                .batch_execute("SET ROLE snarg_identity_broker")
                .await
                .map_err(PostgresAuthorityConnectError::Connection)?;
            client
                .query_one(
                    "SELECT set_config('statement_timeout', $1, false)",
                    &[&SERVER_STATEMENT_TIMEOUT],
                )
                .await
                .map_err(PostgresAuthorityConnectError::Connection)?;
            clients.push(Mutex::new(client));
            health.push(health_rx);
        }
        Ok(Self {
            clients,
            health,
            next_client: AtomicUsize::new(0),
        })
    }

    async fn acquire_client(&self) -> Result<tokio::sync::MutexGuard<'_, Client>, AuthorityError> {
        acquire_healthy_slot(
            &self.clients,
            &self.health,
            &self.next_client,
            POOL_ACQUIRE_DEADLINE,
        )
        .await
        .map_err(|_| AuthorityError::Unavailable)
    }
}

async fn acquire_healthy_slot<'a, T>(
    clients: &'a [Mutex<T>],
    health: &[watch::Receiver<bool>],
    next_client: &AtomicUsize,
    acquire_deadline: Duration,
) -> Result<tokio::sync::MutexGuard<'a, T>, ()> {
    if clients.is_empty() || clients.len() != health.len() {
        return Err(());
    }
    let pool_len = clients.len();
    let start = next_client.fetch_add(1, Ordering::Relaxed) % pool_len;
    let deadline = tokio::time::Instant::now() + acquire_deadline;

    loop {
        for offset in 0..pool_len {
            let index = (start + offset) % pool_len;
            if !*health[index].borrow() {
                continue;
            }
            if let Ok(client) = clients[index].try_lock() {
                // A connection may fail between the initial health check
                // and acquiring its mutex. Never return a stale slot.
                if *health[index].borrow() {
                    return Ok(client);
                }
            }
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(());
        }
        tokio::time::sleep(Duration::from_millis(5).min(deadline - now)).await;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalRow {
    found: bool,
    #[serde(default)]
    identity_id: Option<String>,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    credential_class: Option<String>,
    #[serde(default)]
    identity_state: Option<String>,
    #[serde(default)]
    principal_state: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotRow {
    found: bool,
    #[serde(default)]
    tenant: Option<TenantRow>,
    #[serde(default)]
    principal: Option<SnapshotPrincipalRow>,
    #[serde(default)]
    membership: Option<MembershipRow>,
    #[serde(default)]
    roles: Option<Vec<RoleRow>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantRow {
    id: String,
    state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotPrincipalRow {
    id: String,
    kind: String,
    state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipRow {
    #[serde(default)]
    id: Option<String>,
    state: String,
    version: u64,
    valid_from: String,
    valid_until: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRow {
    id: String,
    #[serde(default)]
    key: Option<String>,
    state: String,
    scope_matches: bool,
    operations: Vec<String>,
}

fn parse_json(value: Value) -> Result<Value, AuthorityError> {
    if !value.is_object() {
        return Err(AuthorityError::InvalidResponse);
    }
    Ok(value)
}

fn parse_state<T>(value: &str, variants: &[(&str, T)]) -> Result<T, AuthorityError>
where
    T: Copy,
{
    variants
        .iter()
        .find_map(|(name, state)| (*name == value).then_some(*state))
        .ok_or(AuthorityError::InvalidResponse)
}

/// Convert a PostgreSQL RFC3339 timestamp to whole seconds conservatively.
/// A fractional valid_from is rounded up and a fractional valid_until down,
/// so second-resolution authorization never grants early or beyond expiry.
fn conservative_epoch_seconds(value: &str, round_up: bool) -> Result<i64, AuthorityError> {
    let timestamp = DateTime::<FixedOffset>::parse_from_rfc3339(value)
        .map_err(|_| AuthorityError::InvalidResponse)?;
    let seconds = timestamp.timestamp();
    if round_up && timestamp.timestamp_subsec_nanos() > 0 {
        seconds
            .checked_add(1)
            .ok_or(AuthorityError::InvalidResponse)
    } else {
        Ok(seconds)
    }
}

#[async_trait]
impl IdentityAuthority for PostgresIdentityAuthority {
    async fn resolve_federated_principal(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<FederatedPrincipal>, AuthorityError> {
        let client = self.acquire_client().await?;
        let row = tokio::time::timeout(
            CLIENT_QUERY_DEADLINE,
            client.query_one(
                "SELECT snarg_identity.resolve_federated_principal($1, $2)",
                &[&issuer, &subject],
            ),
        )
        .await
        .map_err(|_| AuthorityError::Unavailable)?
        .map_err(|_| AuthorityError::Unavailable)?;
        let value: Value = row
            .try_get(0)
            .map_err(|_| AuthorityError::InvalidResponse)?;
        let row: PrincipalRow = serde_json::from_value(parse_json(value)?)
            .map_err(|_| AuthorityError::InvalidResponse)?;
        if !row.found {
            return Ok(None);
        }
        let identity_id = row.identity_id.ok_or(AuthorityError::InvalidResponse)?;
        if identity_id.is_empty() {
            return Err(AuthorityError::InvalidResponse);
        }
        let principal_id = row.principal_id.ok_or(AuthorityError::InvalidResponse)?;
        let credential_class = parse_state(
            row.credential_class
                .as_deref()
                .ok_or(AuthorityError::InvalidResponse)?,
            &[
                ("human", PrincipalKind::Human),
                ("service", PrincipalKind::Service),
                ("worker", PrincipalKind::Worker),
            ],
        )?;
        let identity_state = row.identity_state.ok_or(AuthorityError::InvalidResponse)?;
        let principal_state = parse_state(
            row.principal_state
                .as_deref()
                .ok_or(AuthorityError::InvalidResponse)?,
            &[
                ("pending", PrincipalState::Pending),
                ("active", PrincipalState::Active),
                ("suspended", PrincipalState::Suspended),
                ("revoked", PrincipalState::Revoked),
            ],
        )?;
        Ok(Some(FederatedPrincipal {
            principal_id,
            credential_class,
            identity_active: identity_state == "active",
            principal_state,
        }))
    }

    async fn authorization_snapshot(
        &self,
        tenant_id: &str,
        principal_id: &str,
    ) -> Result<Option<AuthorizationSnapshot>, AuthorityError> {
        let client = self.acquire_client().await?;
        let row = tokio::time::timeout(
            CLIENT_QUERY_DEADLINE,
            client.query_one(
                "SELECT snarg_identity.get_authorization_snapshot($1::text::uuid, $2::text::uuid)",
                &[&tenant_id, &principal_id],
            ),
        )
        .await
        .map_err(|_| AuthorityError::Unavailable)?
        .map_err(|_| AuthorityError::Unavailable)?;
        let value: Value = row
            .try_get(0)
            .map_err(|_| AuthorityError::InvalidResponse)?;
        let row: SnapshotRow = serde_json::from_value(parse_json(value)?)
            .map_err(|_| AuthorityError::InvalidResponse)?;
        if !row.found {
            return Ok(None);
        }
        let tenant = row.tenant.ok_or(AuthorityError::InvalidResponse)?;
        let principal = row.principal.ok_or(AuthorityError::InvalidResponse)?;
        let membership = row.membership.ok_or(AuthorityError::InvalidResponse)?;
        let roles = row.roles.ok_or(AuthorityError::InvalidResponse)?;
        let tenant_state = parse_state(
            &tenant.state,
            &[
                ("provisioning", TenantState::Provisioning),
                ("active", TenantState::Active),
                ("suspended", TenantState::Suspended),
                ("closed", TenantState::Closed),
            ],
        )?;
        let principal_kind = parse_state(
            &principal.kind,
            &[
                ("human", PrincipalKind::Human),
                ("service", PrincipalKind::Service),
                ("worker", PrincipalKind::Worker),
            ],
        )?;
        let principal_state = parse_state(
            &principal.state,
            &[
                ("pending", PrincipalState::Pending),
                ("active", PrincipalState::Active),
                ("suspended", PrincipalState::Suspended),
                ("revoked", PrincipalState::Revoked),
            ],
        )?;
        let membership_state = parse_state(
            &membership.state,
            &[
                ("pending", MembershipState::Pending),
                ("active", MembershipState::Active),
                ("suspended", MembershipState::Suspended),
                ("revoked", MembershipState::Revoked),
            ],
        )?;
        let membership_id = membership.id.ok_or(AuthorityError::InvalidResponse)?;
        if membership_id.is_empty() {
            return Err(AuthorityError::InvalidResponse);
        }
        let valid_from_unix = conservative_epoch_seconds(&membership.valid_from, true)?;
        let valid_until_unix = membership
            .valid_until
            .as_deref()
            .map(|value| conservative_epoch_seconds(value, false))
            .transpose()?;
        let roles = roles
            .into_iter()
            .map(|role| {
                let state = parse_state(&role.state, &[("active", true), ("retired", false)])?;
                let role_key = role.key.ok_or(AuthorityError::InvalidResponse)?;
                if role.id.is_empty()
                    || role_key.trim().is_empty()
                    || role.operations.iter().any(|op| op.trim().is_empty())
                {
                    return Err(AuthorityError::InvalidResponse);
                }
                Ok(AuthorityRole {
                    id: role.id,
                    active: state,
                    scope_matches_requested_tenant: role.scope_matches,
                    operations: role.operations.into_iter().collect::<BTreeSet<_>>(),
                })
            })
            .collect::<Result<Vec<_>, AuthorityError>>()?;
        if tenant.id != tenant_id || principal.id != principal_id || membership.version == 0 {
            return Err(AuthorityError::InvalidResponse);
        }
        Ok(Some(AuthorizationSnapshot {
            tenant_id: tenant.id,
            tenant_state,
            principal_id: principal.id,
            principal_kind,
            principal_state,
            membership_state,
            valid_from_unix,
            valid_until_unix,
            membership_version: membership.version,
            roles,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rounds_membership_boundaries_conservatively() {
        assert_eq!(
            conservative_epoch_seconds("2026-01-01T00:00:00.000001+00:00", true).unwrap(),
            1767225601
        );
        assert_eq!(
            conservative_epoch_seconds("2026-01-01T00:00:00.000001+00:00", false).unwrap(),
            1767225600
        );
        assert_eq!(
            conservative_epoch_seconds("2026-01-01T00:00:00+00:00", true).unwrap(),
            1767225600
        );
    }

    #[tokio::test]
    async fn rejects_invalid_timestamp() {
        assert_eq!(
            conservative_epoch_seconds("not-a-timestamp", true),
            Err(AuthorityError::InvalidResponse)
        );
    }

    #[tokio::test]
    async fn rejects_unknown_authority_states() {
        assert_eq!(
            parse_state("enabled", &[("active", PrincipalState::Active)]),
            Err(AuthorityError::InvalidResponse)
        );
    }
}

#[cfg(test)]
mod pool_acquisition_tests {
    use super::*;
    use tokio::sync::watch;

    fn healthy_slot() -> (Mutex<()>, watch::Receiver<bool>) {
        let (sender, receiver) = watch::channel(true);
        drop(sender);
        (Mutex::new(()), receiver)
    }

    #[tokio::test]
    async fn skips_busy_slot_and_acquires_another_healthy_slot() {
        let (first, first_health) = healthy_slot();
        let (second, second_health) = healthy_slot();
        let clients = vec![first, second];
        let health = vec![first_health, second_health];
        let _held = clients[0].lock().await;
        let next = AtomicUsize::new(0);

        let guard = acquire_healthy_slot(&clients, &health, &next, Duration::from_millis(50))
            .await
            .expect("second healthy slot should be selected");
        drop(guard);
    }

    #[tokio::test]
    async fn skips_unhealthy_slot_even_when_it_is_unlocked() {
        let (unhealthy, _) = healthy_slot();
        let (healthy, healthy_health) = healthy_slot();
        let (health_tx, unhealthy_health) = watch::channel(false);
        drop(health_tx);
        let clients = vec![unhealthy, healthy];
        let health = vec![unhealthy_health, healthy_health];
        let next = AtomicUsize::new(0);

        let guard = acquire_healthy_slot(&clients, &health, &next, Duration::from_millis(50))
            .await
            .expect("healthy slot should be selected");
        drop(guard);
    }

    #[tokio::test]
    async fn returns_unavailable_when_all_healthy_slots_are_busy() {
        let (first, first_health) = healthy_slot();
        let (second, second_health) = healthy_slot();
        let clients = vec![first, second];
        let health = vec![first_health, second_health];
        let _first_held = clients[0].lock().await;
        let _second_held = clients[1].lock().await;
        let next = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();

        let result =
            acquire_healthy_slot(&clients, &health, &next, Duration::from_millis(30)).await;

        assert!(result.is_err());
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert!(started.elapsed() < Duration::from_millis(250));
    }
    #[tokio::test]
    async fn returns_unavailable_when_all_slots_are_unhealthy() {
        let (first, _) = healthy_slot();
        let (second, _) = healthy_slot();
        let (first_tx, first_health) = watch::channel(false);
        let (second_tx, second_health) = watch::channel(false);
        drop((first_tx, second_tx));
        let clients = vec![first, second];
        let health = vec![first_health, second_health];
        let next = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();

        let result =
            acquire_healthy_slot(&clients, &health, &next, Duration::from_millis(20)).await;

        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn rejects_empty_or_mismatched_pool_metadata() {
        let clients: Vec<Mutex<()>> = Vec::new();
        let health: Vec<watch::Receiver<bool>> = Vec::new();
        let next = AtomicUsize::new(0);
        assert!(
            acquire_healthy_slot(&clients, &health, &next, Duration::ZERO)
                .await
                .is_err()
        );

        let (client, _) = healthy_slot();
        let (health_tx, health_rx) = watch::channel(true);
        drop(health_tx);
        assert!(
            acquire_healthy_slot(&[client], &[], &next, Duration::ZERO)
                .await
                .is_err()
        );
        drop(health_rx);
    }

    #[tokio::test]
    async fn rotates_starting_slot_across_successful_acquisitions() {
        let clients = vec![Mutex::new(0usize), Mutex::new(1usize)];
        let (first_tx, first_health) = watch::channel(true);
        let (second_tx, second_health) = watch::channel(true);
        let health = vec![first_health, second_health];
        let next = AtomicUsize::new(0);

        let first = acquire_healthy_slot(&clients, &health, &next, Duration::from_millis(20))
            .await
            .expect("first slot should be available");
        assert_eq!(*first, 0);
        drop(first);
        let second = acquire_healthy_slot(&clients, &health, &next, Duration::from_millis(20))
            .await
            .expect("second slot should be available");
        assert_eq!(*second, 1);
        drop(second);
        drop((first_tx, second_tx));
    }
}
