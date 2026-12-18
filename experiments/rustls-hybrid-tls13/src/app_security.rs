//! Test-only application authorization/idempotency model.
//!
//! This is an executable contract sketch, not production middleware or a
//! durable exactly-once side-effect implementation. The in-memory mutex only
//! models atomic behavior within one process.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Principal {
    pub tenant: String,
    pub subject: String,
}

#[derive(Clone, Debug)]
pub(super) struct Request {
    pub request_id: String,
    pub principal: Principal,
    pub operation: String,
    pub resource: String,
    pub idempotency_key: String,
    pub request_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResponseBinding {
    pub request_id: String,
    pub principal: Principal,
    pub operation: String,
    pub resource: String,
    pub request_digest: String,
    pub server_identity: String,
    pub status: String,
    pub result_digest: String,
    pub created_at_unix: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ResponseReject {
    RequestIdMismatch,
    PrincipalMismatch,
    OperationMismatch,
    ResourceMismatch,
    RequestDigestMismatch,
    ServerIdentityMismatch,
    InvalidStatus,
    FutureDated,
    Stale,
    DuplicateTerminalOutcome,
    AuthorizationRevoked,
}

#[derive(Default)]
pub(super) struct ResponseVerifier {
    terminal_requests: Mutex<HashSet<(String, String)>>,
}

impl ResponseVerifier {
    /// Checks semantic correspondence only; it does not authenticate a
    /// signature or prove who created the response.
    pub fn verify(
        &self,
        current_policy: &Policy,
        expected: &Request,
        response: &ResponseBinding,
        expected_server: &str,
        now_unix: u64,
        max_age_seconds: u64,
    ) -> Result<(), ResponseReject> {
        if !current_policy.permits(expected) {
            return Err(ResponseReject::AuthorizationRevoked);
        }
        if response.request_id != expected.request_id {
            return Err(ResponseReject::RequestIdMismatch);
        }
        if response.principal != expected.principal {
            return Err(ResponseReject::PrincipalMismatch);
        }
        if response.operation != expected.operation {
            return Err(ResponseReject::OperationMismatch);
        }
        if response.resource != expected.resource {
            return Err(ResponseReject::ResourceMismatch);
        }
        if response.request_digest != expected.request_digest {
            return Err(ResponseReject::RequestDigestMismatch);
        }
        if response.server_identity != expected_server {
            return Err(ResponseReject::ServerIdentityMismatch);
        }
        if response.status != "committed" && response.status != "rejected" {
            return Err(ResponseReject::InvalidStatus);
        }
        if response.created_at_unix > now_unix {
            return Err(ResponseReject::FutureDated);
        }
        if now_unix - response.created_at_unix > max_age_seconds {
            return Err(ResponseReject::Stale);
        }
        let mut seen = self.terminal_requests.lock().expect("response verifier lock");
        if !seen.insert((expected.principal.tenant.clone(), response.request_id.clone())) {
            return Err(ResponseReject::DuplicateTerminalOutcome);
        }
        Ok(())
    }
}

/// Server-side binding from a validated certificate DNS SAN to an application principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct WorkloadBinding {
    pub principal: Principal,
    pub environment: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum IdentityReject {
    MissingOrMultipleDnsNames,
    InvalidDnsName,
    UnknownWorkload,
    WrongEnvironment,
}

/// Maps exactly one DNS SAN, already extracted from a certificate whose chain
/// and validity were verified by the TLS stack. This function does not parse
/// certificates, validate chains, or authenticate the peer by itself.
pub(super) fn map_workload_identity(
    validated_dns_sans: &[String],
    expected_environment: &str,
    registry: &HashMap<String, WorkloadBinding>,
) -> Result<Principal, IdentityReject> {
    if validated_dns_sans.len() != 1 {
        return Err(IdentityReject::MissingOrMultipleDnsNames);
    }

    let dns_name = &validated_dns_sans[0];
    // Accept only canonical ASCII DNS hostnames. In particular, a SPIFFE
    // URI such as "spiffe://example.org/workload/service" is not a DNS SAN
    // and must never be interpreted or converted into one.
    let labels: Vec<&str> = dns_name.split('.').collect();
    if dns_name.is_empty()
        || dns_name.len() > 253
        || dns_name != &dns_name.to_ascii_lowercase()
        || labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(IdentityReject::InvalidDnsName);
    }

    let binding = registry.get(dns_name).ok_or(IdentityReject::UnknownWorkload)?;
    if binding.environment != expected_environment {
        return Err(IdentityReject::WrongEnvironment);
    }

    Ok(binding.principal.clone())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Reject {
    Unauthorized,
    IdempotencyKeyConflict,
}

#[derive(Default)]
pub(super) struct Policy {
    allowed: HashSet<(String, String, String, String)>,
}

impl Policy {
    pub fn allow(
        &mut self,
        tenant: &str,
        subject: &str,
        operation: &str,
        resource: &str,
    ) {
        self.allowed.insert((
            tenant.to_owned(),
            subject.to_owned(),
            operation.to_owned(),
            resource.to_owned(),
        ));
    }

    pub fn revoke(&mut self, tenant: &str, subject: &str, operation: &str, resource: &str) {
        self.allowed.remove(&(tenant.to_owned(), subject.to_owned(), operation.to_owned(), resource.to_owned()));
    }

    fn permits(&self, request: &Request) -> bool {
        self.allowed.contains(&(
            request.principal.tenant.clone(),
            request.principal.subject.clone(),
            request.operation.clone(),
            request.resource.clone(),
        ))
    }
}

#[derive(Default)]
pub(super) struct IdempotencyStore {
    // Key scope includes tenant, authenticated subject, operation and key.
    // Production storage must be durable and shared by all workers.
    entries: Mutex<HashMap<(String, String, String, String), (String, Vec<u8>)>>,
}

impl IdempotencyStore {
    pub fn execute<F>(
        &self,
        policy: &Policy,
        request: &Request,
        effect: F,
    ) -> Result<Vec<u8>, Reject>
    where
        F: FnOnce() -> Vec<u8>,
    {
        // Authorize every attempt, including retries, before returning a
        // previously stored result.
        if !policy.permits(request) {
            return Err(Reject::Unauthorized);
        }

        let key = (
            request.principal.tenant.clone(),
            request.principal.subject.clone(),
            request.operation.clone(),
            request.idempotency_key.clone(),
        );
        let mut entries = self.entries.lock().expect("idempotency lock");

        if let Some((existing_digest, response)) = entries.get(&key) {
            if existing_digest != &request.request_digest {
                return Err(Reject::IdempotencyKeyConflict);
            }
            return Ok(response.clone());
        }

        // The lock makes this toy model single-process atomic. Never hold a
        // database transaction/lock across an unbounded remote side effect
        // in production; use a durable state machine and reconciliation.
        let response = effect();
        entries.insert(key, (request.request_digest.clone(), response.clone()));
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::thread;

    fn request(tenant: &str, subject: &str, key: &str, digest: &str) -> Request {
        Request {
            request_id: format!("request-{key}"),
            principal: Principal {
                tenant: tenant.to_owned(),
                subject: subject.to_owned(),
            },
            operation: "invoice.pay".to_owned(),
            resource: "invoice-42".to_owned(),
            idempotency_key: key.to_owned(),
            request_digest: digest.to_owned(),
        }
    }

    fn workload_registry() -> HashMap<String, WorkloadBinding> {
        HashMap::from([
            (
                "payments.prod.workloads.example".to_owned(),
                WorkloadBinding {
                    principal: Principal {
                        tenant: "internal".to_owned(),
                        subject: "payments-service".to_owned(),
                    },
                    environment: "prod".to_owned(),
                },
            ),
            (
                "payments.staging.workloads.example".to_owned(),
                WorkloadBinding {
                    principal: Principal {
                        tenant: "internal".to_owned(),
                        subject: "payments-service-staging".to_owned(),
                    },
                    environment: "staging".to_owned(),
                },
            ),
        ])
    }

    #[test]
    fn maps_exact_registered_dns_san_to_server_side_principal() {
        let mapped = map_workload_identity(
            &["payments.prod.workloads.example".to_owned()],
            "prod",
            &workload_registry(),
        );
        assert_eq!(
            mapped,
            Ok(Principal {
                tenant: "internal".to_owned(),
                subject: "payments-service".to_owned(),
            })
        );
    }

    #[test]
    fn rejects_spiffe_uri_as_dns_san_without_trust_domain_conversion() {
        let spiffe_uri = "spiffe://example.org/workload/aegis-prototype".to_owned();
        assert_eq!(
            map_workload_identity(&[spiffe_uri], "prod", &workload_registry()),
            Err(IdentityReject::InvalidDnsName)
        );

        // A DNS name that merely resembles the SPIFFE trust domain is not
        // an identity alias and must not resolve to a workload principal.
        assert_eq!(
            map_workload_identity(
                &["example.org".to_owned()],
                "prod",
                &workload_registry()
            ),
            Err(IdentityReject::UnknownWorkload)
        );
    }

    #[test]
    fn rejects_unregistered_workload_dns_san() {
        assert_eq!(
            map_workload_identity(
                &["unknown.prod.workloads.example".to_owned()],
                "prod",
                &workload_registry(),
            ),
            Err(IdentityReject::UnknownWorkload)
        );
    }

    #[test]
    fn rejects_cross_environment_workload_identity() {
        assert_eq!(
            map_workload_identity(
                &["payments.staging.workloads.example".to_owned()],
                "prod",
                &workload_registry(),
            ),
            Err(IdentityReject::WrongEnvironment)
        );
    }

    #[test]
    fn rejects_wildcard_and_noncanonical_dns_names() {
        for invalid in [
            "*.prod.workloads.example",
            "Payments.prod.workloads.example",
            "payments.prod.workloads.example.",
        ] {
            assert_eq!(
                map_workload_identity(&[invalid.to_owned()], "prod", &workload_registry()),
                Err(IdentityReject::InvalidDnsName)
            );
        }
    }

    #[test]
    fn rejects_missing_or_ambiguous_dns_san_identity() {
        assert_eq!(
            map_workload_identity(&[], "prod", &workload_registry()),
            Err(IdentityReject::MissingOrMultipleDnsNames)
        );
        assert_eq!(
            map_workload_identity(
                &[
                    "payments.prod.workloads.example".to_owned(),
                    "payments.staging.workloads.example".to_owned(),
                ],
                "prod",
                &workload_registry(),
            ),
            Err(IdentityReject::MissingOrMultipleDnsNames)
        );
    }

    fn allowed_policy() -> Policy {
        let mut policy = Policy::default();
        policy.allow("tenant-a", "service-a", "invoice.pay", "invoice-42");
        policy
    }

    #[test]
    fn denies_unknown_principal_and_does_not_run_effect() {
        let store = IdempotencyStore::default();
        let policy = allowed_policy();
        let calls = AtomicUsize::new(0);
        let result = store.execute(
            &policy,
            &request("tenant-a", "unknown-service", "key-1", "digest-a"),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                b"paid".to_vec()
            },
        );
        assert_eq!(result, Err(Reject::Unauthorized));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn denies_cross_tenant_resource_access() {
        let store = IdempotencyStore::default();
        let policy = allowed_policy();
        let result = store.execute(
            &policy,
            &request("tenant-b", "service-a", "key-1", "digest-a"),
            || b"paid".to_vec(),
        );
        assert_eq!(result, Err(Reject::Unauthorized));
    }

    #[test]
    fn same_key_and_digest_returns_original_result_without_repeating_effect() {
        let store = IdempotencyStore::default();
        let policy = allowed_policy();
        let calls = AtomicUsize::new(0);
        let req = request("tenant-a", "service-a", "key-1", "digest-a");

        let first = store.execute(&policy, &req, || {
            calls.fetch_add(1, Ordering::SeqCst);
            b"payment-result-1".to_vec()
        });
        let retry = store.execute(&policy, &req, || {
            calls.fetch_add(1, Ordering::SeqCst);
            b"payment-result-2".to_vec()
        });

        assert_eq!(first, Ok(b"payment-result-1".to_vec()));
        assert_eq!(retry, first);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_same_key_with_different_request_digest() {
        let store = IdempotencyStore::default();
        let policy = allowed_policy();
        let first = request("tenant-a", "service-a", "key-1", "digest-a");
        let changed = request("tenant-a", "service-a", "key-1", "digest-b");

        assert_eq!(
            store.execute(&policy, &first, || b"committed".to_vec()),
            Ok(b"committed".to_vec())
        );
        assert_eq!(
            store.execute(&policy, &changed, || b"must-not-run".to_vec()),
            Err(Reject::IdempotencyKeyConflict)
        );
    }

    #[test]
    fn concurrent_duplicate_requests_commit_one_in_process_effect() {
        let store = Arc::new(IdempotencyStore::default());
        let policy = Arc::new(allowed_policy());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();

        for _ in 0..8 {
            let store = Arc::clone(&store);
            let policy = Arc::clone(&policy);
            let calls = Arc::clone(&calls);
            workers.push(thread::spawn(move || {
                store.execute(
                    &policy,
                    &request("tenant-a", "service-a", "key-concurrent", "digest-a"),
                    || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        b"stable-result".to_vec()
                    },
                )
            }));
        }

        for worker in workers {
            assert_eq!(worker.join().expect("join worker"), Ok(b"stable-result".to_vec()));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn response_for(request: &Request) -> ResponseBinding {
        ResponseBinding {
            request_id: request.request_id.clone(),
            principal: request.principal.clone(),
            operation: request.operation.clone(),
            resource: request.resource.clone(),
            request_digest: request.request_digest.clone(),
            server_identity: "payments.internal".to_owned(),
            status: "committed".to_owned(),
            result_digest: "sha256:result".to_owned(),
            created_at_unix: 1_000,
        }
    }

    #[test]
    fn accepts_response_bound_to_expected_request_and_server() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let verifier = ResponseVerifier::default();
        assert_eq!(
            verifier.verify(&allowed_policy(), &request, &response_for(&request), "payments.internal", 1_010, 60),
            Ok(())
        );
    }

    #[test]
    fn rejects_response_for_another_request_id() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let mut response = response_for(&request);
        response.request_id = "request-other".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::RequestIdMismatch)
        );
    }

    #[test]
    fn rejects_response_for_another_principal_or_tenant() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let mut response = response_for(&request);
        response.principal.tenant = "tenant-b".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::PrincipalMismatch)
        );
    }

    #[test]
    fn rejects_response_for_another_operation_or_resource() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let mut response = response_for(&request);
        response.operation = "invoice.refund".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::OperationMismatch)
        );

        let mut response = response_for(&request);
        response.resource = "invoice-elsewhere".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::ResourceMismatch)
        );
    }

    #[test]
    fn rejects_response_with_different_request_digest_or_server_identity() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let mut response = response_for(&request);
        response.request_digest = "digest-tampered".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::RequestDigestMismatch)
        );

        let mut response = response_for(&request);
        response.server_identity = "untrusted.internal".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::ServerIdentityMismatch)
        );
    }

    #[test]
    fn rejects_stale_future_dated_and_nonterminal_responses() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let response = response_for(&request);
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &response, "payments.internal", 1_100, 60),
            Err(ResponseReject::Stale)
        );

        let mut future = response_for(&request);
        future.created_at_unix = 1_011;
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &future, "payments.internal", 1_010, 60),
            Err(ResponseReject::FutureDated)
        );

        let mut pending = response_for(&request);
        pending.status = "pending".to_owned();
        assert_eq!(
            ResponseVerifier::default().verify(&allowed_policy(), &request, &pending, "payments.internal", 1_010, 60),
            Err(ResponseReject::InvalidStatus)
        );
    }

    #[test]
    fn rejects_duplicate_terminal_outcome_for_same_request() {
        let request = request("tenant-a", "service-a", "key-1", "digest-a");
        let response = response_for(&request);
        let verifier = ResponseVerifier::default();
        assert_eq!(
            verifier.verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Ok(())
        );
        assert_eq!(
            verifier.verify(&allowed_policy(), &request, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::DuplicateTerminalOutcome)
        );
    }


    #[test]
    fn rejects_response_if_authorization_was_revoked_before_acceptance() {
        let req = request("tenant-a", "service-a", "key-revoked", "digest-a");
        let response = response_for(&req);
        let verifier = ResponseVerifier::default();
        let mut policy = allowed_policy();
        policy.revoke("tenant-a", "service-a", "invoice.pay", "invoice-42");
        assert_eq!(
            verifier.verify(&policy, &req, &response, "payments.internal", 1_010, 60),
            Err(ResponseReject::AuthorizationRevoked)
        );
    }

    #[test]
    fn terminal_replay_deduplication_is_tenant_scoped() {
        let verifier = ResponseVerifier::default();
        let tenant_a = request("tenant-a", "service-a", "same-key", "digest-a");
        let tenant_b = request("tenant-b", "service-a", "same-key", "digest-a");
        let mut policy = Policy::default();
        policy.allow("tenant-a", "service-a", "invoice.pay", "invoice-42");
        policy.allow("tenant-b", "service-a", "invoice.pay", "invoice-42");
        assert_eq!(verifier.verify(&policy, &tenant_a, &response_for(&tenant_a), "payments.internal", 1_010, 60), Ok(()));
        assert_eq!(verifier.verify(&policy, &tenant_b, &response_for(&tenant_b), "payments.internal", 1_010, 60), Ok(()));
    }

}
