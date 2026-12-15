//! Authorization core for the SNARG-PQ identity broker.
//!
//! This module consumes identities produced by the cryptographic OIDC verifier
//! and authoritative records loaded from SNARG-PQ's identity authority. It does
//! not accept caller-supplied subject/actor claims, sign database assertions,
//! or replace a database transaction-bound challenge verifier.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::{
    AuthorizationDecision, AuthorizationRequest, Membership, MembershipState, Principal,
    PrincipalKind, PrincipalState, Role, RoleScope, RoleState, Tenant, TenantState, authorize,
};

/// An OIDC identity whose compact token signature and issuer policy have
/// already been verified by OidcJwksVerifier.
///
/// Fields and construction are private so external callers cannot manufacture
/// a verified identity from request headers or decoded, unsigned JWT claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedOidcIdentity {
    issuer: String,
    subject: String,
}

impl VerifiedOidcIdentity {
    pub(crate) fn from_verified_claims(issuer: String, subject: String) -> Self {
        Self { issuer, subject }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityError {
    Unavailable,
    InvalidResponse,
}

/// Immutable result of resolving an already-verified issuer + subject pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederatedPrincipal {
    pub principal_id: String,
    pub credential_class: PrincipalKind,
    pub identity_active: bool,
    pub principal_state: PrincipalState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityRole {
    pub id: String,
    pub active: bool,
    /// False means the role is scoped to a different tenant and cannot grant.
    pub scope_matches_requested_tenant: bool,
    pub operations: std::collections::BTreeSet<String>,
}

/// Minimal typed projection of snarg_identity.get_authorization_snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationSnapshot {
    pub tenant_id: String,
    pub tenant_state: TenantState,
    pub principal_id: String,
    pub principal_kind: PrincipalKind,
    pub principal_state: PrincipalState,
    pub membership_state: MembershipState,
    pub valid_from_unix: i64,
    pub valid_until_unix: Option<i64>,
    pub membership_version: u64,
    pub roles: Vec<AuthorityRole>,
}

/// Adapter boundary for the SNARG-PQ-owned authority store.
///
/// Implementations must use the restricted broker database role and the
/// SECURITY DEFINER read functions. They must not infer membership from the
/// identity provider or caller-controlled PostgreSQL tenant settings.
#[async_trait]
pub trait IdentityAuthority: Send + Sync {
    async fn resolve_federated_principal(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<FederatedPrincipal>, AuthorityError>;

    async fn authorization_snapshot(
        &self,
        tenant_id: &str,
        principal_id: &str,
    ) -> Result<Option<AuthorizationSnapshot>, AuthorityError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerAuthorizationRequest<'a> {
    /// Requested tenant, not proof of membership.
    pub tenant_id: &'a str,
    pub operation: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedPrincipal {
    pub tenant_id: String,
    pub principal_id: String,
    pub actor_kind: PrincipalKind,
    pub operation: String,
    pub membership_version: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerError {
    InvalidRequest,
    AuthorityUnavailable,
    AuthorityResponseInvalid,
    UnknownFederatedIdentity,
    InactiveFederatedIdentity,
    UnsupportedCredentialClass,
    TenantMembershipDenied,
}

/// Accepts only an identity created by the cryptographic OIDC verifier, then
/// resolves the immutable principal and checks membership and operation scope
/// against SNARG-PQ authority records. Missing data and outages deny access.
///
/// This is the authorization half of the broker pipeline. Signing a
/// transaction-bound database assertion is a separate, gated milestone.
pub async fn authorize_oidc_request(
    identity: &VerifiedOidcIdentity,
    request: &BrokerAuthorizationRequest<'_>,
    authority: &(impl IdentityAuthority + ?Sized),
) -> Result<AuthorizedPrincipal, BrokerError> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| BrokerError::AuthorityResponseInvalid)?
        .as_secs();
    let now_unix = i64::try_from(now_unix).map_err(|_| BrokerError::AuthorityResponseInvalid)?;
    authorize_oidc_request_at(identity, request, authority, now_unix).await
}

async fn authorize_oidc_request_at<A: IdentityAuthority + ?Sized>(
    identity: &VerifiedOidcIdentity,
    request: &BrokerAuthorizationRequest<'_>,
    authority: &A,
    now_unix: i64,
) -> Result<AuthorizedPrincipal, BrokerError> {
    if request.tenant_id.trim().is_empty() || request.operation.trim().is_empty() {
        return Err(BrokerError::InvalidRequest);
    }

    let federated = authority
        .resolve_federated_principal(identity.issuer(), identity.subject())
        .await
        .map_err(map_authority_error)?
        .ok_or(BrokerError::UnknownFederatedIdentity)?;

    if !federated.identity_active || federated.principal_state != PrincipalState::Active {
        return Err(BrokerError::InactiveFederatedIdentity);
    }
    if federated.credential_class != PrincipalKind::Human {
        return Err(BrokerError::UnsupportedCredentialClass);
    }

    let snapshot = authority
        .authorization_snapshot(request.tenant_id, &federated.principal_id)
        .await
        .map_err(map_authority_error)?
        .ok_or(BrokerError::TenantMembershipDenied)?;

    if snapshot.principal_id != federated.principal_id
        || snapshot.principal_kind != federated.credential_class
        || snapshot.principal_state != PrincipalState::Active
    {
        return Err(BrokerError::AuthorityResponseInvalid);
    }

    let tenant = Tenant {
        id: snapshot.tenant_id.clone(),
        state: snapshot.tenant_state,
    };
    let principal = Principal {
        id: snapshot.principal_id.clone(),
        kind: snapshot.principal_kind,
        state: snapshot.principal_state,
    };
    let membership = Membership {
        tenant_id: snapshot.tenant_id.clone(),
        principal_id: snapshot.principal_id.clone(),
        state: snapshot.membership_state,
        valid_from_unix: snapshot.valid_from_unix,
        valid_until_unix: snapshot.valid_until_unix,
        version: snapshot.membership_version,
        role_ids: snapshot.roles.iter().map(|role| role.id.clone()).collect(),
    };
    let roles: Vec<Role> = snapshot
        .roles
        .iter()
        .map(|role| Role {
            id: role.id.clone(),
            scope: if role.scope_matches_requested_tenant {
                RoleScope::Tenant(snapshot.tenant_id.clone())
            } else {
                RoleScope::Tenant("__scope_mismatch__".into())
            },
            state: if role.active {
                RoleState::Active
            } else {
                RoleState::Retired
            },
            operations: role.operations.clone(),
        })
        .collect();

    let decision = authorize(
        &tenant,
        &principal,
        &membership,
        &roles,
        &AuthorizationRequest {
            tenant_id: request.tenant_id,
            principal_id: &federated.principal_id,
            operation: request.operation,
            now_unix,
        },
    );
    if decision != AuthorizationDecision::Allow {
        return Err(BrokerError::TenantMembershipDenied);
    }

    Ok(AuthorizedPrincipal {
        tenant_id: snapshot.tenant_id,
        principal_id: federated.principal_id,
        actor_kind: federated.credential_class,
        operation: request.operation.to_owned(),
        membership_version: snapshot.membership_version,
    })
}

fn map_authority_error(error: AuthorityError) -> BrokerError {
    match error {
        AuthorityError::Unavailable => BrokerError::AuthorityUnavailable,
        AuthorityError::InvalidResponse => BrokerError::AuthorityResponseInvalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockAuthority {
        federated: Option<FederatedPrincipal>,
        snapshot: Option<AuthorizationSnapshot>,
        fail: bool,
    }

    #[async_trait]
    impl IdentityAuthority for MockAuthority {
        async fn resolve_federated_principal(
            &self,
            issuer: &str,
            subject: &str,
        ) -> Result<Option<FederatedPrincipal>, AuthorityError> {
            if self.fail {
                return Err(AuthorityError::Unavailable);
            }
            if issuer != "https://issuer.example/" || subject != "subject-123" {
                return Ok(None);
            }
            Ok(self.federated.clone())
        }

        async fn authorization_snapshot(
            &self,
            tenant_id: &str,
            principal_id: &str,
        ) -> Result<Option<AuthorizationSnapshot>, AuthorityError> {
            if self.fail {
                return Err(AuthorityError::Unavailable);
            }
            Ok(self
                .snapshot
                .as_ref()
                .filter(|snapshot| {
                    snapshot.tenant_id == tenant_id && snapshot.principal_id == principal_id
                })
                .cloned())
        }
    }

    fn identity() -> VerifiedOidcIdentity {
        VerifiedOidcIdentity::from_verified_claims(
            "https://issuer.example/".into(),
            "subject-123".into(),
        )
    }

    fn authority() -> MockAuthority {
        MockAuthority {
            federated: Some(FederatedPrincipal {
                principal_id: "principal-1".into(),
                credential_class: PrincipalKind::Human,
                identity_active: true,
                principal_state: PrincipalState::Active,
            }),
            snapshot: Some(AuthorizationSnapshot {
                tenant_id: "tenant-a".into(),
                tenant_state: TenantState::Active,
                principal_id: "principal-1".into(),
                principal_kind: PrincipalKind::Human,
                principal_state: PrincipalState::Active,
                membership_state: MembershipState::Active,
                valid_from_unix: 100,
                valid_until_unix: Some(200),
                membership_version: 4,
                roles: vec![AuthorityRole {
                    id: "security-reader".into(),
                    active: true,
                    scope_matches_requested_tenant: true,
                    operations: ["security.read".into()].into_iter().collect(),
                }],
            }),
            fail: false,
        }
    }

    fn request() -> BrokerAuthorizationRequest<'static> {
        BrokerAuthorizationRequest {
            tenant_id: "tenant-a",
            operation: "security.read",
        }
    }

    #[tokio::test]
    async fn authorizes_active_membership_and_granted_operation() {
        let result = authorize_oidc_request_at(&identity(), &request(), &authority(), 150)
            .await
            .unwrap();
        assert_eq!(result.tenant_id, "tenant-a");
        assert_eq!(result.principal_id, "principal-1");
        assert_eq!(result.membership_version, 4);
    }

    #[tokio::test]
    async fn denies_unknown_federated_identity() {
        let mut store = authority();
        store.federated = None;
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::UnknownFederatedIdentity)
        );
    }

    #[tokio::test]
    async fn denies_inactive_identity_and_principal() {
        let mut store = authority();
        store.federated.as_mut().unwrap().identity_active = false;
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::InactiveFederatedIdentity)
        );
    }

    #[tokio::test]
    async fn denies_workload_credentials_until_a_separate_verifier_exists() {
        let mut store = authority();
        store.federated.as_mut().unwrap().credential_class = PrincipalKind::Worker;
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::UnsupportedCredentialClass)
        );
    }

    #[tokio::test]
    async fn denies_cross_tenant_requests() {
        let store = authority();
        let mut req = request();
        req.tenant_id = "tenant-b";
        assert_eq!(
            authorize_oidc_request_at(&identity(), &req, &store, 150).await,
            Err(BrokerError::TenantMembershipDenied)
        );
    }

    #[tokio::test]
    async fn denies_expired_membership_and_ungranted_operation() {
        let store = authority();
        let mut req = request();
        assert_eq!(
            authorize_oidc_request_at(&identity(), &req, &store, 200).await,
            Err(BrokerError::TenantMembershipDenied)
        );
        req.operation = "security.respond";
        assert_eq!(
            authorize_oidc_request_at(&identity(), &req, &store, 150).await,
            Err(BrokerError::TenantMembershipDenied)
        );
    }

    #[tokio::test]
    async fn denies_dependency_outage() {
        let mut store = authority();
        store.fail = true;
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::AuthorityUnavailable)
        );
    }

    #[tokio::test]
    async fn denies_role_scope_mismatch_and_inactive_tenant() {
        let mut store = authority();
        store.snapshot.as_mut().unwrap().roles[0].scope_matches_requested_tenant = false;
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::TenantMembershipDenied)
        );
        store.snapshot.as_mut().unwrap().roles[0].scope_matches_requested_tenant = true;
        store.snapshot.as_mut().unwrap().tenant_state = TenantState::Suspended;
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::TenantMembershipDenied)
        );
    }

    #[tokio::test]
    async fn rejects_empty_tenant_and_operation() {
        let mut req = request();
        req.tenant_id = " ";
        assert_eq!(
            authorize_oidc_request_at(&identity(), &req, &authority(), 150).await,
            Err(BrokerError::InvalidRequest)
        );
        req.tenant_id = "tenant-a";
        req.operation = "";
        assert_eq!(
            authorize_oidc_request_at(&identity(), &req, &authority(), 150).await,
            Err(BrokerError::InvalidRequest)
        );
    }

    #[tokio::test]
    async fn rejects_authority_snapshot_principal_mismatch() {
        let mut store = authority();
        store.snapshot.as_mut().unwrap().principal_id = "principal-other".into();
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::TenantMembershipDenied)
        );
    }

    #[tokio::test]
    async fn provider_roles_are_not_inferred_from_claims() {
        let mut store = authority();
        store.snapshot.as_mut().unwrap().roles.clear();
        assert_eq!(
            authorize_oidc_request_at(&identity(), &request(), &store, 150).await,
            Err(BrokerError::TenantMembershipDenied)
        );
    }
}
