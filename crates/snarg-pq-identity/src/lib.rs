//! SNARG-PQ identity-domain contracts.
//!
//! This crate contains deterministic, in-memory authorization rules only.
//! It does not authenticate credentials, persist lifecycle state, issue
//! database assertions, or provide a production identity broker.

pub mod broker;
pub mod federation;
pub mod oidc_jwks;
pub mod postgres_authority;

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TenantState {
    Provisioning,
    Active,
    Suspended,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalKind {
    Human,
    Service,
    Worker,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalState {
    Pending,
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipState {
    Pending,
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoleState {
    Active,
    Retired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tenant {
    pub id: String,
    pub state: TenantState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Principal {
    pub id: String,
    pub kind: PrincipalKind,
    pub state: PrincipalState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    pub tenant_id: String,
    pub principal_id: String,
    pub state: MembershipState,
    pub valid_from_unix: i64,
    pub valid_until_unix: Option<i64>,
    pub version: u64,
    /// Role IDs explicitly assigned to this membership by the authority store.
    pub role_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoleScope {
    Global,
    Tenant(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Role {
    pub id: String,
    pub scope: RoleScope,
    pub state: RoleState,
    pub operations: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationRequest<'a> {
    pub tenant_id: &'a str,
    pub principal_id: &'a str,
    pub operation: &'a str,
    pub now_unix: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    TenantNotActive,
    PrincipalNotActive,
    MembershipNotActive,
    MembershipNotYetValid,
    MembershipExpired,
    MembershipVersionInvalid,
    RoleRetired,
    RoleTenantMismatch,
    OperationNotGranted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationDecision {
    Allow,
    Deny(Denial),
}

/// Evaluate an already-authenticated principal against SNARG-PQ-owned
/// authority records. Authentication and record retrieval are external
/// responsibilities; missing records must be mapped to denial by callers.
pub fn authorize(
    tenant: &Tenant,
    principal: &Principal,
    membership: &Membership,
    roles: &[Role],
    request: &AuthorizationRequest<'_>,
) -> AuthorizationDecision {
    if tenant.id != request.tenant_id || tenant.state != TenantState::Active {
        return AuthorizationDecision::Deny(Denial::TenantNotActive);
    }
    if principal.id != request.principal_id || principal.state != PrincipalState::Active {
        return AuthorizationDecision::Deny(Denial::PrincipalNotActive);
    }
    if membership.tenant_id != tenant.id
        || membership.principal_id != principal.id
        || membership.state != MembershipState::Active
    {
        return AuthorizationDecision::Deny(Denial::MembershipNotActive);
    }
    if membership.version == 0 {
        return AuthorizationDecision::Deny(Denial::MembershipVersionInvalid);
    }
    if request.now_unix < membership.valid_from_unix {
        return AuthorizationDecision::Deny(Denial::MembershipNotYetValid);
    }
    if membership
        .valid_until_unix
        .is_some_and(|until| request.now_unix >= until)
    {
        return AuthorizationDecision::Deny(Denial::MembershipExpired);
    }

    let assigned_roles: Vec<&Role> = roles
        .iter()
        .filter(|role| membership.role_ids.contains(&role.id))
        .collect();

    if assigned_roles
        .iter()
        .any(|role| role.state == RoleState::Retired)
    {
        return AuthorizationDecision::Deny(Denial::RoleRetired);
    }
    if assigned_roles
        .iter()
        .any(|role| matches!(&role.scope, RoleScope::Tenant(scope) if scope != &tenant.id))
    {
        return AuthorizationDecision::Deny(Denial::RoleTenantMismatch);
    }

    if assigned_roles
        .iter()
        .any(|role| role.state == RoleState::Active && role.operations.contains(request.operation))
    {
        return AuthorizationDecision::Allow;
    }

    AuthorizationDecision::Deny(Denial::OperationNotGranted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (
        Tenant,
        Principal,
        Membership,
        Vec<Role>,
        AuthorizationRequest<'static>,
    ) {
        let tenant = Tenant {
            id: "tenant-a".into(),
            state: TenantState::Active,
        };
        let principal = Principal {
            id: "user-1".into(),
            kind: PrincipalKind::Human,
            state: PrincipalState::Active,
        };
        let membership = Membership {
            tenant_id: "tenant-a".into(),
            principal_id: "user-1".into(),
            state: MembershipState::Active,
            valid_from_unix: 100,
            valid_until_unix: Some(200),
            version: 1,
            role_ids: ["security-reader".into()].into_iter().collect(),
        };
        let role = Role {
            id: "security-reader".into(),
            scope: RoleScope::Tenant("tenant-a".into()),
            state: RoleState::Active,
            operations: ["security.read".into()].into_iter().collect(),
        };
        let request = AuthorizationRequest {
            tenant_id: "tenant-a",
            principal_id: "user-1",
            operation: "security.read",
            now_unix: 150,
        };
        (tenant, principal, membership, vec![role], request)
    }

    #[test]
    fn grants_matching_active_membership_and_operation() {
        let (tenant, principal, membership, roles, request) = fixture();
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Allow
        );
    }

    #[test]
    fn denies_suspended_tenant() {
        let (mut tenant, principal, membership, roles, request) = fixture();
        tenant.state = TenantState::Suspended;
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::TenantNotActive)
        );
    }

    #[test]
    fn denies_suspended_principal() {
        let (tenant, mut principal, membership, roles, request) = fixture();
        principal.state = PrincipalState::Suspended;
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::PrincipalNotActive)
        );
    }

    #[test]
    fn denies_cross_tenant_membership_binding() {
        let (tenant, principal, mut membership, roles, request) = fixture();
        membership.tenant_id = "tenant-b".into();
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::MembershipNotActive)
        );
    }

    #[test]
    fn denies_expired_membership_at_exclusive_end() {
        let (tenant, principal, membership, roles, mut request) = fixture();
        request.now_unix = 200;
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::MembershipExpired)
        );
    }

    #[test]
    fn denies_future_membership() {
        let (tenant, principal, mut membership, roles, request) = fixture();
        membership.valid_from_unix = 151;
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::MembershipNotYetValid)
        );
    }

    #[test]
    fn denies_role_scoped_to_another_tenant() {
        let (tenant, principal, membership, mut roles, request) = fixture();
        roles[0].scope = RoleScope::Tenant("tenant-b".into());
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::RoleTenantMismatch)
        );
    }

    #[test]
    fn denies_ungranted_operation() {
        let (tenant, principal, membership, roles, mut request) = fixture();
        request.operation = "security.delete";
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::OperationNotGranted)
        );
    }

    #[test]
    fn denies_retired_role() {
        let (tenant, principal, membership, mut roles, request) = fixture();
        roles[0].state = RoleState::Retired;
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::RoleRetired)
        );
    }

    #[test]
    fn denies_role_not_assigned_to_membership() {
        let (tenant, principal, mut membership, roles, request) = fixture();
        membership.role_ids.clear();
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::OperationNotGranted)
        );
    }

    #[test]
    fn denies_zero_membership_version() {
        let (tenant, principal, mut membership, roles, request) = fixture();
        membership.version = 0;
        assert_eq!(
            authorize(&tenant, &principal, &membership, &roles, &request),
            AuthorizationDecision::Deny(Denial::MembershipVersionInvalid)
        );
    }
}
