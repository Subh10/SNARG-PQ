//! Test-only agent registry and server-side tool authorization contract.
//!
//! This is an in-memory executable contract for the isolated experiment.
//! It is not production identity, credential, policy, or persistence code.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Principal {
    tenant_id: String,
    subject_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AgentStatus {
    Pending,
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SideEffect {
    Read,
    Write,
    Consequential,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ToolGrant {
    tool_id: String,
    schema_version: u32,
    side_effect: SideEffect,
    allowed_resources: HashSet<String>,
    not_before: u64,
    expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AgentRecord {
    agent_id: String,
    tenant_id: String,
    owner_subject_id: String,
    environment: String,
    status: AgentStatus,
    model_policy_id: String,
    grants: Vec<ToolGrant>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ToolCall {
    tenant_id: String,
    agent_id: String,
    environment: String,
    tool_id: String,
    schema_version: u32,
    side_effect: SideEffect,
    resource_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Deny {
    NotTenantAdministrator,
    DuplicateAgent,
    UnknownAgent,
    TenantMismatch,
    EnvironmentMismatch,
    AgentNotActive,
    GrantNotFound,
    SchemaVersionMismatch,
    SideEffectMismatch,
    ResourceNotAllowed,
    GrantNotYetValid,
    GrantExpired,
}

#[derive(Default)]
struct AgentRegistry {
    tenant_admins: HashSet<Principal>,
    agents: HashMap<String, AgentRecord>,
}

impl AgentRegistry {
    fn with_admin(admin: Principal) -> Self {
        Self {
            tenant_admins: HashSet::from([admin]),
            agents: HashMap::new(),
        }
    }

    // Registration is an administrative operation, never a model/agent action.
    fn register(&mut self, actor: &Principal, record: AgentRecord) -> Result<(), Deny> {
        if !self.tenant_admins.contains(actor) || actor.tenant_id != record.tenant_id {
            return Err(Deny::NotTenantAdministrator);
        }
        if self.agents.contains_key(&record.agent_id) {
            return Err(Deny::DuplicateAgent);
        }
        self.agents.insert(record.agent_id.clone(), record);
        Ok(())
    }

    // Grant/status changes require a tenant administrator. The agent itself
    // is never accepted as an authorization actor.
    fn set_status(
        &mut self,
        actor: &Principal,
        tenant_id: &str,
        agent_id: &str,
        status: AgentStatus,
    ) -> Result<(), Deny> {
        if !self.tenant_admins.contains(actor) || actor.tenant_id != tenant_id {
            return Err(Deny::NotTenantAdministrator);
        }
        let agent = self.agents.get_mut(agent_id).ok_or(Deny::UnknownAgent)?;
        if agent.tenant_id != tenant_id {
            return Err(Deny::TenantMismatch);
        }
        agent.status = status;
        Ok(())
    }

    fn authorize(&self, call: &ToolCall, now: u64) -> Result<(), Deny> {
        let agent = self.agents.get(&call.agent_id).ok_or(Deny::UnknownAgent)?;
        if agent.tenant_id != call.tenant_id {
            return Err(Deny::TenantMismatch);
        }
        if agent.environment != call.environment {
            return Err(Deny::EnvironmentMismatch);
        }
        if agent.status != AgentStatus::Active {
            return Err(Deny::AgentNotActive);
        }
        let grant = agent.grants.iter()
            .find(|g| g.tool_id == call.tool_id)
            .ok_or(Deny::GrantNotFound)?;
        if grant.schema_version != call.schema_version {
            return Err(Deny::SchemaVersionMismatch);
        }
        if grant.side_effect != call.side_effect {
            return Err(Deny::SideEffectMismatch);
        }
        if !grant.allowed_resources.contains(&call.resource_id) {
            return Err(Deny::ResourceNotAllowed);
        }
        if now < grant.not_before {
            return Err(Deny::GrantNotYetValid);
        }
        if now >= grant.expires_at {
            return Err(Deny::GrantExpired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(tenant: &str, subject: &str) -> Principal {
        Principal { tenant_id: tenant.into(), subject_id: subject.into() }
    }

    fn grant() -> ToolGrant {
        ToolGrant {
            tool_id: "saas.inventory.read".into(),
            schema_version: 2,
            side_effect: SideEffect::Read,
            allowed_resources: HashSet::from(["app:crm".into()]),
            not_before: 100,
            expires_at: 200,
        }
    }

    fn record() -> AgentRecord {
        AgentRecord {
            agent_id: "agent:saas-discovery".into(),
            tenant_id: "tenant-a".into(),
            owner_subject_id: "employee:owner".into(),
            environment: "staging".into(),
            status: AgentStatus::Active,
            model_policy_id: "models:approved-readonly".into(),
            grants: vec![grant()],
        }
    }

    fn setup() -> AgentRegistry {
        let admin = principal("tenant-a", "admin:it");
        let mut registry = AgentRegistry::with_admin(admin.clone());
        registry.register(&admin, record()).unwrap();
        registry
    }

    fn call() -> ToolCall {
        ToolCall {
            tenant_id: "tenant-a".into(),
            agent_id: "agent:saas-discovery".into(),
            environment: "staging".into(),
            tool_id: "saas.inventory.read".into(),
            schema_version: 2,
            side_effect: SideEffect::Read,
            resource_id: "app:crm".into(),
        }
    }

    #[test]
    fn registered_active_agent_can_call_exact_granted_tool() {
        assert_eq!(setup().authorize(&call(), 150), Ok(()));
    }

    #[test]
    fn denies_cross_tenant_call() {
        let mut request = call();
        request.tenant_id = "tenant-b".into();
        assert_eq!(setup().authorize(&request, 150), Err(Deny::TenantMismatch));
    }

    #[test]
    fn denies_wrong_environment() {
        let mut request = call();
        request.environment = "production".into();
        assert_eq!(setup().authorize(&request, 150), Err(Deny::EnvironmentMismatch));
    }

    #[test]
    fn denies_unknown_agent() {
        let mut request = call();
        request.agent_id = "agent:unknown".into();
        assert_eq!(setup().authorize(&request, 150), Err(Deny::UnknownAgent));
    }

    #[test]
    fn denies_ungranted_tool_and_resource() {
        let registry = setup();
        let mut request = call();
        request.tool_id = "identity.user.disable".into();
        assert_eq!(registry.authorize(&request, 150), Err(Deny::GrantNotFound));

        let mut request = call();
        request.resource_id = "app:payroll".into();
        assert_eq!(registry.authorize(&request, 150), Err(Deny::ResourceNotAllowed));
    }

    #[test]
    fn denies_schema_or_side_effect_escalation() {
        let registry = setup();
        let mut request = call();
        request.schema_version = 3;
        assert_eq!(registry.authorize(&request, 150), Err(Deny::SchemaVersionMismatch));

        let mut request = call();
        request.side_effect = SideEffect::Consequential;
        assert_eq!(registry.authorize(&request, 150), Err(Deny::SideEffectMismatch));
    }

    #[test]
    fn denies_not_yet_valid_and_expired_grants() {
        let registry = setup();
        assert_eq!(registry.authorize(&call(), 99), Err(Deny::GrantNotYetValid));
        assert_eq!(registry.authorize(&call(), 200), Err(Deny::GrantExpired));
    }

    #[test]
    fn denies_pending_suspended_and_revoked_agents() {
        for status in [AgentStatus::Pending, AgentStatus::Suspended, AgentStatus::Revoked] {
            let admin = principal("tenant-a", "admin:it");
            let mut registry = AgentRegistry::with_admin(admin.clone());
            registry.register(&admin, record()).unwrap();
            registry.set_status(&admin, "tenant-a", "agent:saas-discovery", status).unwrap();
            assert_eq!(registry.authorize(&call(), 150), Err(Deny::AgentNotActive));
        }
    }

    #[test]
    fn agent_cannot_register_itself_or_change_its_own_status() {
        let admin = principal("tenant-a", "admin:it");
        let agent = principal("tenant-a", "agent:saas-discovery");
        let mut registry = AgentRegistry::with_admin(admin);
        assert_eq!(registry.register(&agent, record()), Err(Deny::NotTenantAdministrator));

        let mut registry = setup();
        assert_eq!(
            registry.set_status(&agent, "tenant-a", "agent:saas-discovery", AgentStatus::Revoked),
            Err(Deny::NotTenantAdministrator)
        );
        assert_eq!(registry.authorize(&call(), 150), Ok(()));
    }

    #[test]
    fn admin_cannot_register_agent_into_another_tenant() {
        let admin = principal("tenant-a", "admin:it");
        let mut registry = AgentRegistry::with_admin(admin.clone());
        let mut foreign = record();
        foreign.tenant_id = "tenant-b".into();
        assert_eq!(registry.register(&admin, foreign), Err(Deny::NotTenantAdministrator));
    }
}
