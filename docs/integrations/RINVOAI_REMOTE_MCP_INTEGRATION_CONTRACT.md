# RinvoAI Remote MCP Integration Contract

**Status:** integration design proposal; not an implemented MCP server, not an approved RinvoAI API client, and not production authorization.
**Product boundary:** SNARG-PQ hosts the remote MCP adapter; RinvoAI remains the system of record for voice-agent accounts, KYC, plans, credits, telephony, calls, and voice-agent resources.
**Initial client:** Claude remote MCP connector over Streamable HTTP with per-user OAuth authorization.

## 1. Product objective

Allow an individual or organization to connect Claude to RinvoAI and operate the RinvoAI voice-agent platform through natural-language tool calls. A user must have their own RinvoAI account, complete RinvoAI's required KYC/business verification, and explicitly authorize the MCP connection before any account-scoped operation is available.

The MCP server is an integration surface, not a replacement for RinvoAI's web application and not a shared API-key proxy. Each tool invocation must execute under the authenticated user's RinvoAI authorization and tenant/account boundary.

## 2. Confirmed public product surface and unverified dependencies

Public RinvoAI product pages describe:
- Natural/open-ended and flow-based voice agents.
- Inbound calling and outbound campaigns.
- Knowledge-base/RAG content.
- Call analytics, recordings/transcripts, and campaign reporting.
- Webhooks and third-party integrations.

The public pages reviewed for this proposal do not provide a versioned API reference, endpoint schemas, an OAuth/OIDC issuer, a documented API-token exchange, a KYC status API, or a documented KYC webhook contract. These interfaces must be obtained from RinvoAI's owner/API documentation before implementation. Do not invent endpoints, scopes, request fields, or verification states.

The previously discussed FastAPI prototype exposed `/v1/audio/speech`, `/health`, and `/ready`. That speech-generation endpoint is not equivalent to the RinvoAI agent/campaign/call-management API and must not be presented as the full RinvoAI API.

## 3. Target user journey

1. User adds the public RinvoAI MCP connector URL in Claude.
2. Claude initiates the MCP OAuth authorization flow.
3. The user is redirected to RinvoAI's hosted sign-in/registration experience (or an explicitly approved RinvoAI-hosted identity flow).
4. RinvoAI performs account registration and any required KYC/business verification on its own hosted surfaces. SNARG-PQ must not collect identity documents, selfies, tax IDs, or other KYC evidence.
5. The authorization server verifies the RinvoAI account's current status and the user's permission to use the requested account/workspace. Unverified, rejected, suspended, or review-pending accounts receive no operational scopes.
6. The user reviews and approves the requested scopes. Consent is per user and per account/workspace.
7. Claude receives a short-lived, audience-restricted authorization token for the MCP server. The MCP server maps the validated identity to a canonical SNARG-PQ principal and tenant using the protected verifier-to-authority binding; it never trusts tenant, issuer, subject, role, or KYC status supplied in tool arguments.
8. Each tool call is authorized against both SNARG-PQ policy and RinvoAI's own API permissions. Tokens are refreshed/revoked securely; account suspension or KYC status change must remove operational access promptly.

If RinvoAI does not provide a suitable OAuth/OIDC identity and KYC-status interface, the product must first add a documented first-party authorization broker/API to RinvoAI. Do not substitute a shared static API key or a user-pasted long-lived key.

## 4. Responsibility and data boundaries

### RinvoAI owns
- Account registration, login, MFA/recovery, organization membership, and KYC/business verification decisions.
- KYC evidence collection, retention, review, rejection, appeal, and deletion workflows.
- Subscription, credits, billing, telephony eligibility, caller-ID/number provisioning, and usage limits.
- Voice agents, prompts, voices, knowledge bases, contacts, campaigns, calls, recordings, transcripts, and analytics.
- The authoritative API, per-user/per-workspace grants, API rate limits, and account suspension state.

### SNARG-PQ owns
- Public remote MCP endpoint and MCP protocol implementation.
- OAuth resource-server integration, token validation, session isolation, and secure token storage where required.
- Mapping validated RinvoAI identity to the canonical SNARG-PQ principal/tenant model.
- Fine-grained MCP tool scopes, audit evidence, rate limiting, abuse controls, and operational telemetry.
- A thin typed adapter to documented RinvoAI API operations.

SNARG-PQ must not copy KYC documents or raw identity evidence into its PostgreSQL authority database. Store only the minimum verified status/reference and provenance needed for authorization, subject to a separately reviewed retention and privacy design. A KYC status cache must be bounded and revocation-aware; do not grant access based on stale positive status.

## 5. OAuth and identity requirements

- Implement Claude-compatible remote MCP authorization using the current MCP authorization specification and Claude's supported OAuth discovery/client-registration behavior.
- Prefer Authorization Code with PKCE; exact client registration mode and callback URLs must be validated against current Claude connector requirements.
- Validate issuer, audience, signature, expiry, not-before, authorized party/client, nonce/state where applicable, and token binding requirements.
- Identity key is the exact validated immutable pair (issuer, subject); email, display name, phone, company name, and groups are attributes, not identity keys.
- Require an explicit RinvoAI account/workspace selection and authorization grant. Never infer tenant from email domain or user-supplied MCP arguments.
- Map KYC state from a trusted RinvoAI API response or signed webhook whose authenticity, freshness, event identity, and replay protection are verified. A browser redirect or user assertion is not proof of KYC.
- Distinguish at minimum: `not_started`, `pending_review`, `verified`, `rejected`, `expired`, and `suspended` only if RinvoAI defines and documents equivalent states. The adapter must map from RinvoAI's actual enum; do not impose these labels on an undocumented provider response.
- Operational scopes are denied unless RinvoAI confirms the account is eligible and the requested workspace membership is active.
- Access tokens are short-lived, audience-restricted, encrypted at rest if persisted, excluded from logs/traces, and revocable. Never store client secrets or access tokens in source control.
- User disconnect, RinvoAI logout/revocation, membership removal, KYC downgrade, account suspension, and security events must invalidate cached authorization within a documented bound.

## 6. MCP tool surface (proposed; endpoint mapping pending)

Start with least-privilege, read-oriented tools. Add mutation and telephony tools only after RinvoAI publishes their API contracts and authorization semantics.

### Initial read-only tools
- `rinvoai_get_account_status`: account/workspace eligibility, verification status, plan and available usage summary; no KYC evidence.
- `rinvoai_list_agents`: list only agents visible to the connected account.
- `rinvoai_get_agent`: fetch one authorized agent's configuration summary.
- `rinvoai_list_knowledge_bases`: list authorized knowledge bases and processing status.
- `rinvoai_list_campaigns`: list campaigns and status.
- `rinvoai_get_campaign`: campaign summary and aggregate status.
- `rinvoai_list_calls`: bounded, paginated call metadata with explicit date filters.
- `rinvoai_get_call_summary`: call status, duration, and analytics; transcript/recording content requires a separate explicit scope.

### Subsequent write tools (disabled until API and policy review)
- Create/update/publish voice agents.
- Add/remove knowledge-base sources.
- Create, schedule, pause, resume, or cancel campaigns.
- Initiate outbound calls or change inbound routing.
- Export transcripts/recordings or send data to third-party integrations.

Write tools must use server-side idempotency keys, bounded input sizes, explicit account scoping, audit records, provider-side authorization, and clear side-effect annotations. Starting calls, launching campaigns, changing telephony, exporting recordings, or sending messages are high-impact actions and must require explicit user intent/confirmation in the client interaction. Enforce applicable consent, do-not-call, quiet-hour, recording-notice, and jurisdictional restrictions in RinvoAI's authoritative service—not merely in model instructions.

## 7. API adapter contract

The adapter must be generated from or checked against a versioned, owner-approved OpenAPI document (or equivalent schema) supplied by RinvoAI. For each exposed operation, record:
- Exact HTTP method/path and API version.
- Authentication mechanism and required OAuth scopes/permissions.
- Account/workspace authorization rule.
- Request/response schema and error model.
- Idempotency and retry semantics.
- Rate limits, pagination, and timeout behavior.
- Data classification and retention.
- Side-effect classification and audit event.
- Whether the operation can expose personal data, call recordings, transcripts, or telephony identifiers.

Use an allowlist of mapped operations. Do not implement a generic arbitrary-URL fetch tool or allow model-controlled hostnames, paths, headers, or authorization headers. Validate TLS, restrict outbound destinations to the documented RinvoAI API origin, cap response sizes, redact secrets/PII from logs, and use bounded retries only for safe/idempotent requests.

## 8. Canonical authority integration

The MCP request must carry a verified identity binding for the current backend and top-level transaction. The future controlled authority functions must consume this protected binding and enforce the canonical lock acquisition plan. Do not grant the MCP process direct table DML on `snarg_control`.

Required authorization dimensions include:
- Verified RinvoAI principal and actor class.
- Explicit tenant/workspace membership.
- Exact MCP operation/resource permission.
- RinvoAI account eligibility and current KYC gate.
- OAuth scopes and provider-side API permissions.
- Policy/catalogue version and decision evidence.
- Request/correlation ID and audit evidence.

The current canonical schema and lock-plan PRs do not yet provide a complete verifier-to-authority integration or controlled MCP authorization functions. This integration must remain disabled until those foundations and adversarial PostgreSQL 16/17 tests pass. Do not copy the experimental `aegis_authority` prototype mechanically.

## 9. Deployment and operations

- Host a public HTTPS remote MCP endpoint reachable from Anthropic's cloud infrastructure; do not assume localhost or private-network reachability.
- Use Streamable HTTP and a stable versioned endpoint, for example `https://mcp.rinvoai.com/mcp` only after domain ownership and deployment are confirmed.
- Publish OAuth protected-resource and authorization-server metadata at the locations required by the current MCP/Claude implementation.
- Separate staging and production OAuth clients, API origins, secrets, databases, and KYC test identities.
- Apply per-user and per-workspace concurrency/rate limits; enforce provider limits and spend/call caps.
- Emit structured, redacted audit logs for connect/disconnect, consent, KYC-gate decisions, tool invocations, provider outcomes, and revocations.
- Add health/readiness checks, bounded upstream timeouts, circuit breakers, request IDs, metrics, and alerting.
- Do not claim SOC 2, GDPR compliance, or production readiness solely because marketing pages describe those capabilities.

## 10. Acceptance gates before public launch

1. RinvoAI owner supplies a versioned API specification and confirms production/staging API origins.
2. RinvoAI owner confirms the authoritative identity provider, OAuth/OIDC capabilities, client registration, scopes, token refresh/revocation, and account/workspace model.
3. RinvoAI owner documents KYC requirements, authoritative status API/webhook, status transitions, review/appeal semantics, and the maximum permitted authorization-cache age.
4. Registration/KYC is tested end-to-end using synthetic identities; rejected, pending, suspended, expired, and revoked states cannot invoke operational tools.
5. Cross-account and cross-workspace isolation tests pass for every tool.
6. Claude remote MCP OAuth connect, reconnect, refresh, disconnect, and revoked-token behavior pass against the actual Claude connector.
7. API adapter contract tests cover malformed input, provider errors, pagination, timeouts, retries, idempotency, and rate limits.
8. Read-only tools pass least-privilege tests before any write tool is enabled.
9. Write/call tools pass explicit-consent, idempotency, DNC/consent, spending, and audit tests.
10. MCP authorization uses the real verifier-bound canonical authority path and passes PostgreSQL 16/17 concurrency and tenant-isolation tests under non-owner runtime identities.
11. Independent security/privacy review covers KYC boundary, OAuth token custody, call recordings/transcripts, retention, cross-border data, and incident response.
12. Production deployment, domain, secrets, monitoring, incident response, and rollback are verified.

## 11. Open owner inputs blocking executable API integration

The following are required facts, not implementation assumptions:
- RinvoAI's canonical API documentation/OpenAPI URL and version.
- Staging and production API base URLs.
- Whether RinvoAI already exposes OAuth/OIDC, or whether a first-party broker must be added.
- The authoritative KYC provider/workflow and status API/webhook contract.
- User, organization, workspace, and membership identifiers/authorization semantics.
- Exact supported API operations and scopes for agents, knowledge bases, campaigns, calls, analytics, recordings, and transcripts.
- Rate limits, pricing/credit semantics, and call-spend limits.
- Approved MCP hostname and deployment owner.

Until these are supplied and verified, this PR is a design contract only. No API endpoints, KYC states, user credentials, or production MCP URL are fabricated.
