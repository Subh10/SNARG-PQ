# Runtime-integrated verifier-profile version allocation

## Status

Experimental Rust/PostgreSQL reference implementation. This document describes
an application repository boundary, not production PKI, deployment approval,
independent security review, FIPS validation, or defence certification.

## Runtime path

`PostgresVerifierProfileRepository::reserve_and_register` is the application
entry point for creating a verifier profile:

1. Trusted in-crate authentication code constructs
   `VerifiedRegistrarContext`. Its tenant and actor fields are private; there
   is no public constructor, deserializer, or request/model-input path.
2. The repository opens one PostgreSQL transaction and sets
   `aegis.tenant_id` and `aegis.actor_subject_id` transaction-locally from
   that verified context.
3. It invokes
   `aegis_authority.reserve_workload_verifier_profile_version`, which
   serializes allocation for the tenant/profile and creates the immutable
   reservation and audit event.
4. It inserts the profile by selecting the exact reservation row. It does not
   copy trust configuration back from untrusted request fields.
5. The database trigger verifies the reservation identity and immutable
   issuer/environment/trust-anchor/validity/creator fields, then consumes the
   reservation atomically with profile registration.
6. The transaction commits both operations together. If registration fails,
   the transaction rolls back the allocation. A reservation committed
   independently by another administrative workflow remains burned and is
   never reused.

The returned version and reservation UUID are the values allocated by
PostgreSQL, not caller-selected values. New profiles enter the `pending`
state; activation remains a separate lifecycle operation.

## Database role boundary

The application role needs only:
- `EXECUTE` on the allocator function;
- `SELECT` on the reservation rows (for exact reservation selection);
- `INSERT` on verifier-profile rows.

It must not receive direct write privileges on version counters, reservations,
or reservation events. The migration creates a restricted NOLOGIN owner for
the SECURITY DEFINER allocator. Production role provisioning must preserve
that boundary and must not grant the application role ownership, superuser,
BYPASSRLS, or unrestricted schema mutation.

Transaction-local custom GUCs are context carriers, not cryptographic
credentials. The application must set them only inside this repository from
an authenticated server-side principal. Never accept tenant or actor values
from an HTTP body, model output, queue message, or worker-supplied metadata.
Do not expose raw SQL execution on the same database credential to untrusted
callers.

## Failure and concurrency semantics

- Concurrent reservations for one tenant/profile serialize on the counter row.
- Version numbers are monotonic and never reused, including after profile
  deletion.
- The allocator and profile insert are one transaction in this repository:
  registration failure rolls back both.
- A reservation intentionally committed without registration is a permanent
  gap; later versions continue above it.
- A mismatched reservation cannot be consumed by the profile insert trigger.
- RLS remains forced on counters, reservations, events, and verifier profiles.
- Profile activation, disablement, revocation, immutable profile version
  selection, and atomic dispatch remain separate controls.

## Verification

The migration-level PostgreSQL 16 smoke test covers backfill, deletion safety,
sequential and concurrent allocation, intentional gaps, mismatched
configuration, forced tenant RLS, and direct mutation denial. Rust unit tests
cover invalid verified context and reject invalid validity windows before
database access.

A successful build or test run does not prove production database-role
provisioning, authentication integration, PKI issuance/rotation/revocation,
gateway deployment, or provider dispatch safety. External provider dispatch
remains disabled.
