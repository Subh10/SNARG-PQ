# PostgreSQL 16 Identity-Verifier Spike — Findings

Status: source-level capability assessment; no runtime prototype or security fix has been completed.

## Finding 1: pgcrypto is not an asymmetric signature verifier

The PostgreSQL 16 pgcrypto documentation lists digest(), hmac(), password hashing, PGP encryption/decryption, and random-data functions. It does not expose a public-key signature verification function. Its PGP implementation explicitly documents that it does not support signing. Therefore, the proposed path of placing an asymmetric public verification key in PostgreSQL and asking pgcrypto to verify broker signatures is not available using stock pgcrypto.

Primary reference: https://www.postgresql.org/docs/16/pgcrypto.html

## Finding 2: HMAC is available, but changes the key-custody model

pgcrypto exposes hmac(data, key, type). This can support a MAC-verification function, but the same secret must be available to the broker that issues assertions and to the database verifier. A protected database key table plus a tightly scoped SECURITY DEFINER verifier could keep the key unreadable to ordinary runtime roles, but it does not keep the key from database administrators/superusers. This is a symmetric trust model, not public-key verification.

Do not expose a generic HMAC/signing oracle to runtime SQL callers. The verifier must accept an assertion and supplied MAC, load the key internally, compute the expected MAC over a strictly canonical byte representation, compare in a constant-time-capable implementation, and return only verified claims or a denial. No runtime EXECUTE path may ask the database to MAC arbitrary caller-chosen claims.

Before adopting this option, test the actual role boundary, function ownership, key table access, extension schema/search_path, error behavior, canonical encoding, key rotation, and broker compromise/database compromise assumptions.

## Candidate prototype A: protected HMAC verifier

Prototype only; not yet approved for production:

1. Broker authenticates the actor and receives a database-issued one-time challenge bound to the current backend PID and transaction identifier.
2. Broker returns a short-lived HMAC-authenticated assertion binding tenant, immutable subject, actor type, issuer, audience, time bounds, challenge nonce, backend PID, and transaction identifier.
3. A narrowly privileged SECURITY DEFINER function loads a key version from a protected table, verifies the MAC over canonical bytes, validates all claim fields and challenge state, and atomically consumes the challenge.
4. The verifier stores a transaction binding in a protected table keyed by backend PID and transaction ID. RLS identity helpers read only this verified binding; they never trust caller-supplied GUC values.
5. Repeated RLS/function checks in the same transaction read the verified binding; a different transaction or backend cannot reuse it.

Critical unresolved questions: whether this protocol can be implemented without unsafe helper exposure; safe atomic nonce consumption; exact transaction-ID semantics; transaction abort/rollback behavior; PID reuse; assertion size and parser safety; clock skew; key rotation and revocation; broker/database shared-secret custody; and whether every supported pool mode preserves the required same-backend transaction across challenge and assertion exchange.

## Candidate prototype B: asymmetric verifier outside stock pgcrypto

Investigate a maintained PostgreSQL extension or a narrowly controlled database-side verification service that supports asymmetric signatures while keeping the private signing key in a KMS/HSM. Any extension must be available and supportable on the project's target managed PostgreSQL services, must not introduce an unreviewed native-code attack surface, and must expose no signing oracle. A separate network verifier is not sufficient by itself if the SQL caller can simply claim its response; the database must have a cryptographically authenticated, non-forgeable way to bind the verifier result to the current transaction.

## Decision gate

Do not select either candidate based on documentation alone. Build a minimal PostgreSQL 16 proof of concept with two least-privilege runtime roles and two tenants. Demonstrate forged-claim rejection, cross-tenant read/write denial, one-time challenge consumption under concurrency, replay rejection across transactions and backend sessions, rollback behavior, pool reuse isolation, key rotation, and inability of runtime roles to read key material or obtain arbitrary MACs. Obtain independent PostgreSQL security review before migrating the 14 reference migrations.

## Non-claims

This is not a working implementation, a completed penetration test, or evidence that issue #177 is resolved.