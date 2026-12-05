# D11 — Audit Domain Contract (Phase 00)

**Status:** G2 DESIGN — PENDING PRODUCT OWNER APPROVAL
**Parent:** [Master Architecture v1.2](../FM-ARCH-004-master-architecture-v1.2.md)
**Decision:** ADR-0012 extends D11 chain scope to immutable `TENANT` and `PLATFORM` scopes; no cross-domain FK.

## 1. Ownership and contract

D11 owns immutable audit events, per-scope sequence/hash heads, signed checkpoints, and integrity verification. D11 owns no business state and has no synchronous dependency on D01, D02, or any business domain. Callers carry the transaction; D11 never starts or commits an independent transaction for critical append.

Conceptual operations:

- `appendCritical(scopeKind, scopeId, actorRef, eventType, schemaVersion, objectRef, outcome, requestId, correlationId, canonicalPayload)` — verify permitted scope and caller context, serialize/lock that scope's chain head, append event, advance head, and return event ID/sequence/hash. Same-transaction, fail-closed.
- `readEvents(scopeKind, scopeId, filter, cursor)` — read-only; caller must obtain D02 tenant/resource authorization for `TENANT` scope. `PLATFORM` scope is restricted to platform audit-reader permissions.
- `verifyChain(scopeKind, scopeId, fromSequence, toSequence)` — deterministic continuity/hash verification; read-only.
- `createCheckpoint(scopeKind, scopeId, throughSequence)` — record a checkpoint over a committed head; checkpoint signing runs outside the append transaction and stores signing-key ID, algorithm, signature, and covered head hash. Phase 00 uses a generated test key only.

Every D11 call includes a trusted internal caller identity and operation context. D11 validates `scopeKind` and scope authorization; opaque identifiers are not authorization. D11 does not resolve tenant/principal records by joining mutable D01/D02 tables.

## 2. Scope lifecycle

- `TENANT`: `scope_id` is the immutable opaque D02 tenant ID. The first `tenant.created` event and D11 scope-head creation happen in the D02 tenant-creation transaction. If append fails, tenant creation and initial-owner assignment roll back.
- `PLATFORM`: a single deployment-scoped opaque ID is generated and configured by controlled bootstrap. In one D11 initialization transaction, D11 creates the platform chain head from the defined genesis value and appends the first `platform.audit_scope.initialized` event (actor `deployment-bootstrap`, deployment ID/config version, no secrets). Later, the first human operator grant appends `platform.operator.bootstrapped`. Platform events use the configured ID, never a tenant-shaped surrogate. No D12 record owns audit events.
- Scope IDs and actor references have no foreign keys. A deleted/offboarded tenant's chain remains verifiable. Retention/deletion/legal-hold policy remains PO-03 and is not set by Phase 00.

The supported scope kinds are closed values; callers cannot create arbitrary chain scopes. Only D02 tenant provisioning may establish `TENANT` scope; only the controlled D11 deployment initializer establishes the one `PLATFORM` scope.

## 3. Canonical event and hash chain

Phase 00 canonicalizes the versioned audit event as UTF-8 JSON using RFC 8785 JSON Canonicalization Scheme. Reject duplicate object keys, invalid UTF-8, non-finite numbers, and unrecognized schema versions. The event body contains only an allowlisted event schema (actor reference, action/type, object reference, outcome, request/correlation IDs, and approved redacted details); never tokens, credentials, secrets, or full OIDC claims. Store both canonical body and digest so events remain interpretable and independently verifiable.

For each scope, monotonically increasing `sequence` starts at 1. Genesis previous hash is a fixed documented constant. `event_hash = SHA-256(domain_separator || scope_kind || scope_id || sequence || previous_hash || canonical_event_bytes)`, with unambiguous length-prefix or canonical binary framing. Store algorithm/version identifiers with each event. The next head is committed atomically with the append.

Concurrent append locks only the affected scope-head row in deterministic order. This serializes D01 platform events or individual tenant events independently; it does not take a global chain lock. A transaction retry must reuse the caller's idempotency/request ID and must not create a second event for the same logical mutation.

Periodic Ed25519 checkpoints sign `(scope_kind, scope_id, through_sequence, head_hash, created_at, key_id, canonical_format_version)`. Private signing material is supplied through a protected secret mount and is not in the database, source, or offline bundle. The offline verifier needs only the public key and can validate a copied chain/checkpoint without contacting Keycloak or a signing service.

## 4. Privileges and integrity

Schema/table owner is a non-login role. Migration role is separate from API/worker runtime roles. Runtime roles have no UPDATE/DELETE on audit event/checkpoint history, no ownership, superuser, or `BYPASSRLS` privilege. Prefer a narrowly granted D11 append routine with fixed `search_path`, no dynamic SQL, explicit arguments, and an audited execution boundary; read/verify are separate functions or module operations. Only D11 migration role can alter routines/schema.

Audit query authorization is checked by the caller/owning domain before D11 returns tenant events; D11 additionally requires exact requested scope and enforces platform-only reads separately. Audit output is redacted and paginated; no mutation API exists for historical events.

## 5. Failure, outbox, recovery, and test obligations

D11 append persistence failure aborts the caller's entire protected transaction. D11 does not publish an audit event asynchronously as a substitute for append. Outbox persistence for a required domain event is committed in the same caller transaction; external delivery happens after commit and is at-least-once.

Tests cover first tenant scope creation rollback, platform-scope bootstrap and authorization, concurrent per-tenant append ordering, D01 principal mutation rollback on D11 failure, hash/checkpoint verification, malformed/noncanonical payload rejection, tamper detection, runtime UPDATE/DELETE denial, offline checkpoint verification, tenant/platform read isolation, and backup/restore continuity.

Production retention, legal hold, checkpoint cadence, RPO/RTO, and key custody commitments remain outside Phase 00 and require their reserved approvals.
