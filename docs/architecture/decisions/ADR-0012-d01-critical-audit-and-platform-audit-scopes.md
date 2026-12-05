# ADR-0012: D01 Critical Audit Dependency and D11 Platform/Tenant Scopes

**Status:** ACCEPTED FOR G2 PHASE 00 DESIGN — IMPLEMENTATION AUTHORIZED
**Date:** 2026-10-31
**Authority:** Chief Architect / Technical Project Owner instruction G2-P00-DESIGN-RECONCILIATION-002
**Supersedes:** None; amends the Phase 00 application of ADR-0009

## 1. Context

The v0.9 Phase 00 design requires D01 principal lifecycle and issuer/subject mapping changes to be critically audited in the triggering transaction. The v1.2 dependency manifest previously gave D01 no synchronous dependencies, so the proposed D01-to-D11 append call was not represented. The initial platform operator/bootstrap can also require critical audit before a tenant exists. Assigning that event to a fabricated tenant or making D12 the owner of audit evidence would violate domain ownership and the no-fake-tenant rule.

## 2. Decision

1. D01 has a one-way synchronous command dependency on D11's critical append contract for principal creation/disablement and identity-mapping changes that are classified as critical.
2. D01's protected mutation, D11 append, and required transactional outbox persistence share the caller's database transaction. Any critical audit persistence failure aborts the triggering mutation.
3. D11 supports immutable `TENANT` and `PLATFORM` chain scopes, each keyed by `(scope_kind, opaque_scope_id)`. Scope IDs are not FKs and are not tenant-shaped surrogates. D11 has no callback or dependency on D01, D02, or any business domain.
4. D02 creates the first tenant-scope chain as part of its tenant-create transaction and appends the tenant-created event in that same transaction. Controlled deployment initialization establishes one platform-scope chain with a genesis-bound `platform.audit_scope.initialized` event before the first platform-admin bootstrap event.
5. D11 chain events use the canonical serialization, hash, concurrency, append-privilege, verification, and checkpoint contract in `domains/D11-audit.md`.
6. This decision does not introduce a D02-to-D10 dependency. D10 remains an independent long-term licensing domain, has no Phase 00 workspace gate, and retains its opaque tenant-reference rule.

## 3. Dependency impact

Add D11 to D01 compile-time and synchronous targets. The synchronous graph remains acyclic; D11 precedes D01 in the declared topological order. D02 continues to depend on D01 and D11. D11 has no synchronous dependencies. No FK allowlist changes are authorized by this ADR.

## 4. Alternatives considered

- **Audit D01 asynchronously after commit:** Rejected for critical principal/mapping changes because the business mutation could commit without audit evidence.
- **Leave D01 with no D11 contract and exclude principal changes from critical audit:** Rejected because it conflicts with the critical audit scope and approved Phase 00 requirement.
- **Use a fabricated/system tenant for bootstrap:** Rejected because platform events must not be represented as tenant business activity.
- **Make D12 own or write D11 audit records:** Rejected because D11 owns audit evidence and D12 must use contracts, not bypass domain ownership.
- **One undifferentiated global chain:** Rejected for tenant isolation and independent tenant verification; scope-keyed tenant and platform chains are explicit and independently verifiable.

## 5. Consequences and safeguards

- The D01->D11 edge is a documented cross-domain dependency, not direct D11 table access.
- A D11 outage blocks critical D01 mutations by design.
- The D11 append procedure must have narrow privileges, a fixed search path if implemented as a privileged database routine, and tamper/permission tests.
- Platform-scope authorization is distinct from tenant authorization; platform scope grants no access to tenant data.
- Hash-chain retention and legal-hold policy remains PO-03. Production recovery objectives remain PO-04. No production commitments are made by this decision.
- The Product Owner's explicit G2-P00-IMPLEMENTATION-AUTHORIZATION approves implementation within the Phase 00 v1.0 scope. This ADR does not authorize production policy commitments or changes outside that approved scope.

## 6. Traceability

- G2-P00-DESIGN-RECONCILIATION-002 Sections 2 and 3.
- [`../../phases/phase-00/FiberMap-G2-Phase-00-Engineering-Foundation-Design-v1.0.md`](../../phases/phase-00/FiberMap-G2-Phase-00-Engineering-Foundation-Design-v1.0.md).
- [`../../phases/phase-00/G2-P00-DESIGN-RECONCILIATION-MATRIX-002.md`](../../phases/phase-00/G2-P00-DESIGN-RECONCILIATION-MATRIX-002.md).
- Master Architecture v1.2 Sections 1.7, 6, 7.6, and 11.3.
- `dependency-manifest.yaml` v2.2.
- `domains/D01-identity.md` and `domains/D11-audit.md`.
