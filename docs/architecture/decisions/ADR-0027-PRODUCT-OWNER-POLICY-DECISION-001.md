# ADR-0027 — Product Owner Policy Decision 001

**Decision status:** Product Owner approved — business policy only.
**Decision date:** 2026-11-06
**Applies to:** ADR-0027, migration 033, P02-T09 and the approved Phase 02 G2 lifecycle boundary.
**Independent technical review:** Pending. This record is not an ADR technical disposition, Phase 02 milestone acceptance, or G3 acceptance.

## Decision

The Product Owner approves the following policy for strand/cable replacement and cable retirement:

> Affected active connectivity claims shall close atomically, historical records shall remain preserved, and successor inventory shall not automatically inherit connectivity claims.

The policy is subject to these mandatory controls:

1. D04 remains authoritative for physical inventory; D05 remains authoritative for connectivity claims and topology.
2. Operators receive service-impact visibility before execution, including the affected claims and connections.
3. Lifecycle operations that may disrupt service require the appropriate permission.
4. Historical traceability, critical audit, and transactional outbox integrity are preserved.
5. Any failure rolls back the complete lifecycle operation and its claim, history, audit, outbox, revision, and idempotency effects.
6. Tenant isolation, concurrency safety, and idempotent retry behavior are verified.
7. A successor does not gain claims or connections implicitly; any reconnection is a separate explicit operation.

## Authority and G2 linkage

This decision is the Product Owner's business-policy disposition requested by ADR-0027. It is linked to the approved Phase 02 implementation authority `docs/phases/phase-02/G2-P02-IMPLEMENTATION-AUTHORIZATION-001.md`, which authorizes M1–M4 subject to approved boundaries and G2 change control. It is also traceable to the approved design snapshot `9cc83df0a0d7110ba7b8ac0b185007dfc65e40d6`, §7.1 and §§7.3–7.4, and P02-T09 in `G2-P02-MILESTONE-AND-ACCEPTANCE-PLAN.md`.

This record resolves the business-policy choice between refusing a connected inventory lifecycle operation and closing affected claims atomically. It does not itself approve a new API contract. The G2 design does not define a complete pre-execution affected-claim/connection preview or a precondition that prevents execution against an impact set different from the one shown to the operator. That interface gap is submitted separately in `docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-002-LIFECYCLE-IMPACT-PREVIEW.md`; implementation of that interface change is held pending its G2 disposition.

## Disposition boundary

- Migration 033's atomic-closure and no-auto-transfer business behavior is now Product Owner-approved.
- ADR-0027 remains subject to independent technical review of lock ordering, affected-set recomputation, D11/outbox behavior, tenant/RLS boundaries, concurrency, and evidence adequacy.
- This decision does not approve the proposed preview API, alter existing acceptance criteria, accept M3/M4, or authorize G3/Phase 03.

## References

- `docs/architecture/decisions/ADR-0027-phase-02-d05-close-claims-on-inventory-lifecycle.md`
- `docs/phases/phase-02/G2-P02-IMPLEMENTATION-AUTHORIZATION-001.md`
- `docs/phases/phase-02/G2-P02-APPROVAL-RECORD-001.md`
- `docs/phases/phase-02/G2-P02-MILESTONE-AND-ACCEPTANCE-PLAN.md`
- `docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-002-LIFECYCLE-IMPACT-PREVIEW.md`
