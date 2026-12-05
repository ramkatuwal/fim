# ADR-0027: Close Active Claims When Fiber Inventory Identity Is Replaced or Retired

**Status:** Product Owner business policy approved; independent Chief Architect technical review pending.
**Date:** 2026-11-06

## Context

The approved P02-T09 case requires explicit behavior when replacing a strand or cable, or retiring a cable, while active termination/patch/splice claims refer to its strand ends. The G2 requirements require durable predecessor/successor inventory identities, retained history, half-open claim intervals, and no dangling endpoint; they do not spell out whether an active claim blocks the inventory operation or is closed as part of it.

## Decision implemented in migration 033

- Before strand replacement, cable replacement, or cable retirement changes the inventory lifecycle, D05 derives the complete active claim and endpoint set whose strand-end references belong to the affected strand IDs.
- D05 locks the affected endpoint handles, sorted topology revision shards, and claims; re-reads the set under locks and fails with `412 AFFECTED_SET_CHANGED` if it changed.
- D05 closes each affected claim and both occupancy intervals at one effective boundary, increments endpoint versions/revisions, appends `connectivity.claim.changed.v1` audit/outbox facts, and emits active-port connection facts for D04 endpoints in the same transaction as the plant mutation.
- A successful cable or strand replacement creates fresh inventory identities and an explicit predecessor/successor record. Claims are not moved to successor endpoints and no successor claim is fabricated. Cable retirement/replacement preserves the old cable, tubes, strands, ends, claims and intervals; it does not hard-delete history.
- The operation is authorized by `fiber.cable.lifecycle`; the caller cannot supply the effective time or affected set.

## Original implementation assumptions and technical review items

1. A qualifying lifecycle command is allowed to close live claims rather than being rejected until a separate disconnect command has been issued.
2. The command closes *all* active claim kinds that touch any affected strand end, including the other endpoint's occupancy, and treats the operation as one atomic physical break boundary.
3. The old claim has no claim-level successor link because the replacement inventory is not an asserted reconnection. A future reconnection is a separate explicit claim.
4. No D04 transition is required solely because the D05 cable/strand identity changes; D04 endpoint identity remains stable and its connection event reports the closed claim.
5. The repository has no scheduled/import/bulk D05 inventory lifecycle channel in this authorized phase; any future bulk path must call the same owner command and preserve the lock/preflight contract.

At ADR creation, these were implementation assumptions awaiting both Product Owner policy and independent review. The Product Owner decision in the history below resolves the business-policy question in assumptions 1–3: affected active claims close atomically, history remains, and successor inventory receives no claims automatically. This approval does not dispose of technical review items 4–5 or independently approve migration 033.

## Consequences and risks

- Current traces stop at the lifecycle boundary; as-of traces before it retain the original claim and endpoint identities.
- Retry uses the shared idempotency contract; D11/outbox or D04-event failure rolls back claim closure and inventory changes together.
- A large cable with many connections performs indexed affected-set discovery and one bounded atomic close. T39 must measure this path when safe capacity is available.
- Migration 033's lock sequence and closure semantics must be reviewed with ADR-0020 and the active-claim test evidence.

## Verification

P02 `05ea147ba794` applies migrations through 034 and passes live-claim strand replacement, cable replacement and cable retirement. It verifies closed endpoint intervals/history, predecessor/successor identities, no active claim on successor cable ends, editor and cross-tenant denial, rollback after claim closure when outbox execution is denied, and same-key retry/replay. Log SHA-256: `e6852e82ad32deee58f6102531c0508c8b6756aafc77f68fa4b3d19f38869743`. Independent technical review remains pending; no pre-execution impact preview is implemented.

## Decision history

### 2026-11-06 — Product Owner business-policy approval

The Product Owner approved atomic closure of affected active claims during strand/cable replacement or cable retirement, preservation of historical records, and no automatic transfer of claims to successor inventory. The approval also requires pre-execution visibility of affected claims/connections, appropriate lifecycle permissions, historical/audit/outbox integrity, complete rollback, and tenant/concurrency/idempotency verification.

This resolves the business-policy question in the original assumptions 1–3 above. It does not constitute independent technical approval of this ADR or Phase 02 acceptance. The policy decision is recorded in [`ADR-0027-PRODUCT-OWNER-POLICY-DECISION-001.md`](ADR-0027-PRODUCT-OWNER-POLICY-DECISION-001.md) and linked to the Product Owner's [`G2-P02-APPROVAL-RECORD-001.md`](../../phases/phase-02/G2-P02-APPROVAL-RECORD-001.md) and the applicable [`G2-P02-IMPLEMENTATION-AUTHORIZATION-001.md`](../../phases/phase-02/G2-P02-IMPLEMENTATION-AUTHORIZATION-001.md).

The review found a separate interface gap: the lifecycle commands report closed claim IDs only after execution and have no complete service-impact preview or reviewed-set precondition. G2 v0.1 §7.4 also says cable replacement atomically rewires a declared bounded connection set; this requires clarification against the approved no-automatic-transfer policy. The proposed API/UI and route-contract amendment is [`G2-P02-DESIGN-AMENDMENT-PROPOSAL-002-LIFECYCLE-IMPACT-PREVIEW.md`](../../phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-002-LIFECYCLE-IMPACT-PREVIEW.md). Implementation remains paused pending its formal G2 disposition.

## References

- Approved G2 Phase 02 design §§2.1–2.2 and P02-T09.
- `db/migrations/033-phase-02-d05-cable-claim-lifecycle.sql`.
- `apps/api/test/integration/phase02-fiber-inventory.spec.ts` T09 scenario.
- `docs/phases/phase-02/P02-REGRESSION-EVIDENCE-INDEX-001.md`.
- `ADR-0027-PRODUCT-OWNER-POLICY-DECISION-001.md`.
- `docs/phases/phase-02/G2-P02-IMPLEMENTATION-AUTHORIZATION-001.md`.
- `docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-002-LIFECYCLE-IMPACT-PREVIEW.md`.
