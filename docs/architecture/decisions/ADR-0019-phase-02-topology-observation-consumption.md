# ADR-0019: Phase 02 Topology Observation Consumption

**Status:** IMPLEMENTATION DECISION — Phase 02 authorized scope; independent Architect review pending

**Date:** 2026-11-02

**Supersedes:** None

## 1. Context

The accepted Phase 02 technical clarification defines `If-Topology-Match` as a signed, tenant-scoped consistency precondition derived from a complete current-state trace. It is not authorization. Mutation validation already serializes access to the persisted observation and checks its observed endpoint set and complete revision vector. A persisted precondition that remains reusable after a successful mutation unnecessarily permits replay attempts and obscures its single-command purpose.

## 2. Decision

- Persist `consumed_at` on each trace observation.
- During mutation validation, lock the observation row, reject it if already consumed, validate the declared trace anchors, lock/recheck the complete observed revision vector, and conditionally set `consumed_at` in the same command transaction.
- A successful command commits consumption with the D04/D05 mutation, critical audit, outbox, and idempotency result. Concurrent attempts serialize on the observation row; at most one successful command may consume it.
- Any validation, D04, D11, outbox, or other transaction failure rolls back consumption with all other command writes. The original token may be retried after a failed/rolled-back attempt while it remains unexpired and current.
- Reuse after a committed command fails closed as an unavailable observation. Independently issued observations remain subject to full shard-staleness checks.

## 3. Alternatives considered

### Keep observations reusable until expiry

Rejected: successful use leaves a replayable precondition and requires every retry path to infer replay semantics from subsequent topology changes.

### Consume outside the business transaction

Rejected: consuming before command commit can strand a valid client token after audit/outbox failure; consuming after commit introduces a race and split state.

## 4. Consequences

- Token use is single-success and remains atomic with business state.
- Failed commands do not consume the token, preserving safe retry behavior.
- An already-consumed token is concealed as unavailable; stale unconsumed observations retain the stable stale-topology response.
- The transient observation row gains one nullable timestamp; cleanup remains limited to expired observation data and never affects operational history.

## 5. Authority and dependencies

- Implemented within the authorized Phase 02 topology-observation clarification and requested M3 integrity closure.
- No change to D04/D05 ownership, authorization policy, business rules, or public command authority.
- Independent Architect review and Phase 02 G3 acceptance remain pending.

## 6. References

- `docs/phases/phase-02/G2-P02-TECHNICAL-CLARIFICATION-ADDENDUM-001-v0.2.md` §§2–3
- `docs/phases/phase-02/G2-P02-TEST-MAPPING-ADDENDUM-001.md` P02-T41–T47, T63
- Migration `db/migrations/027-phase-02-d05-connectivity.sql`
