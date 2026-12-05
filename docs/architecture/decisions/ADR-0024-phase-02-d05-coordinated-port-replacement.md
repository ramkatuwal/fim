# ADR-0024: Coordinate D04 Port Replacement Through D05

**Status:** Implementation decision within authorized Phase 02 scope; independent Architect review pending.

## Context

D04 exposes `physical.coordinated_port_replacement`, but Phase 02 previously had no D05 command/API that closed active claims and splitter assignments, retained the predecessor's D04 snapshots, and invoked that owner contract in one transaction. Calling the D04 public replacement endpoint directly for a referenced port would bypass D05 history coordination.

## Decision

- Add D05 `fiber.replace_port_with_connectivity` and `POST /api/v1/tenants/{tenantId}/fiber/ports/{portId}/replace`.
- For a same-equipment port replacement, the coordinator invokes the existing D05 port-retirement choreography as an internal transaction sub-operation. It closes current connection claims and splitter assignments, emits D05/D11 facts, and stores the post-retirement owner snapshot. The coordinator then registers a second transaction-bound D04 `REPLACE` clearance and calls only D04's `coordinated_port_replacement` contract.
- The predecessor port remains the D05 reference identity and receives a post-`REPLACED` snapshot. The D04 successor gets a new ID and is not automatically wrapped/referenced by D05. Existing claims/mappings are not transferred to it.
- The full command transaction rolls back D05 retirement, both D04 state changes, both snapshot interval changes, D11 audit, outbox and idempotency rows if any step fails. An identical replay returns the stored successor without reapplying transitions.
- The initial D05 request does not accept a different equipment ID for the successor; cross-equipment move/replacement remains governed by the coordinated equipment/installation workflow, not silently combined into a port replacement.

## Consequences and review questions

- Historical predecessor snapshots represent `ACTIVE → RETIRED → REPLACED` half-open states, all committed atomically. Review whether the intermediate retired interval and two D04 audit/outbox events are the desired history semantics.
- Snapshot boundary times are strictly monotonic per predecessor port. When the wall clock has not advanced beyond the preceding `valid_from`, the next boundary is recorded at `prior.valid_from + 1 microsecond`; this preserves non-overlapping half-open intervals and can place the recorded boundary slightly ahead of wall-clock time during rapid successive transitions. The timestamp is an ordering boundary, not a claim of independently measured physical-event time. A trace at the boundary resolves to the new state; a trace immediately before it resolves to the prior state.
- D04 remains sole writer of physical equipment/port rows; D05 owns claim/assignment closure and its snapshot references. D05 calls D04 by owner functions and does not receive D04 table write grants.
- D05 and D04 each retain a transaction-local idempotency record for their internal commands in addition to the public D05 command record. Verify that this composed idempotency shape is acceptable for the shared contract.
- Splitter-equipment replacement is addressed separately by ADR-0025 and migration 031; that command includes the full equipment/port set and does not alter this same-equipment port replacement contract.

## Verification

P02 `ba5ea52113e6` retains T54's connected port replacement, closed claim, distinct successor identity, no automatic D05 successor reference, `ACTIVE/RETIRED/REPLACED` snapshot hashes/half-open intervals, as-of traces, and idempotent replay. Follow-up P02 isolated run `aa91e421836f` (`artifacts/integration-tests/aa91e421836f.log`, SHA-256 `7e0f3e4f344175ffafe4d610be8bbf323c5d83bfbdc60483a1968a6f5db9876e`) adds a gated D04 equipment-row contention test against a competing D05 connection on the occupied predecessor. The waiter chain is captured (gate PID 338 → replacement PID 265 → contender PID 270); replacement commits (`201`) and the contender is rejected stale (`412`). The same run retains exact-microsecond just-before/at lifecycle boundary lookups, half-open interval and hash checks, and rollback evidence. This is one tested pairing; full composed lock proof remains open. Upgrade and independent architectural review remain outstanding.
