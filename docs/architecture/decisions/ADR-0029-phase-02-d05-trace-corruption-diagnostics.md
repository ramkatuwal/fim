# ADR-0029: Surface Cyclic and Duplicate-Occupancy Trace Corruption

**Status:** Implementation decision within authorized Phase 02 trace requirements; independent Chief Architect review pending.
**Date:** 2026-11-06

## Context

The P02 traversal contract requires a deterministic `CONFLICT` result for malformed cycles and overlapping/duplicate current connection occupancy, while valid splitter fan-out and reverse convergence must remain valid. The initial 027 trace function did not reliably distinguish a graph revisit caused by a physical cycle from a legal repeated splitter input and did not explicitly count duplicate effective claims at each expanded endpoint.

## Decision implemented in migration 027

- While expanding a frontier endpoint, count distinct effective `connection_claim` rows whose endpoint occupancy interval contains `asOf`. More than one effective connection claim at an endpoint sets a duplicate-occupancy integrity conflict.
- During traversal, a repeated endpoint reached through a non-splitter edge (or a self-loop) marks a cyclic/competing physical graph. A repeated endpoint reached through a splitter mapping edge remains allowed to represent valid splitter convergence.
- Return `CONFLICT` with stable `DUPLICATE_CONNECTION_OCCUPANCY` or `CYCLE_CONFLICT` findings; never label that trace `COMPLETE` or issue a write-capable observation token.
- `findings` is a list-shaped API field but currently reports a **single primary finding**, not an exhaustive list. The function applies deterministic precedence: D04 snapshot integrity conflict, duplicate connection occupancy, missing historical D04 snapshot, cycle conflict, edge/node/depth truncation, then disconnected status. Simultaneous lower-priority conditions are not promised to appear in the same response. Clients and operators must treat `CONFLICT` as the authoritative status and must not infer that unreported corruption is absent.
- The normal database exclusion/unique constraints remain authoritative and prevent such state in operational writes. The T29 test injects malformed rows only in a transaction on its named disposable integration database, then rolls back both the fixture and temporary constraint change.

## Consequences and review questions

- Trace reads now diagnose corruption that may exist due to privileged/manual damage or legacy data, even though normal D05 commands cannot produce it.
- A legal splitter reverse convergence remains distinct from cyclic claim connectivity. Verify that global visited-vertex detection cannot misclassify a valid splitter convergence as a cycle and that all non-splitter revisits are invalid under the approved graph model.
- The additional effective-claim count is bounded to the current BFS frontier and uses tenant/effective-time filters; query-plan costs remain part of T39.

## Verification

P02 `ba5ea52113e6` verifies a two-strand cycle returns `CONFLICT/CYCLE_CONFLICT`, injected overlapping active occupancy returns `CONFLICT/DUPLICATE_CONNECTION_OCCUPANCY`, and valid T18/T28 splitter fan-out/convergence still pass. Follow-up P02 isolated run `9a21a37fc805` retains the cycle, adds duplicate occupancy to that visited endpoint, and confirms deterministic primary `DUPLICATE_CONNECTION_OCCUPANCY` with `CONFLICT` status. Independent snapshot-integrity corruption still returns `D04_SNAPSHOT_INTEGRITY_CONFLICT` (T51). The trace service issues topology tokens only for `status='COMPLETE'`. These tests cover priority and distinct integrity diagnostic classes, not an exhaustive multi-finding list. Independent review is pending.
