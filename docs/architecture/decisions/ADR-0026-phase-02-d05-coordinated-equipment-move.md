# ADR-0026: Coordinate Splitter Equipment Moves Through D05

**Status:** Implementation decision within authorized Phase 02 scope; independent Architect review pending.

## Context

D04 owns equipment location and installation. D05 owns active connection claims, splitter mappings and historical trace references. A D04 installation move on a referenced splitter must not leave active connectivity claims presented as current at the prior location, and its owner-version change must be reflected in D05's historical snapshots and current mapping guard.

## Decision

- Add D05 `fiber.move_splitter_equipment_with_connectivity` and `POST /api/v1/tenants/{tenantId}/fiber/splitter-equipment/{equipmentId}/move`.
- Lock the existing splitter mapping roots, D04 equipment/port set, complete impacted claim/assignment endpoints, sorted topology shards and D04 snapshots; revalidate the affected set before mutation.
- Close active connection claims at the move boundary and bump endpoint revisions. Preserve splitter assignments because the stable D04 port IDs and the input/output mapping do not change; update the group's guarded D04 equipment row-version after D04 moves it.
- Register and consume D04's transaction-bound `MOVE` clearance through `physical.coordinated_equipment_installation`. Capture checked pre/post D04 snapshots, append D04/D05 audit and outbox facts, and complete idempotency in the same transaction. Any D04/D05/audit/outbox failure rolls back the complete operation.
- A same-key replay returns the current equipment and retained groups without repeating effects. D04 port IDs/lifecycle remain unchanged; no D05 claims or mappings are silently transferred to another asset.

## Consequences and review questions

- Historical as-of queries before the move retain their D04 installation snapshot and active claim. From the move boundary onward, claims are closed and traces stop; the retained splitter map remains an explicit mapping over the same stable port identities.
- The post-move snapshot boundary is strictly monotonic for each affected port: if wall-clock time is not later than the latest existing snapshot boundary, the implementation records the next boundary one microsecond after that boundary. In a rapid sequence this can be slightly ahead of wall-clock time. It defines deterministic half-open history ordering and is not a separately measured physical-event timestamp; `asOf` immediately before/at/after the recorded boundary must resolve to the old/new state consistently.
- Rebase the map group's equipment row-version to the new D04 row-version, without creating a new splitter map version. Review whether this stable-identity interpretation exactly matches the approved G2 meaning of moving a splitter and whether map-version history should instead include a move boundary.
- Review global lock ordering against ADR-0020/T51, affected-set completeness, clearance hash contents, snapshot timestamp semantics and event ordering. The D05 runtime receives no D04 table privilege or direct owner-function execute grant.
- This endpoint handles installed splitter relocation only. Generic equipment move/removal and non-splitter rules remain in their existing D04 contract and are not widened by this decision.

## Verification

P02 `ba5ea52113e6` retains a live claim/map move, injected D04 installation failure and exact rollback across D04/D05/history/clearance/audit/outbox/idempotency/revisions, same-key retry, `splitter.mapping.changed.v1`, snapshot interval/hash, historical trace and idempotent replay. Follow-up P02 isolated run `9a21a37fc805` adds a second move and verifies stable port identity/port version, changed equipment version, valid snapshot hash, strictly ordered boundaries, contiguous intervals, and exact just-before/at location resolution. A gated move-versus-connection race records both waiters and serializes to move `200`, connection `201`; the created claim is then closed normally by D05. Both focused cases passed. Upgrade and independent architectural review remain outstanding; T39 scale remains blocked/not run.
