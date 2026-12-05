# ADR-0016: D04 Connectivity-Impact Clearance Protocol

**Status:** PROPOSED — PHASE 01 G2 DESIGN; NOT APPROVED

**Date:** 2026-11-01

**Supersedes:** None (implements the ADR-0011/§7.8 coordination requirement)

## 1. Context

ADR-0011 and the Master Architecture require:

- D04 owns physical equipment/port identity and lifecycle.
- D05 owns connectivity claims, occupancy, splitter mappings, and traces.
- Every D04 lifecycle/change capable of invalidating D05 connectivity must pass through the D05 coordinator.
- D04 must not call D05 synchronously, because that would create a dependency cycle.
- D04 fails closed when impact is unknown or classification is incomplete.
- D04 public APIs, administration, imports, scheduled jobs, and bulk operations cannot bypass coordination.

Phase 01 implements D04 before D05. It must not create a public bypass that Phase 02 would have to remove.

## 2. Decision

Adopt a D04-owned connectivity state and database-enforced clearance protocol:

- Each D04 entity that D05 may reference (`site`, `location`, `support_asset`, `equipment`, `physical_port`) carries `connectivity_state`:
  - `UNREFERENCED` — never referenced by D05; default.
  - `REFERENCEABLE` — has been referenced by D05 or has connectivity-relevant history.
- Only a D05 `SECURITY DEFINER` command function owned by the non-login `fm_d05_command_owner` may mark an entity `REFERENCEABLE`, through a private D04 owner contract in the same transaction as the first D05 reference. The state is retained once set.
- A connectivity-impacting transition on a `REFERENCEABLE` entity requires a valid `physical.connectivity_clearance` row matching:
  - tenant;
  - actor authorization proved independently by D02 for the D05 operation and the D04 lifecycle command;
  - authenticated actor principal ID, compared with transaction-local D02 context at consumption;
  - target kind and target ID;
  - operation (`RETIRE`, `REPLACE`, `MOVE`, `REMOVE`, `ATTRIBUTE_CHANGE`);
  - required target row version;
  - coordinator operation ID;
  - canonical hash of the full sorted affected-target/version/operation set;
  - current PostgreSQL transaction ID;
  - unique random clearance ID;
  - bounded TTL (maximum 60 seconds);
  - unexpired `expires_at`;
  - unconsumed state.
- D05 must authorize the actor through the D02 permission contract, allocate a server-side operation ID bound to idempotency, lock and validate the full affected-claim/target set, compute the canonical affected-set hash, and close/remove current D05 claims before invoking the private D04 clearance/transition contracts. D04 independently authorizes and binds the actor through D02; a clearance is not authorization.
- Clearance registration, D05 claim/history changes, D04 transition, D03/D04/D05 critical audit as applicable, and outbox events occur in the same ACID transaction. Clearance cannot be prepared in one transaction and consumed in another.
- D04 locks target and clearance rows, verifies the exact target/tenant/operation/version/operation-ID/transaction-ID/expiry binding, then atomically consumes with a conditional update requiring exactly one affected row. D05 locks multiple targets in deterministic `(target_kind,target_id)` order. Any failure rolls the entire operation back.
- Only the private D04 registration function granted to `fm_d05_command_owner` may register clearance. It is not executable by `fm_api_login`, `fm_d04_runtime`, `fm_d05_runtime`, users, tenant admins, imports, or platform operators.
- Ordinary D04 public lifecycle/install/move/replacement functions accept no clearance ID and fail closed for `REFERENCEABLE` entities. A separate private `coordinatedTransition` D04 function consumes clearance and is executable only by `fm_d05_command_owner` functions.
- The clearance table uses separate nullable target columns with a check that exactly one target is set, plus composite tenant FKs to the target tables. This preserves referential integrity without a polymorphic FK.

Phase 01 implements:

- The state column and default `UNREFERENCED`.
- The clearance table and guard functions.
- Private registration/mark-reference/consume contracts with no runtime grant to a D05 role until Phase 02.
- Negative tests for direct SQL writes, direct clearance issuance, unauthorized D04 contract calls, replay, cross-transaction use, stale versions, expiry, wrong target/operation, and transaction rollback.
- No D05 coordinator, D05 table, D05 endpoint, or public clearance issuance.

## 3. Alternatives considered

### Alternative A: D04 calls D05 to validate impact

- Creates a reverse synchronous dependency and a cycle.
- Rejected.

### Alternative B: Public D04 lifecycle API bypasses coordination until D05 exists

- Becomes an unsafe bypass once D05 data exists; violates ADR-0011.
- Rejected.

### Alternative C: D04 assumes “no connections” until D05

- Unsafe when D05 is introduced; historical references may exist.
- Rejected.

### Alternative D: D04 stores a connectivity reference count only

- A count cannot distinguish current vs historical references, cannot prove operation/version, and can drift.
- Rejected.

### Alternative E: Clearance protocol with signed tokens

- Could support cross-process coordination, but Phase 01 is a modular monolith with a shared ACID transaction.
- A transaction-bound database clearance row with actor authorization, tenant/target/version/operation/operation-ID/expiry/consumption is simpler and enforceable in the approved modular-monolith/shared-transaction architecture.
- Signed tokens remain a future option if deployment topology changes.

## 4. Consequences

Positive:

- Fail-closed behavior from day one.
- No D04→D05 callback or dependency cycle.
- Phase 02 can implement the coordinator without changing D04's public contract.
- Bulk/import/admin paths can be held to the same D04 owner contract.

Negative/risks:

- Phase 01 creates no D05 references; `REFERENCEABLE` cases are fixture-only. Once D05 exists, referenced assets can be retired/replaced by a D05-coordinated transition without deleting their D04 identity or D05 history.
- The clearance table/registration contract is implemented before its only production caller (D05), which adds design/test scope.
- Correctness depends on Phase 02 using only D05 command-owner functions, recording historical claims, and marking references atomically; Phase 02 must include bypass, replay, expiry, and race tests.
- Expiry/consumption semantics require deterministic target-lock ordering and short transaction duration.

## 5. Approval authority and dependencies

- Chief Architect: conformance with ADR-0011 and §7.8.
- Product Owner: approves the G1 phase-sequence amendment; no separate PO decision is required for the technical fail-closed protocol.
- Phase 02: must implement the D05 coordinator, mark-reference/clearance issuance, historical-claim retention, and bypass/replay/expiry/race tests.
- No implementation is authorized by this ADR.

## 6. References

- `docs/architecture/decisions/ADR-0011-active-equipment-ownership.md`
- `docs/architecture/domains/D04-physical-infrastructure.md`
- `docs/architecture/FM-ARCH-004-master-architecture-v1.2.md` §7.8, §8.3
- `docs/phases/phase-01/FiberMap-G2-Phase-01-Physical-Infrastructure-Design-v0.2.md`
