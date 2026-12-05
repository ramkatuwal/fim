# D05 — Fiber Plant & Connectivity Domain Specification

**Status:** REVIEW CANDIDATE — FM-ARCH-007; NOT APPROVED
**Parent:** [Master Architecture v1.2](../FM-ARCH-004-master-architecture-v1.2.md)
**Authority:** D05 owns fiber relationships, connection claims, splitter mapping, and physical tracing.

## 1. Purpose and boundary

D05 is the sole authority for fiber topology and operational connectivity. It owns fiber cable/strand records, strand endpoints, splices, patches, terminations, connection claims and history, port occupancy claims, logical splitter mapping groups, branch traversal, end-to-end physical trace results, and connectivity impact analysis.

D04 owns physical equipment and physical port inventory. D05 references D04 identities and contracts; it does not maintain duplicate equipment/port masters or write D04 data. D05 may command a D04 lifecycle transition only through the explicitly approved owner contract and shared transaction.

## 2. Connectivity concepts

- **Physical endpoint:** cable/strand end, splice leg, termination, passive device port, or D04 active/passive equipment port.
- **Connection claim:** tenant-scoped, versioned, temporally effective statement joining compatible physical endpoints. Current claims represent operational physical connectivity; retired claims preserve prior state.
- **Port occupancy:** D05-owned claim that a connection or mapping uses a port. It is not D04's physical port identity or a device configuration value.
- **Splitter mapping group:** logical D05 topology mapping one physical splitter input to one or more distinct physical outputs, with ratio/cardinality and history.
- **Trace:** deterministic traversal of effective physical connection and splitter mapping claims. Trace output is not a feasibility or service-activation result.

### 2.1 Per-cable guard participation for affected-set writers

Any D05 owner-function transaction that can change the active claim set or descendant inventory enumerated by a cable/strand lifecycle impact preview **must participate in the per-cable lifecycle guard protocol**. This includes connection/splice/termination claim creation or removal against strand ends; cable inventory batches; any future operation that adds, removes, replaces, reparents, or otherwise changes descendant tube/strand/end identity; and any future writer that changes target-to-cable relationships or active claim membership used by the affected-set enumeration. For a reparenting or multi-cable operation, acquire guards for every affected old and new parent cable.

Resolve the tenant-scoped parent cable IDs from typed D05 identities, then acquire every applicable guard in sorted `(tenant_id, cable_id)` order with `FOR KEY SHARE` at the start of L1, before D04 L2 locks, endpoint locks, or claim/descendant writes. Revalidate the referenced parent and inventory versions after acquisition. Lifecycle-impact commands acquire the same guards exclusively (`FOR UPDATE`) before reading or locking the affected set, then recompute and compare the complete set under the remaining approved L0–L7 order. New cable identity creates its guard atomically in the same transaction. No new affected-set writer may omit this protocol or rely on endpoint-row locks alone; every addition must be inventoried and covered by concurrency tests proving guard participation and final-state reconciliation. D04-only connections that do not affect a D05 cable/strand impact set do not acquire a cable guard.

The guard is a serialization mutex, not business state. It remains tenant-scoped and private to D05 owner functions; runtime callers receive no direct guard-table DML. The lock protocol and required writer inventory are specified in [Phase 02 G2 Amendment 002 §3.2](../../phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-002-LIFECYCLE-IMPACT-PREVIEW.md) and verified in [the Migration 035 security review](../../phases/phase-02/P02-AMENDMENT-002-MIGRATION-035-SECURITY-REVIEW-001.md).

## 3. D04 port contracts

Before creating or activating a D05 connection to a D04 port, D05 calls `validatePortForConnectivity` under tenant and authorization context. It checks port existence, tenant, equipment ownership, lifecycle, optical eligibility, capability data, expected entity version, and whether the endpoint can participate in the requested connection kind. D05 then enforces its own endpoint uniqueness/capacity, direction, topology, and temporal rules.

A current D05 connection carries a composite-tenant reference to the D04 port with `ON DELETE RESTRICT`; the D04 contract supplies lifecycle and compatibility rules that an FK cannot enforce. D05 never updates D04 status or specs by direct database access. A missing/retired/ineligible port fails closed.

## 4. Trace operation contract

The normative contract is [`../active-device-tracing-contract.md`](../active-device-tracing-contract.md). It allows start/end at either endpoint, including active optical ports, returns ordered physical elements and branches, and explicitly returns incomplete, disconnected, ambiguous, conflict, authorization, or stale-state outcomes.

Each trace is tenant-authorized, read-only, bound to a consistent topology revision/snapshot, and includes trace timestamp, tenant, start/end, claim versions, and completeness status. Reverse tracing returns the physical topological predecessor route, not optical propagation in reverse. Branched splitter results are trees/branch sets, not a fabricated single path; a valid shared splitter input is represented as convergence while retaining distinct output-branch identities.

## 5. Splitter integrity

The normative rules are in [`../splitter-integrity-specification.md`](../splitter-integrity-specification.md). One mapping group has exactly one input and one or more distinct outputs. The input is not duplicated per output row. A physical port can belong to at most one active mapping group across input/output roles, but the one input can fan out to many outputs in its own group. Cascaded splitters use separate groups connected through D05 connection claims.

The D05 write transaction locks ports in deterministic order and verifies active assignment intervals, tenant, D04 lifecycle/capability, and mapping group revision. Historical intervals use half-open ranges and may not overlap per physical port. Trace traversal consumes effective assignments and returns each output branch.

## 6. Equipment lifecycle and impact analysis

D05 answers whether a physical port or other D05-referenceable D04 entity has live claims/mappings and returns affected trace branches. D04 does not synchronously call D05. Any D04 lifecycle transition capable of invalidating a D05 connection or endpoint interpretation is exclusively initiated through an authorized D05 operation, whether or not an active claim is known. D05 validates and updates all affected claims, invokes the D04 lifecycle contract with transaction-scoped impact clearance and expected versions, writes D11 audit, and commits as one shared ACID unit. D04 public APIs, administrative tools, imports, scheduled jobs, and bulk operations cannot bypass this coordinator or invoke an alternate D04 write path. Failure rolls back D04 state, D05 claims, and critical audit together. Equipment and port IDs are retired, not reused or hard-deleted.

## 7. D07, D08, D09 interactions

- D07 stores proposed equipment/port, connection, and splitter changes as plan/as-built intent with immutable snapshots. D07 applies through D05; D05 coordinates any D04-owned lifecycle/inventory action via D04 contracts. D07 plant-change event handling verifies attempts and never re-applies mutations.
- D08 requests D05 impact analysis and authorized connection changes; it owns work history, not topology.
- D09 imports/exports through D04 and D05 contracts with stable identifiers, job/message idempotency, and deterministic conflict reports. No direct table writes.
- D11 critical audit is same-transaction and fail-closed for topology, port connection, mapping, and lifecycle-affecting operations.

## 8. Security, tenant isolation, and history

Every endpoint and edge is tenant-scoped. Cross-tenant joins are rejected by composite tenant constraints and contract authorization. Trace APIs require D02 authorization for the requested tenant and resource scope; identifiers do not grant access. Deny by default for absent/mismatched tenant context.

Current and historical claims are distinct. Changes close prior intervals and create new versioned claims; no silent overwrite. D07/D08 retain immutable references/snapshots. D11 records immutable actor/tenant references with no FKs. Current endpoint FK restrictions preserve referential integrity without cascades.

## 9. Explicit non-goals and G2 obligations

Physical connectivity does not prove light level, optical power budget, wavelength compatibility, link availability, device configuration, provisioning, traffic forwarding, subscriber activation, or service assurance. Known physical attributes may be compared and flagged as compatible/incompatible/unknown; complete optical engineering simulation is not required. D05 does not manage active device configuration or telemetry.

G2 must specify final schema, exact tracing API/pagination and limits, graph cycle/corruption behavior, topology snapshot consistency, lock strategy, event versions, retention, and v1.1-to-v1.2 data migration. This document authorizes no implementation.
