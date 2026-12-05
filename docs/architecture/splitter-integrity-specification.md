# Splitter Mapping Integrity Specification

**Status:** REVIEW CANDIDATE — FM-ARCH-007; NOT APPROVED
**Owner:** D05 Fiber Plant & Connectivity; physical splitter and physical ports are D04 inventory.

## 1. Model and ownership

- D04 owns physical splitter equipment, physical port identity/specifications, installation, and lifecycle.
- D05 owns `mapping_group` identity/version/lifecycle, one input membership, output memberships/positions, optical branch semantics, assignment history, and traversal.
- The D04 equipment catalogue/instance may provide rated splitter ratio and capacity as physical product characteristics; D05 may snapshot the declared ratio on a mapping version and validate output cardinality against the declared capacity when known.
- D05 connection claims separately represent physical links to/from those ports. Mapping assignment is not itself a cable/strand connection and must not be confused with port occupancy from physical connections.
- A group is tenant-scoped and bound to one physical splitter equipment identity and mapping version. Each mapping version has exactly one input port and at least one output port; positions are unique within that version.

## 2. Assignment cardinality and exclusivity

For any instant, a physical port may belong to at most one active splitter mapping group across all groups and across input/output roles. Within its one group, the input is one membership and may fan out to many distinct output memberships; do **not** impose uniqueness on input membership per output row because input is stored once at group level. A physical port cannot be both input and output of the same group. Output ports are distinct within the group.

Assignment is interval-based with half-open `[valid_from, valid_to)` intervals. For the same tenant and physical port, assignments to distinct groups or conflicting roles may not overlap. Reassignment closes the prior interval and opens the new interval in one transaction; gaps are allowed and indicate no assignment. A historical mapping version remains immutable after supersession.

## 3. Cascaded splitters

Cascaded splitters are allowed if each physical splitter has its own mapping group. A D05 physical connection may connect an upstream group's output port to a downstream group's input port. The same port still cannot be assigned to two groups; cascade uses distinct upstream output and downstream input ports connected by an explicit D05 edge. Trace traversal emits branches at each group and continues through downstream groups without collapsing the group identities.

## 4. Database-level integrity (schema-independent requirements)

G2 schema design must provide:

1. Tenant-scoped keys for groups, physical equipment/ports, membership, and claims.
2. One input membership per mapping version (unique `(tenant_id, mapping_version_id, role='INPUT'`) or normalized input FK on group/version).
3. One or more outputs; unique output position per `(tenant_id, mapping_version_id, position)`.
4. Distinct output physical ports within a version.
5. Composite-tenant references from current memberships/claims to D04 physical ports; `RESTRICT`, no cascade.
6. A database-enforced no-overlap rule for active/history port assignments across groups and roles (e.g. GiST exclusion on `(tenant_id, physical_port_id, validity_range)` for conflicting assignments, or normalized assignment table with equivalent exclusion).
7. Consistency that all group ports belong to the group tenant and the bound physical splitter equipment where applicable.
8. No FK or uniqueness design that prevents a single input port from serving many outputs **within its own group**.
9. For a given instant, a physical port has at most one active physical connection mate. Splitter mapping membership is a separate role and may coexist with that one physical connection; fan-out is represented by the mapping group, not by duplicating a physical connection endpoint.

Exact table layout/index strategy is an implementation-time design under G2; this specification states invariants, not final DDL.

## 5. Domain-level integrity and concurrency

Before mutation D05 validates D02 authorization, D04 port existence/tenant/lifecycle/capability and equipment ownership, current D05 connections/claims, mapping version, and caller's expected revisions. The operation locks group and all affected physical ports in deterministic `(tenant_id, port_id)` order, then rechecks exclusions under transaction isolation/constraints. Competing assignments serialize or one fails with a clear conflict; no last-write-wins.

Create/update/retire mapping and corresponding connection changes are atomic with D05 history and D11 critical audit. A failed audit, FK, exclusion, version, or port-lifecycle check rolls back all changes. Idempotency keys and D05 aggregate/mapping revisions prevent duplicate delivery. No external I/O occurs in the transaction.

## 6. Tenant isolation, retirement, and replacement

Every mapping, assignment, port, group, and connection carries matching tenant context. Cross-tenant physical IDs are rejected both by D04 contracts and composite constraints. Any D04 equipment/port lifecycle transition capable of invalidating splitter mapping or connected topology is initiated through D05, even with no known active assignment; D05 checks and transitions claims, then invokes the D04 lifecycle change in one owner-contract transaction. Public D04 APIs, imports, administration, and bulk operations cannot bypass this coordinator. Retired assignment intervals and mapping versions remain queryable; hard deletion/cascades are prohibited. Replacement creates new D04 identities and new D05 assignments, preserving prior history.

## 7. Valid and invalid examples

### Valid: one input, four outputs in one group

`G1: INPUT=P_IN; OUTPUTS={P_OUT_1, P_OUT_2, P_OUT_3, P_OUT_4}`. `P_IN` occurs once as the group input and fans to each output. This is a valid 1:4 splitter mapping.

### Valid: cascade

`G1: INPUT=P_A_IN; OUTPUT=P_A_OUT_1...P_A_OUT_8`; physical edge connects `P_A_OUT_3` to `P_B_IN`; `G2: INPUT=P_B_IN; OUTPUT=P_B_OUT_1...P_B_OUT_4`. This is valid if assignments are non-overlapping and all ports/equipment are eligible.

### Invalid: same port assigned to two active groups

`G1 OUTPUT=P_X` and `G2 INPUT=P_X` with overlapping active intervals. Reject via exclusion constraint and D05 domain validation.

### Invalid: repeated port as different output positions in one group

`G1 OUTPUT position 1=P_X; position 2=P_X`. Reject via per-version output-port uniqueness.

### Invalid: duplicate input row per output

Persisting `P_IN` on every output row is not the normalized model and can create false uniqueness conflicts. Store input once on group/version and output rows separately.

### Invalid: cross-tenant membership or retired port

A group for tenant A referencing tenant B's port, or a port retired while assigned/connected, fails contract and composite integrity checks.

## 8. Trace interpretation

Physical port assignment determines splitter role within a D05 mapping version. Physical branch traversal combines that mapping with D05 connection claims and returns one branch per output. Mapping integrity does not demonstrate wavelength compatibility, splitter optical loss, signal quality, device configuration, or active service. Such feasibility is `unknown` unless separately assessed from validated inputs under future approved scope.

Reverse traversal from an output to its mapped input reports the inverse physical-topology relationship only; it is not a statement that optical energy propagates backward through the splitter. When several valid outputs in the same mapping version are traced in reverse, their routes may converge on the one group input. D05 returns that as a valid convergence node, preserves each output membership's stable branch identity, and does not mark it ambiguous or conflicting. Ambiguity requires multiple distinct routes not explained by the same valid group; conflicting claims or duplicate active group assignments remain `CONFLICT`.

Traversal ordering is deterministic for a topology snapshot: output position, then stable membership/endpoint identifiers. Branch IDs remain bound to mapping version and output membership so a converged trace does not erase which output branch was followed.

Known splitter ratio/output count and wavelength/interface characteristics may be introduced as versioned, provenance-bearing inputs and surfaced in trace/assessment results as `compatible`, `incompatible`, or `unknown`. The initial architecture requires topology/cardinality integrity, not optical budget simulation. Optical loss calculations require a later approved model with validated device, wavelength, fiber, distance, connector, and measurement inputs.
