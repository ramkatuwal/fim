# ADR-0014: Phase 01 Scope — D03 Geospatial and D04 Physical Inventory

**Status:** PROPOSED — PHASE 01 G2 DESIGN; NOT APPROVED

**Date:** 2026-11-01

**Supersedes:** None (new phase-sequencing decision)

## 1. Context

The Master Architecture defines D03 Geospatial, D04 Physical Infrastructure, and D05 Fiber Plant & Connectivity. D04 depends on D02, D03, and D11. D05 depends on D02, D03, D04, and D11. The synchronous dependency graph must remain acyclic.

The authoritative G1 roadmap artifact is absent. The project conversation confirms G1 approval, but phase placement and sequence are unverified. A proposed Phase 01 sequence is required so the design can be reviewed without inventing roadmap content.

Phase 00 delivered the D01/D02/D11/D12 foundation. No D03/D04 business tables or workflows exist.

## 2. Decision

Propose that Phase 01 implement:

- D03 geospatial reference: places, addresses, optional centroid/boundary, place hierarchy, spatial validation.
- D04 physical inventory: sites, location hierarchy, support assets, equipment types, equipment, physical ports, installation history, lifecycle, replacement.
- The D04 side of the D04/D05 boundary: stable equipment/port identity, validation contracts, connectivity state, and a reserved clearance protocol for future D05 coordination.

Defer to a later phase:

- D05 fiber cables, strands, connections, occupancy, splitter mapping, and traces.
- D07 planning/as-built, D08 maintenance, D09 interoperability.

This is a dependency-ordered technical proposal, not an approved roadmap placement.

## 3. Alternatives considered

### Alternative A: D03 + D04 in Phase 01; D05 next (recommended)

- Preserves the acyclic D03 → D04 → D05 sequence.
- Delivers usable physical inventory before connectivity.
- Avoids D05 placeholder tables or a D04 dependency inversion.
- Requires accepting a Phase 01 limitation: D05 coordination is not implemented, so `REFERENCEABLE` D04 lifecycle transitions fail closed.

### Alternative B: D03 only

- Smaller phase, but delivers no physical inventory and delays the D04 foundation D05 needs.
- Does not exercise the D04/D05 boundary.

### Alternative C: D03 + D04 + D05

- Delivers end-to-end fiber inventory, but materially expands scope and requires the complete connectivity, splitter, trace, and as-built-adjacent design.
- Higher risk of an incomplete or security-sensitive phase.

### Alternative D: D04 before D03

- Creates a dependency inversion: D04's approved place reference requires D03.
- Rejected.

## 4. Consequences

Positive:

- D03 provides a stable reference for D04.
- D04 provides stable equipment/port IDs and contracts for D05.
- No new domain, no D06 reactivation, no cross-domain write authority.
- Phase 01 can prove tenant-isolated, audited physical inventory.

Negative/risks:

- Phase 01 has no fiber connectivity.
- `REFERENCEABLE` D04 transitions are denied until Phase 02; this must be accepted by the Product Owner.
- Phase placement remains unverified until the G1 roadmap artifact is supplied.
- Support assets are included at registration level; fiber placement against them is Phase 02.

## 5. Approval authority and dependencies

- Chief Architect: architecture/sequence conformance.
- Product Owner: G2 scope approval and acceptance of the Phase 01 limitation.
- G1 roadmap artifact: required for verified placement; absence must remain recorded.
- No implementation is authorized by this ADR.

## 6. References

- `docs/architecture/FM-ARCH-004-master-architecture-v1.2.md`
- `docs/architecture/domain-catalog.md`
- `docs/architecture/dependency-manifest.yaml`
- `docs/architecture/decisions/ADR-0011-active-equipment-ownership.md`
- `docs/phases/phase-01/FiberMap-G2-Phase-01-Physical-Infrastructure-Design-v0.2.md`
