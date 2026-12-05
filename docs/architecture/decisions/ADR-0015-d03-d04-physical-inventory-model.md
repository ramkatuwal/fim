# ADR-0015: D03/D04 Physical Inventory Model and Stable Identity

**Status:** PROPOSED — PHASE 01 G2 DESIGN; NOT APPROVED

**Date:** 2026-11-01

**Supersedes:** None (phase-level model decision within ADR-0011)

## 1. Context

ADR-0011 establishes that D04 owns physical equipment and port identity, while D05 owns fiber connectivity and mappings. The Master Architecture leaves detailed D03 place and D04 schema choices to G2 design. Phase 00 contains no D03/D04 tables.

Phase 01 needs a model that:

- Supports addressable places and operational sites.
- Supports facility hierarchies and support assets.
- Supports standalone and modular equipment.
- Preserves stable equipment/port identity across retirement and replacement.
- Keeps D04 independent of D05.
- Is implementable with PostgreSQL/PostGIS, RLS, composite tenant keys, and forward-only migrations.

## 2. Decision

Adopt the following model:

- D03 `geospatial.place`: tenant-owned address/reference entity with kind, optional address, optional centroid/boundary, optional parent place, lifecycle.
- D04 `physical.site`: operational site, optional D03 place reference, optional site boundary, lifecycle.
- D04 `physical.location`: site-scoped adjacency hierarchy for buildings/floors/rooms/zones/racks/cabinets/enclosures, bounded to depth 12.
- D04 `physical.support_asset`: site-scoped support asset for ducts/poles/trenches/conduits, optional geometry, bounded hierarchy.
- D04 immutable, versioned global equipment-type catalogue as specified by ADR-0018.
- D04 `physical.equipment`: stable identity, type, free-text manufacturer/model, asset/serial attributes, optional parent equipment, lifecycle, connectivity state.
- D04 `physical.equipment_installation`: temporal installation history with one current installation per equipment.
- D04 `physical.physical_port`: stable identity, port key/label, type, connector, direction, known optical attributes, lifecycle, connectivity state.
- D04 replacement tables and connectivity clearance table.

Identity rules:

- UUIDv4 server-generated IDs.
- Old equipment/port IDs are never reused or repurposed.
- Asset tags/serials are attributes, not identity.
- Replacement creates a new ID and an immutable predecessor/successor relation.
- No hard deletes; retirement/replacement states preserve history.

Geometry rules:

- D03 owns place reference geometry.
- D04 owns site/location/support-asset geometry required by its records.
- D05 will own fiber geometry.
- D03 is not a universal geometry owner.

Manufacturer/model rules:

- Phase 01 uses free-text manufacturer/model plus typed specifications.
- A normalized mutable catalogue is deferred; a future catalogue may add optional references without changing equipment identity.

## 3. Alternatives considered

### Alternative A: Normalized global manufacturer/model catalogue in Phase 01

- Adds global mutable reference data, provenance, tenant customization, and governance.
- Not required for stable inventory identity.
- Deferred.

### Alternative B: Store equipment/ports as JSON documents

- Weak integrity for tenant scope, parent relationships, unique ports, installation history, and replacement.
- Rejected.

### Alternative C: D05 duplicates physical port rows for connectivity

- Violates single-authoritative-owner and ADR-0011.
- Rejected.

### Alternative D: Hard delete retired equipment/ports

- Breaks historical references and identifier stability.
- Rejected.

## 4. Consequences

Positive:

- Clear physical identity and history.
- Composite tenant integrity and RLS are straightforward.
- D05 can reference stable IDs and validate eligibility through contracts.
- Optional geometry supports offline/manual inventory without external GIS.

Negative/risks:

- More tables and constraints than a minimal site/equipment list.
- Location/support hierarchy requires cycle/depth enforcement.
- Free-text manufacturer/model may produce inconsistent labels until a catalogue exists.
- Legacy v1.1 D05 passive equipment/port data is not converted; a separate assessment is required.

## 5. Approval authority and dependencies

- Chief Architect: model/ownership conformance.
- Product Owner: approves the complete Phase 01 G2 scope; no separate business decision is identified for catalogue/geometry implementation details.
- ADR-0011 remains proposed; this ADR cannot be cited as approved authority until the architecture and Phase 01 G2 are approved.
- No implementation is authorized by this ADR.

## 6. References

- `docs/architecture/ownership-matrix.md`
- `docs/architecture/domains/D04-physical-infrastructure.md`
- `docs/architecture/cross-domain-fks.yaml`
- `docs/phases/phase-01/FiberMap-G2-Phase-01-Physical-Infrastructure-Design-v0.2.md`
