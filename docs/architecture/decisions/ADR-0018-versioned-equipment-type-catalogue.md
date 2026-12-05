# ADR-0018: Immutable Versioned D04 Equipment-Type Catalogue

**Status:** PROPOSED — PHASE 01 G2 DESIGN; NOT APPROVED

**Date:** 2026-11-01

**Supersedes:** Phase 01 v0.1 single immutable seed-table proposal

## 1. Context

D04 equipment types are global reference data, not tenant-owned inventory. A single immutable seed table is insufficient to define how type corrections, capability changes, deprecation, and historical equipment interpretation work. Equipment identity and its original classification must remain stable across catalog releases.

## 2. Decision

Propose three D04-owned structures:

- `physical.equipment_type_version`: immutable rows keyed by `(type_key,type_version)`, containing name, category, capabilities, description, and introduced catalog release.
- `physical.equipment_type_current`: one row per key pointing to the currently assignable version, or marking it non-assignable. Only migration owner may change it.
- `physical.equipment_type_catalog_release`: append-only release metadata with monotonic catalog version, publication time, and canonical SHA-256 digest.

Rules:

- `type_key` is stable and never reused for a different concept.
- A published type version is immutable and never deleted. Corrections/capability changes append a new version.
- Deprecation changes only the current assignability pointer; historical versions remain.
- Equipment pins its exact `(type_key,type_version)` at creation. Both are immutable for that equipment ID. A type change requires replacement with a new equipment ID.
- Equipment creation resolves the current assignable version and inserts the equipment with the pinned pair in one transaction under a shared lock; a concurrent catalog migration cannot change the resolved version.
- Equipment-type access is read-only through D04 owner contracts. No API/runtime/admin/worker role may write catalogue rows or current pointers.
- Catalog changes are source-controlled forward migrations with deterministic seed order and digest. Runtime mutation is prohibited.

## 3. Alternatives considered

### Alternative A: Mutable single type row

- Historical equipment could silently acquire a new meaning when capabilities/name change.
- Rejected.

### Alternative B: Duplicate type text on every equipment row

- No canonical catalogue, difficult validation, and inconsistent categories.
- Rejected.

### Alternative C: Tenant-owned mutable type catalog

- Adds tenant-specific policy and cross-tenant semantics not required for Phase 01.
- Deferred until Product Owner scope or operational evidence requires it.

## 4. Consequences

Positive:

- Historical equipment remains interpretable through exact type version.
- Catalog correction/deprecation does not mutate existing inventory.
- Stable equipment identity and replacement semantics remain explicit.
- Runtime SQL cannot alter catalog authority.

Negative/risks:

- Additional tables and migration checksums.
- Catalog evolution requires a reviewed migration and current-pointer update.
- A future tenant-custom type requirement would need a separate design.

## 5. Approval authority and references

- Chief Architect review is required for D04 reference-data ownership and history semantics.
- Product Owner approval is through Phase 01 G2; no separate business decision is identified.
- No implementation is authorized by this ADR.
- References: Phase 01 design v0.2; ADR-0011; D04 domain specification.
