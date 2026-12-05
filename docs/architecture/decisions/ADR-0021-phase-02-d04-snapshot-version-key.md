# ADR-0021: Phase 02 D04 Snapshot Identity Includes Both Owner Versions

**Status:** Implementation decision within authorized Phase 02 scope; submitted for independent Chief Architect review, outcome pending

## Context

The D05 temporal snapshot payload records both the authoritative D04 physical-port row version and its owning equipment row version. The initial `d04_reference_snapshot` uniqueness key was `(tenant_id, physical_port_id, d04_port_row_version)`. An equipment lifecycle transition can change the D04 equipment row version without changing the port row version, so this key prevents retaining the post-transition snapshot required for historical traces.

## Decision

The uniqueness key is `(tenant_id, physical_port_id, d04_port_row_version, d04_equipment_row_version)`. Temporal non-overlap remains enforced independently by the existing GiST exclusion constraint over port identity and the half-open validity range.

## Rationale and impact

- A snapshot denotes a pair of owner versions, not only a port version.
- Equipment-only transitions can now append a new immutable D04 snapshot without reusing or changing the physical-port row version.
- Tenant identity remains part of the unique key; no cross-tenant lookup or ownership behavior changes.
- Snapshot hashes, RLS/FORCE RLS, `RESTRICT` foreign keys, half-open intervals, and D04/D05 write ownership remain unchanged.
- No existing deployed migration is edited in place; migration 027 is still uncommitted WIP.

## Alternatives and risk

- Increment every child D04 port row version on an equipment-only change: rejected because D04 would need to manufacture port edits for unchanged port records and alter owner behavior.
- Add a separate equipment-snapshot relation and redesign historical trace resolution: rejected as a broader schema change when the existing row already captures both IDs/versions.
- P02 `ba5ea52113e6` applies migrations through 034 and passes PITR/as-of, replacement and lifecycle snapshot assertions; detailed run checksum is in the regression evidence index.
- Residual risk: independent Architect review must confirm that the composite version identity and temporal exclusion model meet the approved historical-resolution contract before milestone acceptance.

## References

- FM-G2-P02-DESIGN v0.1 §§3.1, 5.2, and P02-AC-06/12.
- G2 P02 clarification addendum CL-03 and P02-T53–T56.
- `db/migrations/027-phase-02-d05-connectivity.sql`.
- Independent review request and evidence: [`ADR-0021-CHIEF-ARCHITECT-REVIEW-REQUEST-001.md`](ADR-0021-CHIEF-ARCHITECT-REVIEW-REQUEST-001.md).
