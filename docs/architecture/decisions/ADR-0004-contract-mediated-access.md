# ADR-0004: Contract-Mediated Access and Narrow FK Allowlist

**Status:** Amended — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-04

## Context

A modular monolith can degrade into a shared database with hidden coupling if domains read and write each other's tables freely. FiberMap also needs database-enforced referential integrity for a small number of stable relationships.

## Decision

Use contract-mediated access for cross-domain writes and a narrow, explicit cross-domain foreign-key allowlist for stable references.

The allowlist is defined in `docs/architecture/cross-domain-fks.yaml` and includes:

- Tenant scope references.
- D02 principal references.
- D03 geospatial references for current D04/D05 records.
- D04 physical infrastructure references from current D05 plant records.
- D12 administrative tenant references.

D10 Licensing uses an opaque tenant reference and must not have a foreign key to D02. D11 Audit uses opaque immutable TENANT/PLATFORM scope and actor references and must not have a foreign key to D01, D02, or any business domain.

D07 and D08 do not hold foreign keys to D03, D04, or D05 historical business targets. They store immutable references and validated snapshots under `docs/architecture/cross-domain-fks.yaml`.

## Consequences

- Cross-domain mutations remain with the owning domain.
- Tenant integrity can be enforced by composite database constraints.
- New cross-domain FKs require review and allowlist updates.
- Reporting convenience is not a valid reason for a cross-domain FK.
- Cross-domain CASCADE behavior is prohibited.

## Alternatives Considered

- **No cross-domain FKs:** Rejected because it would weaken integrity for stable business references.
- **Unrestricted FKs:** Rejected because it creates hidden coupling and conflicting ownership.
- **D10 tenant FK:** Rejected because licensing must remain independent of operational tenant lifecycle.

## Approval

FM-ARCH-006 amended this decision. The FK allowlist is not approved schema; final architecture review and G2 schema design remain required.
