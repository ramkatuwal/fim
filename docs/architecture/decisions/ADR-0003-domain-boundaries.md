# ADR-0003: Domain Boundaries and D06 Retirement

**Status:** Amended — FM-ARCH-006; further amendment proposed by FM-ARCH-007; final review pending

**Date:** 2026-10-31

**Decision ID:** AR-03

## Context

Earlier architecture work contained an ambiguous split between physical and fiber responsibilities and an active D06 domain. That ambiguity risks duplicate ownership and conflicting data authority.

## Decision

Establish eleven active domains:

- D01 Identity.
- D02 Organizations & Access.
- D03 Geospatial.
- D04 Physical Infrastructure.
- D05 Fiber Plant & Connectivity.
- D07 Planning & Construction.
- D08 Maintenance.
- D09 Interoperability.
- D10 Licensing.
- D11 Audit.
- D12 Platform Administration.

D06 is permanently retired. D05 is the sole owner of Fiber Plant & Connectivity.

## Consequences

- Fiber plant, fiber closures, splitters, fiber-specific equipment, optical ports, and connectivity have one owner.
- Physical infrastructure remains separate from fiber plant.
- D04 owns host physical assets; D05 owns fiber-specific equipment and all optical ports.
- The entity-level boundary is fixed in `docs/architecture/ownership-matrix.md`.
- Legacy D06 references require explicit treatment before implementation.
- Domain ownership changes require Architect AI review and Product Owner approval.
- The domain catalogue and dependency manifest become mandatory reference artifacts.

## Alternatives Considered

- **Retain D06 as an active domain:** Rejected because it duplicates D05 ownership and obscures authoritative data.
- **Merge D04 and D05:** Rejected because physical infrastructure and fiber connectivity have distinct business lifecycles and access patterns.

## Approval

FM-ARCH-006 amended this decision to add the D04/D05 equipment and port ownership matrix. D06 reintroduction would be a material architecture change.

FM-ARCH-007 proposes refining the physical-entity versus connectivity boundary: D04 owns active/passive equipment identity, specifications, lifecycle, installation, and physical ports; D05 owns fiber connection/occupancy claims, splitter mapping, traversal, and trace results using D04 ports. This proposal amends the v1.1 passive-port assignment only if accepted by the required authorities. See [ADR-0011](ADR-0011-active-equipment-ownership.md), the [ownership matrix](../ownership-matrix.md), and [FM-ARCH-007 alternatives assessment](../reviews/FM-ARCH-007-alternatives-assessment.md). No final approval is recorded.
