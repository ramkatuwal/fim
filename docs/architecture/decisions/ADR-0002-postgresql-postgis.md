# ADR-0002: PostgreSQL/PostGIS as System of Record

**Status:** Accepted in review — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-02

## Context

FiberMap needs relational integrity, temporal constraints, transactional workflows, spatial data, and a mature operational model.

## Decision

Use PostgreSQL with PostGIS as the primary system of record for operational data, spatial data, and transactional domain workflows.

## Consequences

- Relational, spatial, and temporal constraints can enforce business invariants.
- One transactional system of record supports shared ACID units of work.
- PostGIS extension availability, licensing, packaging, and upgrade support require verification.
- Very large spatial or audit workloads may require partitioning, read models, or archival policy.
- Database migration discipline is mandatory.

## Alternatives Considered

- **Document database:** Rejected because relational and temporal integrity are central to fiber connectivity.
- **Separate spatial database:** Rejected for the initial architecture because it adds consistency and operational complexity without validated scale need.

## Approval

FM-ARCH-006 accepted this decision in review. PostGIS licensing review remains open (BLK-06), and final package review and G2 approval remain required.
