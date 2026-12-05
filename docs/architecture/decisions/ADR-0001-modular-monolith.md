# ADR-0001: Modular Monolith with Explicit Domain Modules

**Status:** Accepted in review — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-01

## Context

FiberMap requires transactional consistency across fiber plant, planning, as-built application, maintenance, and audit. The initial product is not yet operating at a scale that justifies distributed service operations.

## Decision

Use a modular monolith with explicit domain modules and contract boundaries. Each domain owns its data and exposes contracts; cross-domain writes are mediated rather than performed through direct table access.

## Consequences

- Shared ACID transactions remain possible where the business rule requires them.
- Operational complexity is lower than a distributed system.
- Domain boundaries must be actively enforced through code structure, dependency checks, and review.
- Service extraction remains possible later if measured scale or isolation requirements justify it.
- Hidden coupling is a material risk and requires dependency-manifest enforcement.

## Alternatives Considered

- **Microservices from the start:** Rejected due to distributed transaction complexity, operational overhead, and insufficient scale evidence.
- **Single unstructured application:** Rejected because it would erode domain ownership and make future extraction unsafe.

## Approval

FM-ARCH-006 accepted this decision in review. Final package review and G2 approval remain required before implementation.
