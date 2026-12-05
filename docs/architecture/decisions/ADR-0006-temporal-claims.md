# ADR-0006: Current and Historical Claims with Plan-Version Future Intent

**Status:** Accepted in review — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-06

## Context

Fiber connectivity changes over time. A plan may describe a future state that is not operational yet. Treating planned connectivity as current truth would corrupt operational records and history.

## Decision

Separate:

- Current operational claims.
- Historical operational claims.
- Future intent stored in D07 plan versions.

Current-state uniqueness is enforced with partial unique indexes scoped by tenant and claim type. Historical validity is protected with temporal constraints where required, including exclusion constraints where appropriate.

## Consequences

- Planned changes do not become current connectivity before application and acceptance.
- Current and historical queries have explicit semantics.
- Temporal schema design must be validated under concurrency.
- Constraint predicates and range types require phase-level implementation design.
- Historical data must not be silently overwritten.

## Alternatives Considered

- **Single mutable current-state record:** Rejected because it loses history and cannot represent effective intervals.
- **Planned state stored as current claims:** Rejected because it conflates intent with operational truth.

## Approval

FM-ARCH-006 accepted this decision in review. Exact temporal schema requires G2 design.
