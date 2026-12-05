# ADR-0007: Scope Revisions Plus Per-Entity Versions

**Status:** Accepted in review — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-07

## Context

Planning and as-built workflows can span many entities. A tenant-wide revision would create unnecessary contention. A purely per-row version model may fail to detect conflicts in coordinated scopes.

## Decision

Use:

- A scope revision for coordinated changes within a planning or operational scope.
- Per-entity versions for independent entity updates.
- Deterministic lock ordering.
- Explicit conflict responses.

A tenant-wide revision is not used as a global conflict gate.

## Consequences

- Independent updates can proceed without tenant-wide serialization.
- Coordinated scope changes can detect stale plans.
- Conflict handling must be designed in APIs and user workflows.
- Bulk apply must validate all relevant revisions before commit.
- Retry behavior must be idempotent where applicable.

## Alternatives Considered

- **Tenant-wide optimistic lock:** Rejected due to contention and poor operational behavior.
- **Last-write-wins:** Rejected because it silently loses conflicting changes.
- **Pessimistic locking for all edits:** Rejected because it reduces concurrency and creates lock-hold risks.

## Approval

FM-ARCH-006 accepted this decision in review. Final revision scope boundaries require G2 design.
