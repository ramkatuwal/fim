# ADR-0009: Same-Transaction Fail-Closed Critical Audit

**Status:** Accepted with conditions — FM-ARCH-006; amended for Phase 00 by ADR-0012; overall package review pending

**Date:** 2026-10-31

**Decision ID:** AR-09

## Context

Security, licensing, as-built, and operational changes require trustworthy audit evidence. Asynchronous logging can lose evidence or report success when audit failed.

## Decision

Critical audit records are written in the same transaction as the protected business change and are fail-closed: if the audit write fails, the business transaction fails.

Use an append-only, scope-keyed hash chain with sequence numbers and periodic signed checkpoints. The Phase 00 G2 design extends supported scopes to immutable `TENANT` and `PLATFORM` keys; scope identifiers are opaque and never fabricated tenant IDs. Non-critical audit notifications may be asynchronous.

## Consequences

- Critical business success implies audit evidence exists.
- Audit write availability becomes part of critical transaction reliability.
- Hash-chain design must handle concurrency and tenant scoping.
- Checkpoint signing and verification require operational tooling.
- Retention policy remains a Product Owner decision.
- D11 uses opaque immutable tenant and actor identifiers and has no FK to D01, D02, or any business domain.
- Audit evidence must remain interpretable after tenant deletion or offboarding.
- Platform-scoped bootstrap and operational security events are auditable without assigning them to a tenant or transferring audit ownership to D12.

## Alternatives Considered

- **Asynchronous audit for all events:** Rejected because it can lose critical evidence.
- **Best-effort audit:** Rejected because it permits unaudited critical changes.
- **Central cross-tenant chain only:** Rejected because per-tenant verification and isolation are required.

## Approval

FM-ARCH-006 accepted this decision with conditions. Audit must not couple to mutable tenant or principal records. Exact audit event schema and checkpoint process require G2 design.

The Chief Architect authorizes the Phase 00 design amendment in [ADR-0012](ADR-0012-d01-critical-audit-and-platform-audit-scopes.md): D01 synchronously appends critical principal lifecycle audit through D11 in the caller transaction, and D11 supports `PLATFORM` as well as `TENANT` chain scopes. This Phase 00 design decision does not imply G2 approval or final Master Architecture approval.
