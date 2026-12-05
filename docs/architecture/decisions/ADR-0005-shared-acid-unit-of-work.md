# ADR-0005: Shared ACID Unit of Work for Synchronous Domain Contracts

**Status:** Accepted with conditions — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-05

## Context

As-built application, plant changes, critical audit, and related authorization state may need to commit or roll back together. A distributed transaction model would add significant complexity before scale requires it.

## Decision

Use a shared ACID unit of work for synchronous domain contracts in the modular monolith. Domain contracts participate in a caller-managed transaction where the business invariant requires atomicity.

## Consequences

- Business state and critical audit can commit together.
- Partial application of plant changes is prevented within the transaction boundary.
- Contract design must define transaction participation and failure semantics.
- Long-running external calls must not hold database transactions open.
- Asynchronous integration is used where external availability must not block the business transaction.

## Alternatives Considered

- **Eventual consistency for all cross-domain workflows:** Rejected because it weakens as-built and audit integrity.
- **Distributed transactions across services:** Rejected as premature and operationally complex.

## Approval

FM-ARCH-006 accepted this decision with conditions. The as-built recovery contract is mandatory; final transaction boundaries require G2 design.
