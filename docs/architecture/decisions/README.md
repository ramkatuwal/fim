# Architecture Decision Records

This directory records the design decisions that shape FiberMap's domain
boundaries, data ownership, transaction model and integrity controls. Records
are historical: they describe the decision at the time it was made. Current
implementation status may differ; consult the source and tests.

## Index

| ADR | Decision |
| --- | --- |
| [ADR-0001](ADR-0001-modular-monolith.md) | Modular monolith with explicit domain modules |
| [ADR-0002](ADR-0002-postgresql-postgis.md) | PostgreSQL/PostGIS as system of record |
| [ADR-0003](ADR-0003-domain-boundaries.md) | Domain boundaries and ownership |
| [ADR-0004](ADR-0004-contract-mediated-access.md) | Contract-mediated access and narrow cross-domain FK allowlist |
| [ADR-0005](ADR-0005-shared-acid-unit-of-work.md) | Shared ACID unit of work for synchronous domain contracts |
| [ADR-0006](ADR-0006-temporal-claims.md) | Current/historical claims and plan-version future intent |
| [ADR-0007](ADR-0007-concurrency-control.md) | Scope revisions plus per-entity versions |
| [ADR-0008](ADR-0008-as-built-lifecycle.md) | As-built approval separate from operational acceptance |
| [ADR-0009](ADR-0009-audit-integrity.md) | Same-transaction fail-closed critical audit |
| [ADR-0010](ADR-0010-identity-provider.md) | OIDC identity provider direction |
| [ADR-0011](ADR-0011-active-equipment-ownership.md) | D04 owns physical equipment and ports; D05 owns connections, mapping and tracing |
| [ADR-0012](ADR-0012-d01-critical-audit-and-platform-audit-scopes.md) | D01 critical audit through D11; tenant and platform audit scopes |
| [ADR-0013](ADR-0013-p00-bff-oidc-session-implementation.md) | BFF OIDC transaction state, sessions, CSRF and logout |
| [ADR-0014](ADR-0014-phase-01-d03-d04-scope.md) | D03 geospatial and D04 physical inventory scope |
| [ADR-0015](ADR-0015-d03-d04-physical-inventory-model.md) | Physical inventory model and stable identity |
| [ADR-0016](ADR-0016-connectivity-clearance-protocol.md) | Authenticated, transaction-bound connectivity clearance |
| [ADR-0017](ADR-0017-d04-database-owner-command-boundary.md) | Database-enforced D04 owner-command boundary |
| [ADR-0018](ADR-0018-versioned-equipment-type-catalogue.md) | Immutable, versioned equipment-type catalogue |
| [ADR-0019](ADR-0019-phase-02-topology-observation-consumption.md) | Transactional single-use consumption of topology observations |
| [ADR-0020](ADR-0020-phase-02-cross-domain-lock-preflight.md) | Cross-domain lock preflight and affected-set revalidation |
| [ADR-0021](ADR-0021-phase-02-d04-snapshot-version-key.md) | D04 snapshot identity includes port and equipment versions |
| [ADR-0022](ADR-0022-phase-02-d05-outbox-aggregate-ordering.md) | Preserve D05 outbox order per tenant aggregate |
| [ADR-0023](ADR-0023-phase-02-d05-operation-and-causality-identifiers.md) | Separate operation identity from request correlation |
| [ADR-0024](ADR-0024-phase-02-d05-coordinated-port-replacement.md) | Coordinated D04 port replacement with predecessor history |
| [ADR-0025](ADR-0025-phase-02-d05-coordinated-equipment-replacement.md) | Coordinated referenced-equipment replacement |
| [ADR-0026](ADR-0026-phase-02-d05-coordinated-equipment-move.md) | Coordinated referenced-equipment moves |
| [ADR-0027](ADR-0027-phase-02-d05-close-claims-on-inventory-lifecycle.md) | Close active claims on strand/cable replacement and cable retirement |
| [ADR-0027 policy](ADR-0027-PRODUCT-OWNER-POLICY-DECISION-001.md) | Business policy for lifecycle claim closure |
| [ADR-0028](ADR-0028-phase-02-expired-topology-observation-cleanup.md) | Bounded cleanup of expired trace observations |
| [ADR-0029](ADR-0029-phase-02-d05-trace-corruption-diagnostics.md) | Report cyclic/duplicate-occupancy topology as trace conflicts |
| [ADR-0030](ADR-0030-runtime-os-package-closure-and-node-security-baseline.md) | Runtime OS package closure and Node security baseline |

## ADR format

Each record describes status, context, decision, consequences, alternatives and
open dependencies. An ADR is design history; it is not a certification,
production authorization or security approval.
