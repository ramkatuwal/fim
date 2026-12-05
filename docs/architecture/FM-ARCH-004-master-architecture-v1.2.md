# FiberMap Master Architecture v1.2

**Document ID:** FM-ARCH-004

**Status:** REVIEW CANDIDATE — FM-ARCH-006 CORRECTIONS AND FM-ARCH-007 AMENDMENT APPLIED; NOT APPROVED

**Version:** 1.2-review.1

**Date:** 2026-10-31

**Prepared by:** Coding AI, Engineering and Implementation Partner

**Review authority:** Architect AI

**Acceptance authority:** Product Owner

## 1. Document Control and Status

### 1.1 Status

This document consolidates the FiberMap architecture review work into a single review candidate. It is not an approved architecture baseline, not a substitute for the missing authoritative G1 roadmap artifact, and not a G2 implementation specification.

No implementation may begin based on this document alone.

### 1.2 Required Approvals

| Gate | Required Evidence | Current Status |
|---|---|---|
| G1 | Product Owner-approved Master Roadmap | Product Owner confirms G1 approval in the FM-ARCH-007 project conversation; authoritative roadmap artifact remains missing from the repository |
| G2 | Product Owner-approved complete phase design | Not approved |
| Architecture review | Architect AI review of AR-01 through AR-12 | FM-ARCH-007 accepted with two documentation conditions; ADR-0012 authorized for Phase 00 G2 design; joint review pending |
| Business decisions | Product Owner decisions PO-01 through PO-09 | Open |

### 1.3 Scope

This document covers:

- Product-level domain architecture.
- Domain ownership and data authority.
- Domain dependency rules.
- Cross-domain database access and foreign-key allowlisting.
- Fiber plant and connectivity modeling.
- Temporal claims and concurrency.
- Planning, construction, as-built, and operational acceptance.
- Audit and historical integrity.
- Identity, authorization, tenant isolation, and security.
- Integration contracts.
- Deployment, recovery, and operational assumptions.
- Scale assumptions and quality requirements.
- Architecture and product decision registers.

### 1.4 Non-Goals

This document does not:

- Approve product scope or commercial policy.
- Define a complete phase backlog.
- Approve implementation technology versions.
- Specify final database DDL.
- Specify final API payloads or frontend screens.
- Authorize code, migrations, infrastructure, deployment, or production activity.
- Replace the Product Owner's approved Master Roadmap.
- Replace an implementation-ready phase specification.

### 1.5 FM-ARCH-006 Correction Record

Architect AI reviewed the v1.0 review candidate and issued dispositions AR-01 through AR-10. The review did not grant final Master Architecture approval. This v1.1 candidate applies the mandatory corrections:

The following record is retained as the historical FM-ARCH-006/v1.1 disposition. The later FM-ARCH-007 proposal in section 1.6 refines the physical-port ownership boundary and does not rewrite the historical finding.

| Finding | Correction applied |
|---|---|
| F-01 | Added the authoritative D04/D05 equipment and port ownership matrix; D05 owns fiber-specific equipment and optical ports, D04 owns host physical assets |
| F-02 | Removed the D11 audit tenant FK; replaced D07/D08 target FKs to D03/D04/D05 with immutable references and validated snapshots; updated the FK allowlist |
| F-03 | Split the dependency manifest into compile-time, synchronous command, asynchronous event, infrastructure, and cross-domain DB-reference classes; verified synchronous acyclicity and declared controlled event-command feedback loops |
| F-04 | Added the as-built application recovery contract, including attempt identity, commit outcome, verification recovery, and duplicate-delivery protection |
| F-05 | Preserved the missing-G1 status and enumerated traceability mappings that cannot be completed without the approved roadmap |

See [`ownership-matrix.md`](ownership-matrix.md), [`as-built-recovery-contract.md`](as-built-recovery-contract.md), and [`reviews/FM-ARCH-006-findings.md`](reviews/FM-ARCH-006-findings.md).

### 1.6 FM-ARCH-007 Amendment Record

FM-ARCH-007 records the Product Owner's mandatory v1.0 requirement to inventory individual optical ports on active network equipment and trace fiber connectivity to and from those ports. The amendment preserves the eleven active domains and proposes Alternative A in [`decisions/ADR-0011-active-equipment-ownership.md`](decisions/ADR-0011-active-equipment-ownership.md), with an explicit passive-equipment boundary:

- D04 owns physical equipment identity, specifications, installation, lifecycle, and physical-port inventory for active and passive equipment.
- D05 owns fiber connection claims, strand endpoints, splice/patch/termination relationships, port occupancy claims, splitter mapping groups, branch traversal, trace results, and connectivity history.
- Physical ports are D04 entities; connectivity and mapping relationships that use them are D05 entities. D05 does not write D04 tables.
- Existing v1.1 D05 passive-port/equipment records require an implementation-phase migration and compatibility design; no migration is specified or authorized here.

The v1.2 review candidate adds an active-device endpoint and tracing contract, a splitter integrity specification, updated D04/D05 specifications, dependency and FK evidence, and an alternative assessment. See [`active-device-tracing-contract.md`](active-device-tracing-contract.md), [`splitter-integrity-specification.md`](splitter-integrity-specification.md), and [`reviews/FM-ARCH-007-alternatives-assessment.md`](reviews/FM-ARCH-007-alternatives-assessment.md).

The Chief Architect's independent FM-ARCH-007 outcome is **ACCEPTED WITH TWO DOCUMENTATION CONDITIONS**: AC-01 D04 lifecycle bypass prevention and AC-02 splitter reverse-trace semantics. The clarifications are recorded in the contracts and ADR-0011. This conditional review outcome does not change the overall status: **MASTER ARCHITECTURE REVIEW CANDIDATE — NOT APPROVED**, pending joint Product Owner, Chief Architect, and Coding AI review. G1 roadmap artifact remains missing; G2 remains unapproved.

### 1.7 G2 Phase 00 architecture amendments

For the Phase 00 G2 design, the Chief Architect authorizes ADR-0012: D01 may synchronously command D11's critical audit append contract for principal lifecycle and identity-mapping mutations, in the same caller transaction and fail-closed. D11 supports immutable `TENANT` and `PLATFORM` audit-chain scopes, each identified by opaque IDs without foreign keys. D11 never calls D01 or a business domain. These amendments are recorded in [`dependency-manifest.yaml`](dependency-manifest.yaml) and [`decisions/ADR-0012-d01-critical-audit-and-platform-audit-scopes.md`](decisions/ADR-0012-d01-critical-audit-and-platform-audit-scopes.md).

This Phase 00 design authorization does not approve Master Architecture v1.2 or G2. Overall status remains review candidate; implementation remains prohibited pending G2 approval.

## 2. Executive Summary

FiberMap is a multi-tenant Fiber Infrastructure Management System. The proposed architecture is a modular monolith backed by PostgreSQL/PostGIS, with explicit domain boundaries, domain-owned data, contract-mediated cross-domain access, and a narrow allowlist for database-level cross-domain references.

The architecture separates:

- Identity from organization membership and access.
- Geospatial reference data from domain-owned geometry and business records.
- Physical infrastructure from fiber plant and connectivity.
- Planning and construction intent from operational plant records.
- Maintenance records from plant and infrastructure master data.
- Licensing from operational domain data.
- Audit evidence from mutable business state.
- Platform administration from domain business ownership.

The most significant review items are:

1. Eleven active domains, with D06 permanently retired and D05 owning Fiber Plant & Connectivity.
2. A narrow cross-domain foreign-key allowlist with composite tenant integrity.
3. Opaque tenant and actor references for D10 Licensing and D11 Audit, with no mutable-tenant foreign keys; D11 chains are keyed by opaque TENANT/PLATFORM scopes.
4. A shared ACID unit of work for transactional domain contracts, with an acyclic synchronous dependency graph and controlled event feedback loops.
5. Current and historical endpoint claims, with future intent stored in plan versions.
6. Scope revisions plus per-entity versions for optimistic concurrency.
7. As-built approval separated from operational acceptance.
8. Same-transaction, fail-closed critical audit with tenant and platform scope-keyed chains.
9. Keycloak as the provisional default identity provider for customer-hosted deployments.
10. Scale figures treated as unvalidated engineering assumptions.
11. Individual active-device optical ports are first-class D04 physical inventory endpoints; D05 traces physical fiber connectivity to and from them.
12. Splitter map groups allow one input to fan out to many outputs while enforcing cross-group port exclusivity for active assignments.

## 3. Architecture Principles

1. **Domain ownership is explicit.** Each authoritative record has one owning domain.
2. **Cross-domain writes go through contracts.** No domain directly mutates another domain's tables.
3. **Database constraints protect integrity.** Application logic does not replace tenant, referential, or temporal constraints.
4. **Tenant isolation is server-side and defense-in-depth.** Application scoping and database constraints both apply.
5. **Approval is not acceptance.** Design or as-built approval does not automatically change operational state.
6. **History is preserved.** Operational history, claims, audit, and accepted as-built transitions are not silently destroyed.
7. **Transactions follow business atomicity.** Related state changes commit or roll back together where the business rule requires it.
8. **Integrations have explicit contracts.** External systems do not write directly into domain tables.
9. **Audit is evidence, not a convenience log.** Critical audit is same-transaction and fail-closed.
10. **Prefer a modular monolith until scale evidence requires otherwise.** Avoid premature microservices.
11. **Review candidate is not approval.** Proposed decisions remain proposed until the named authority records approval.
12. **Unvalidated scale assumptions are labeled.** No document may present assumed capacity as a benchmark result.

## 4. System Context and Technology Direction

### 4.1 System Context

FiberMap serves multiple customer tenants and integrates with:

- Enterprise identity providers.
- GIS and geospatial data sources.
- Field operations and construction workflows.
- Network planning and asset systems.
- Notification and event consumers.
- Licensing and commercial controls.
- Customer-hosted or managed deployment environments.

### 4.2 Technology Direction

| Area | Proposed Direction | Status |
|---|---|---|
| Application architecture | Modular monolith with explicit domain modules | Proposed |
| Primary database | PostgreSQL with PostGIS | Proposed |
| Transaction model | Shared ACID unit of work for synchronous domain contracts | Proposed |
| Identity | Keycloak provisional default for customer-hosted/air-gapped deployments | Proposed |
| Managed identity | Managed OIDC permitted for SaaS deployments | Proposed |
| Custom OIDC | Not a default deployment requirement | Proposed |
| Integration | Contract-mediated APIs and outbox/event delivery where appropriate | Proposed |
| Audit | Same-transaction critical audit plus asynchronous notifications | Proposed |
| Deployment | Customer-hosted and managed deployment profiles | Proposed |

### 4.3 Architecture Style

The modular monolith is selected because it:

- Preserves transactional consistency for fiber and as-built workflows.
- Keeps operational complexity lower than a distributed system.
- Allows domain boundaries to mature before service extraction.
- Supports a single PostgreSQL/PostGIS system of record.
- Reduces cross-service failure modes during early product delivery.

Service extraction remains a future option only when measured scale, team structure, or deployment isolation requires it.

## 5. Domain Catalogue and Ownership

### 5.1 Active Domains

| ID | Domain | Primary Responsibility | Authoritative Data |
|---|---|---|---|
| D01 | Identity | Authentication principal mapping and identity lifecycle | Principal identifiers, external identity mappings, authentication metadata |
| D02 | Organizations & Access | Tenants, organizations, memberships, roles, permissions, access scopes | Tenant, organization, membership, role assignment, access grant |
| D03 | Geospatial | Geospatial reference data, places, addresses, administrative boundaries, spatial validation | Place/address reference, boundary reference, spatial reference metadata |
| D04 | Physical Infrastructure | Sites, structures, rooms, racks, cabinets, ducts, poles, trenches, active and passive equipment, equipment installation, physical ports, and physical asset lifecycle | Physical identity/specifications of equipment and ports; equipment/port installation and lifecycle |
| D05 | Fiber Plant & Connectivity | Fiber cables, strands, splices, connection claims, fiber endpoints, splitter mapping groups, branch traversal, and end-to-end physical tracing | Fiber plant/connectivity records, port occupancy claims, splitter maps, trace results, connectivity history |
| D06 | Retired | Permanently retired domain | No new data; historical references only if explicitly approved |
| D07 | Planning & Construction | Plans, plan versions, proposed physical equipment/ports/connections/splitter maps, construction work, as-built proposals, approval, and apply orchestration | Plan versions, construction records, proposed state, as-built proposal and application state |
| D08 | Maintenance | Faults, inspections, equipment/port failure and replacement work, repairs, and preventive maintenance | Maintenance tickets, inspection records, work history and impact context |
| D09 | Interoperability | External integration definitions, equipment/port/connectivity import/export jobs, event subscriptions | Integration configuration, external mappings, and job state |
| D10 | Licensing | Entitlements, feature grants, usage metering, subscription state | License entitlement and usage records; opaque tenant reference |
| D11 | Audit | Immutable tenant/platform audit evidence, scope-keyed hash chains, checkpoints, verification | Audit events, opaque scope/actor references, chain metadata, signed checkpoints |
| D12 | Platform Administration | Platform configuration, feature flags, job scheduling, operational controls | Platform configuration and administrative operational metadata |

### 5.2 Retired Domain D06

D06 is permanently retired. It must not be reintroduced as an active domain. Any legacy reference requires explicit Architect AI review and Product Owner authorization because it would be a material domain-boundary change.

D05 owns Fiber Plant & Connectivity. The previous split between D05 and D06 is not an approved architecture.

### 5.3 Ownership Rules

1. A domain owns the authoritative write model for its data.
2. Another domain may read through a contract or an approved projection, not by mutating owned tables.
3. A domain may store a reference identifier only when the reference is in the approved cross-domain allowlist or follows the immutable historical-reference contract.
4. Derived or cached data must identify its source and must not silently become authoritative.
5. Cross-domain reporting must use read models, views, or integration contracts rather than granting write ownership.
6. Domain ownership changes require Architect AI review and Product Owner approval.
7. D04 owns the physical identity, specifications, installation, lifecycle, and physical-port inventory of active and passive equipment. D05 owns connection and optical mapping relationships that use those ports.
8. The entity-level ownership matrix in [`ownership-matrix.md`](ownership-matrix.md) is authoritative for D04/D05 equipment and port boundaries.

## 6. Dependency Model

### 6.1 Dependency Classes

A dependency `A -> B` means domain A uses B's contract, event, or approved reference data. It never grants A write access to B's tables.

The machine-readable source of truth is [`dependency-manifest.yaml`](dependency-manifest.yaml). It separates:

| Class | Meaning | Cycle rule |
|---|---|---|
| Compile-time | A compiles against B's public implementation contract | Must be acyclic |
| Synchronous command | A calls B within a request or transaction and may change B state through B's contract | Must be acyclic |
| Synchronous query | A calls B for an authoritative validation or decision | Must be acyclic |
| Asynchronous event | B publishes a committed fact; A updates local state or enqueues new work | Feedback loops allowed only under declared controls |
| Cross-domain DB reference | An approved FK or opaque immutable identifier | Must be acyclic |
| Infrastructure | Shared database, messaging, storage, identity, or observability service | Not a business dependency |

Versioned event schema packages in the shared registry do not create domain compile-time dependencies.

### 6.2 Synchronous Dependencies

The synchronous command and query graph is acyclic. Its topological order is D11, D01, D02, D10, D03, D04, D05, D07, D08, D12, D09.

| Domain | Synchronous dependencies | Notes |
|---|---|---|
| D01 Identity | D11 | Append critical audit atomically with principal lifecycle and identity-mapping changes; D11 has no callback to D01 |
| D02 Organizations & Access | D01, D11 | Query principal; append critical security audit |
| D03 Geospatial | D02, D11 | Tenant scope; critical audit |
| D04 Physical Infrastructure | D02, D03, D11 | Tenant, geospatial, and audit contracts; no D05 dependency |
| D05 Fiber Plant & Connectivity | D02, D03, D04, D11 | Tenant, place, equipment/port eligibility, and audit validation; D05 orchestrates connected-equipment retirement through D04 |
| D07 Planning & Construction | D01, D02, D03, D04, D05, D11 | Captures validated snapshots; applies as-built through D05 |
| D08 Maintenance | D01, D02, D03, D04, D05, D11 | Captures validated snapshots; requests plant changes through D05 |
| D09 Interoperability | D01, D02, D03, D04, D05, D07, D08, D10, D11 | Uses domain contracts only |
| D10 Licensing | D11 | Opaque tenant reference; no D02 dependency |
| D11 Audit | None | Receives immutable evidence; no business-domain dependency |
| D12 Platform Administration | D01, D02, D10, D11 | Administrative contracts; no business-record ownership |

D06 is intentionally absent.

### 6.3 Asynchronous Events and Feedback Loops

Events are committed facts delivered by the transactional outbox with at-least-once semantics. Consumers deduplicate by event identifier and update only local state or enqueue new explicit work.

An event-command feedback loop exists where an event consumer also has a synchronous dependency back to the producer. These loops are permitted only when:

1. The handler does not issue a command to the producer during the same delivery.
2. Handling is idempotent by event identifier.
3. Causation and correlation identifiers are preserved.
4. Retries are bounded and observable.
5. Exhausted deliveries move to a dead-letter or reconciliation queue.
6. The D07 plant-change handler requires a persisted `application_attempt_id` and commit outcome.

All loops are enumerated in the dependency manifest. The highest-risk loop is D07 -> D05 synchronous apply, then D05 `plant.changed.v1` -> D07 verification. D07 must use the persisted application attempt and commit marker before any retry; it must never reapply a committed mutation.

### 6.4 Dependency Rules

1. The synchronous command and query graph must remain acyclic.
2. Event-command feedback loops must be declared and controlled; they must not form an unbounded command cycle.
3. D01 may depend on D11 for critical audit; neither D01 nor D11 may depend on a business domain, and D11 must not call back to D01.
4. D10 must not acquire a direct tenant foreign key or depend on tenant business events.
5. D09 must not write directly into domain tables.
6. D12 must not become the owner of domain business records.
7. A new dependency requires an update to the manifest and an impact review.
8. Synchronous dependencies must justify why asynchronous integration is insufficient.
9. Cross-domain calls must carry tenant context and authorization context.
10. Failure behavior must be explicit for each contract.
11. Shared libraries must not become hidden domain coupling.
12. D07 and D08 must not hold FKs to mutable D03, D04, or D05 business targets.
13. D11 must not hold an FK to D01, D02, or any business domain.

## 7. Cross-Domain Data Access and Foreign Keys

### 7.1 Default Rule

Cross-domain foreign keys are prohibited unless explicitly listed in [`cross-domain-fks.yaml`](cross-domain-fks.yaml).

The allowlist is intentionally narrow. It exists for referential integrity where the referenced record is stable and the relationship is part of the business invariant.

### 7.2 Allowed FK Classes

| Class | Example | Rule |
|---|---|---|
| Tenant scope | Tenant-owned root records reference D02 tenant | Composite tenant integrity where applicable; `RESTRICT` only |
| Principal reference | D02 membership references D01 principal | Global identity exception; no cross-tenant membership leakage |
| Geospatial reference | D04 site or D05 location references D03 place | Composite tenant; `RESTRICT`; current records only |
| Physical infrastructure reference | D05 plant asset references D04 physical host | Composite tenant; `RESTRICT`; current records only |
| Physical port reference | D05 current connection claim references D04 physical port | Composite tenant; `RESTRICT`; current records only; D04 contract validates optical eligibility |
| Administrative reference | D12 configuration references D02 tenant | Composite tenant; `RESTRICT` |

Historical D07/D08 references to D03/D04/D05 are not FKs. They use the immutable reference and validated snapshot contract in section 7.7.

### 7.3 Prohibited FK Patterns

- D10 -> D02 tenant foreign key.
- D11 -> D01 principal or D11 -> D02 tenant foreign key.
- D11 foreign key to any business domain.
- D07 or D08 foreign key to a mutable D03 place, D04 asset, or D05 plant target.
- Cross-domain `CASCADE` deletes.
- Cross-domain FKs to mutable status or derived projections.
- Cross-domain FK is not write authority; D05 may not mutate D04 equipment or port records.
- Cross-domain FKs from audit evidence to mutable business records.
- Direct D09 integration records referencing internal tables without a contract.
- Cross-domain FKs that omit tenant scope for tenant-owned records.
- Foreign keys added for reporting convenience.

### 7.4 Composite Tenant Integrity

For tenant-owned records, references must include tenant identity so that a record cannot point to an entity in another tenant. The implementing schema must enforce the composite relationship, for example:

```text
(tenant_id, site_id) REFERENCES d04.site (tenant_id, id)
```

The exact table and column names require phase-level schema design and G2 approval.

### 7.5 D10 Licensing Exception

D10 stores an opaque tenant reference. It must not establish a foreign key to D02.

Reasons:

- Licensing must remain valid and auditable independently of operational tenant data.
- Commercial entitlement must not be destroyed or blocked by operational data lifecycle events.
- Licensing may need to represent suspended, archived, or externally managed tenant states.
- Cross-domain integrity is enforced by the licensing contract, not by a database FK.

The licensing contract must validate tenant references at the application boundary and record the external tenant reference used.

### 7.6 Audit References

D11 stores opaque immutable `TENANT`/`PLATFORM` scope and actor identifiers needed for audit evidence and must not hold a foreign key to D01, D02, or any business domain.

Actor identifiers are historical references, not mutable profile joins. Tenant-scope IDs are opaque D02 references; the platform-scope ID is a stable deployment identifier, not a tenant surrogate. Audit records must not be deleted by cross-domain cascades and must remain interpretable after tenant deletion or offboarding. Tenant-offboarding behavior remains subject to PO-02 and PO-03.

### 7.7 Historical Plan and Maintenance References

D07 and D08 preserve historical meaning when a D03, D04, or D05 target changes, retires, or is deleted. They must store:

- Target domain, type, identifier, and version where available.
- A validated snapshot of the attributes needed to interpret the record.
- Snapshot timestamp and canonical hash.
- The validation result from the owning domain contract at capture time.

No FK is permitted from the historical plan or maintenance record to the mutable target. The snapshot is evidence, not a second authoritative master record. Revalidation occurs through the owning domain contract before any operational action.

The machine-readable reference contract is in [`cross-domain-fks.yaml`](cross-domain-fks.yaml).

### 7.8 D05 Current Connection to D04 Physical Port

A current D05 connection may reference a D04 physical port with an allowlisted composite-tenant FK and `RESTRICT` semantics. This FK is justified because it enforces existence and tenant consistency for a live operational edge; a dangling endpoint would invalidate core topology and tracing. D04's contract separately confirms port type, optical capability, owner/equipment lifecycle, and connection eligibility. The FK is referential only and grants no cross-domain write authority.

D04 equipment and port identities are retired, not hard-deleted while references exist. Every D04 lifecycle transition capable of invalidating D05 connectivity or endpoint interpretation is initiated through D05, even if no current claim is known. D05 checks/removes/replaces affected claims and invokes D04's lifecycle transition with transaction-scoped authorization in the same shared transaction with critical audit. Public D04 APIs, administration, imports, scheduled jobs, and bulk operations cannot bypass this coordinator. This direction is D05 -> D04, consistent with the acyclic synchronous dependency graph. Historical D07/D08 records do not use this FK and retain immutable identifiers and snapshots.

## 8. Fiber Plant and Connectivity Model

### 8.1 Ownership

D04 owns physical asset identity and physical port inventory for active and passive equipment, including OLTs, switches, routers, ONTs/ONUs, ODFs, patch panels, and splitter hardware. It owns equipment specifications, physical installation, hierarchy where present, and lifecycle. Simple standalone equipment is valid; chassis/slot/card/module hierarchy is optional.

D05 owns fiber cables and strands; splice, patch, termination, and connection records; current and historical connectivity claims; connection occupancy; splitter input/output mapping groups; branch traversal; trace results; and impact analysis. It references D04 physical equipment and port identifiers through D04 contracts and approved integrity references, but never maintains a competing physical port inventory or writes D04-owned tables.

D03 provides geospatial reference data. D07 owns planning and construction intent and as-built proposals. D08 owns maintenance records. The entity-level boundary is fixed by [`ownership-matrix.md`](ownership-matrix.md), [`domains/D04-physical-infrastructure.md`](domains/D04-physical-infrastructure.md), and [`domains/D05-fiber-plant-connectivity.md`](domains/D05-fiber-plant-connectivity.md).

#### 8.1.1 Physical endpoint versus service state

A D04 optical-capable port is an identified physical endpoint. A D05 trace describes ordered physical connectivity only. It does not assert optical feasibility, successful light levels, device configuration, provisioning, subscriber service, or operational service activation. Those require separate evidence and are outside this amendment unless a later approved scope explicitly adds them.

#### 8.1.2 Active-device trace contract

The trace contract accepts a tenant-authorized D04 port identifier as either endpoint, traverses D05 connection claims and passive topology, and returns an ordered path with branching, incomplete/disconnected/ambiguous/conflicting states. Reverse traversal from a splitter output toward its mapped input is a physical topology query only, not evidence of reverse optical propagation. Valid output branches converging on the same mapped input retain separate branch identities and are reported as valid splitter convergence, not ambiguity. See [`active-device-tracing-contract.md`](active-device-tracing-contract.md).

### 8.2 Splitter Model Correction

The prior single input-port uniqueness rule on an output row was invalid because a splitter map has one input and many outputs.

The proposed model separates:

- `splitter_map_group` — one logical splitter map with one input side and cardinality metadata.
- `splitter_map_output` — one row per output, referencing the group.

Proposed invariants:

1. A splitter map group belongs to exactly one tenant and one plant context.
2. A splitter map group has exactly one input port association.
3. A splitter map group may have one or more output rows.
4. Output positions are unique within the group.
5. Output port references are unique within the group where applicable.
6. Input and output ports must belong to the same tenant and compatible plant context.
7. Deleting a group with outputs is restricted.
8. Historical splitter maps are versioned or retained according to the plant history policy.

FM-ARCH-007 adds cross-group exclusivity: a physical D04 port may be assigned to at most one active splitter mapping group at a time, independent of whether it is an input or output. Within that one group, the single input may serve many distinct outputs. Historical assignments use half-open validity intervals and may not overlap for the same tenant and physical port. Exact constraints and transaction locking are specified in [`splitter-integrity-specification.md`](splitter-integrity-specification.md).

Reverse traversal from an output toward its mapped input describes the inverse physical-topology relationship, never reverse signal propagation. Valid same-group convergence preserves output branch IDs and is distinct from ambiguous alternative routes or conflicting claims. Deterministic ordering is by declared output position and stable mapping/endpoint IDs.

Physical port assignment (D04 inventory association plus D05 mapping membership) is distinct from optical branch traversal (D05 derived trace over effective connectivity and mapping claims). Cascaded splitters are represented by a D05 connection from an output of one splitter to the input port of another; each splitter retains its own group.

Known splitter ratios/output capacities, wavelength ranges, fiber mode, connector/interface properties, and eventually measured loss may be represented as versioned, provenance-bearing attributes. Initial tracing may report known compatibility dimensions as compatible/incompatible/unknown, but does not require or claim a full optical loss/engineering simulation. See [`splitter-integrity-specification.md`](splitter-integrity-specification.md) and [`active-device-tracing-contract.md`](active-device-tracing-contract.md).

### 8.3 Connectivity Constraints

1. Endpoint identity must be explicit.
2. Current connectivity is an operational claim, not an unversioned mutable fact.
3. A physical strand may have historical claims without violating current-state uniqueness.
4. Cross-tenant connectivity is prohibited.
5. Splice and splitter relationships must preserve direction and position semantics.
6. Port occupancy and capacity constraints must be enforced in the owning domain.
7. A live connection to a D04 physical port prevents port/equipment retirement until D05 connectivity is changed in an explicit authorized operation.
8. Every D04 lifecycle transition capable of invalidating D05 connectivity or endpoint interpretation is coordinated through D05 and the D04 owner contract in a shared transaction; D04 does not call D05, preventing a synchronous dependency cycle.
9. Traces report physical path and state, never infer service activation or optical feasibility.

D04 public APIs cannot directly execute connectivity-impacting lifecycle transitions. Administrative operations, imports, scheduled jobs, and bulk operations must use the same D05 coordinator; no bypass or D04-first asynchronous reconciliation is allowed. D04 fails closed if D05 impact clearance is absent or uncertain. D05 claims, D04 owner state, authorization, and D11 critical audit remain atomic and fail-closed. Exact enforcement tokens and connectivity-relevant field classification remain G2 design details.

### 8.4 Geometry Ownership

D05 owns plant geometry required for its business records. D03 provides shared geospatial reference and validation. D03 must not become a hidden owner of all domain geometry by convenience.

### 8.5 Planning, maintenance, interoperability, and audit integration

- **D07:** proposed equipment, physical ports, connections, and splitter maps remain plan-version intent. As-built acceptance calls D05, which validates and applies topology and coordinates D04-owned inventory/lifecycle contracts as needed in the shared transaction. D07 keeps immutable references/snapshots and the existing attempt/commit recovery requirements.
- **D08:** equipment replacement, port failure, and repair are maintenance records. D08 requests D04/D05 validation and D05 connectivity-impact analysis; only D04 changes equipment/port inventory and only D05 changes fiber topology.
- **D09:** imports/exports active equipment and ports through D04 and connections/mappings through D05 contracts. Stable FiberMap IDs, job/message idempotency, and deterministic conflict reporting are required. No direct table writes.
- **D11:** critical equipment, port, connection, splitter mapping, retirement, and replacement changes append fail-closed audit in the same transaction as owner-domain state changes.
- **D02:** all inventory, connections, traces, maintenance, and imports enforce tenant scope and authorization server-side; cross-tenant identifiers do not disclose existence or grant access.

## 9. Claims, Temporal Validity, and Concurrency

### 9.1 Claims Model

FiberMap distinguishes:

- **Current claims** — the currently effective operational state.
- **Historical claims** — previously effective state retained for history.
- **Future intent** — proposed or planned state stored in D07 plan versions, not in current operational claims.

A plan for a future fiber change must not create a current operational claim before the change is accepted and applied.

### 9.2 Temporal Integrity

Current-state uniqueness must be enforced with partial unique indexes scoped by tenant and claim type.

Historical claims must be protected against overlapping validity intervals where the business rule requires a single effective claim. PostgreSQL exclusion constraints may be used with appropriate range types and scopes.

The exact temporal columns, range types, and exclusion predicates require phase-level schema design.

### 9.3 Concurrency Model

The proposed concurrency model uses:

- A scope revision for coordinated changes within a planning or operational scope.
- Per-entity versions for independent entity updates.
- Deterministic lock ordering to avoid deadlocks.
- Explicit conflict responses rather than silent last-write-wins.

A tenant-wide revision is not used as a global conflict gate because it would create unnecessary contention.

### 9.4 Conflict Rules

1. A stale scope revision must produce a conflict response.
2. A stale entity version must produce a conflict response.
3. Bulk apply must validate all relevant revisions before committing.
4. Conflict resolution must preserve audit evidence.
5. Retry behavior must be idempotent where the operation is retryable.
6. Client-provided revision values are not trusted without server validation.

## 10. Planning, Construction, and As-Built Lifecycle

### 10.1 Separation of Intent and Operational State

D07 owns planning and construction intent. D05 owns operational plant records.

A plan describes a proposed future state. An as-built proposal describes the intended result of construction. Neither is operational truth until accepted and applied through the owning domain contract.

### 10.2 Proposed Lifecycle

```text
plan draft
  -> plan review
  -> plan approved
  -> construction work
  -> as-built proposed
  -> as-built approved
  -> application attempted
  -> applied and verified
  -> operationally accepted
```

### 10.3 Approval Versus Acceptance

As-built approval is not operational acceptance.

Operational acceptance requires:

1. A valid as-built proposal.
2. Successful application to the owning domain.
3. Post-apply verification.
4. Recorded application evidence.
5. Explicit acceptance by an authorized actor or approved automated policy.

### 10.4 Crash Recovery and Idempotency

The as-built apply workflow must persist:

- The application attempt identifier.
- The target scope and expected revisions.
- The proposed operations or operation set reference.
- The commit marker.
- The result and verification evidence.
- The failure reason where applicable.

Recovery must be idempotent. A retry must not duplicate applied operations or corrupt plant history.

The mandatory contract is [`as-built-recovery-contract.md`](as-built-recovery-contract.md). It requires:

- A server-generated, immutable `application_attempt_id` and tenant-scoped idempotency key.
- A persisted state machine from request through commit, verification, and acceptance.
- A D05 application idempotency record and a D07 commit marker written in the same transaction as the plant mutation.
- An explicit commit-outcome classification: committed, not committed, unknown, or reconciliation required.
- No automatic retry while the commit outcome is unknown.
- Repeatable post-commit verification that never mutates plant state.
- Duplicate-delivery protection by attempt identifier and event identifier.

### 10.5 Transaction Boundary

The apply operation must use a transaction boundary that preserves consistency between:

- The as-built application state.
- The operational plant changes.
- The critical audit evidence.

If the process fails before commit, the application is not accepted. If it fails after commit but before external notification, recovery must use persisted state to complete or reconcile the notification without reapplying the plant mutation.

## 11. Audit and Historical Integrity

### 11.1 Audit Scope

D11 owns audit evidence. It does not own business state.

Critical audit events are required for:

- Authentication and access-control changes.
- Tenant and membership changes.
- License and entitlement changes.
- Plan approval and as-built approval.
- As-built application and acceptance.
- Plant and connectivity changes with operational impact.
- Administrative and security-sensitive actions.
- Destructive or irreversible operations.

### 11.2 Same-Transaction, Fail-Closed Audit

Critical audit records must be written in the same transaction as the protected business change. If the critical audit write fails, the business transaction must fail.

Asynchronous audit is permitted only for non-critical notifications or enrichment that cannot invalidate the business transaction.

### 11.3 Integrity Chain

Proposed audit integrity:

- Hash chain scoped by immutable `(scope_kind, scope_id)`, where `scope_kind` is `TENANT` or `PLATFORM`.
- Sequence numbers and chain heads scoped by that immutable scope key.
- Hash of the previous event and canonical event content.
- Periodic signed checkpoints.
- Verification tooling for chain continuity.
- Append-only access controls.

The PLATFORM chain is initialized through controlled deployment bootstrap with a genesis-bound `platform.audit_scope.initialized` event, not by creating a fictitious tenant or assigning audit ownership to D12. The first tenant-scoped chain is initialized atomically with D02 tenant creation and its critical D11 audit append. Exact procedure and privileges are specified in [`domains/D11-audit.md`](domains/D11-audit.md) and ADR-0012.

### 11.4 Retention and Deletion

Audit retention is a Product Owner policy decision (PO-03). Until decided, no retention duration is asserted as approved.

Audit evidence must not be silently destroyed by cross-domain cascades or routine business deletion. D11 stores opaque immutable scope and actor identifiers and has no foreign key to D01, D02, or any business domain. Tenant and platform chains are separate scopes; platform audit never uses a fabricated tenant.

### 11.5 Why This Matters

Audit is used for security investigation, tenant dispute resolution, operational accountability, and commercial compliance. It must remain trustworthy even when a business record changes or is archived.

## 12. Identity, Authorization, and Tenant Isolation

### 12.1 Identity

D01 owns identity principal mapping and external identity metadata. D02 owns tenant membership, organization structure, roles, and access grants.

Keycloak is the provisional default for customer-hosted and air-gapped deployments. Managed OIDC is permitted for SaaS. A custom OIDC provider is not a default requirement.

### 12.2 Authorization

Authorization must be enforced server-side. Proposed model:

- Authenticated principal from the identity provider.
- Tenant context resolved from the request or session.
- Membership and role evaluation in D02.
- Resource-scope checks in the owning domain.
- Deny-by-default for missing or ambiguous context.
- No client-side authorization as the sole control.

### 12.3 Tenant Isolation

Tenant isolation must be enforced at multiple layers:

1. Authenticated tenant context.
2. Application-level repository scoping.
3. Composite tenant constraints in the database.
4. Row-level security where appropriate.
5. Tenant-scoped audit and integration records.
6. Tests that attempt cross-tenant access.

D10 and D11 use opaque tenant references. D10 validates tenant references at its contract boundary. D11 records the supplied tenant and actor identifiers as immutable audit evidence and must not depend on current tenant or principal records.

### 12.4 Security Architecture

Security requirements include:

- TLS for all external and service-to-service traffic.
- Secrets managed outside source control.
- Least-privilege database roles.
- Separate migration credentials from runtime credentials.
- Audit of security-sensitive actions.
- Secure session and token handling.
- Rate limiting and abuse controls at the edge.
- Vulnerability scanning and dependency review in CI.
- No production data in development environments without an approved sanitization process.

### 12.5 Reserved Security Changes

Changes to authentication architecture, authorization policy, tenant isolation, or audit integrity require Architect AI review and, where material, Product Owner approval.

## 13. Integration and API Contracts

### 13.1 Contract Rules

1. Every external integration has an explicit contract.
2. Contracts define authentication, tenant context, idempotency, validation, errors, and retry behavior.
3. External systems do not write directly into domain tables.
4. D09 owns integration configuration and external mappings, not domain business records.
5. Domain APIs remain authoritative for domain mutations.
6. Breaking public API changes require impact analysis and compatibility review.
7. Integration events must be traceable to the originating business transaction.

### 13.2 Synchronous Versus Asynchronous

Synchronous calls are preferred when:

- The caller requires an immediate authoritative result.
- The business rule requires shared atomicity.
- Failure must block the initiating operation.

Asynchronous delivery is preferred when:

- The consumer can tolerate delay.
- The producer must not depend on consumer availability.
- Retry and reconciliation are required.
- The integration is external and unreliable.

### 13.3 Idempotency

Mutating external endpoints and retryable integration operations must support idempotency keys or equivalent deduplication. Idempotency records must be tenant-scoped and retained according to an approved policy.

### 13.4 Error and Retry Semantics

Contracts must define:

- Validation errors.
- Authorization errors.
- Conflict errors.
- Transient failures.
- Permanent failures.
- Retryability.
- Dead-letter or reconciliation behavior.

## 14. Deployment, Operations, and Recovery

### 14.1 Deployment Profiles

| Profile | Description | Identity Default |
|---|---|---|
| Customer-hosted | Customer operates the platform in its environment | Keycloak provisional default |
| Air-gapped | Customer-hosted with restricted or no external connectivity | Keycloak provisional default |
| Managed SaaS | FiberMap-operated multi-tenant environment | Managed OIDC permitted |

### 14.2 Operational Requirements

- Environment separation.
- Automated backups.
- Restore testing.
- Migration rollback or forward-recovery plan.
- Health and readiness checks.
- Structured logs with tenant-safe correlation.
- Metrics and alerting.
- Audit chain verification.
- Disaster recovery runbooks.
- Explicit RPO/RTO targets once approved by the Product Owner.

### 14.3 Recovery

Recovery requirements include:

- Point-in-time recovery for PostgreSQL.
- Restoration verification.
- Reconciliation of as-built application attempts.
- Audit chain continuity checks after restore.
- Idempotent replay for retryable integration operations.
- Preservation of tenant isolation after restore.

### 14.4 Prohibited Operational Actions

No production-impacting or destructive operation may be performed without explicit authorization, including:

- Live data migration.
- Tenant deletion.
- Irreversible schema changes.
- Production security-policy changes.
- External service activation with real operational consequences.

## 15. Scale Envelope and Performance Assumptions

### 15.1 Status

The following figures are engineering assumptions for design discussion. They are not validated benchmarks and must not be presented as measured capacity.

| Dimension | Working Assumption | Validation Status |
|---|---|---|
| Tenants | Up to 100 | Unvalidated |
| Concurrent users per tenant | Up to 250 | Unvalidated |
| Fiber strands per tenant | Up to 10 million | Unvalidated |
| Splice and connectivity records per tenant | Up to 50 million | Unvalidated |
| Plant features with geometry per tenant | Up to 5 million | Unvalidated |
| Audit events per tenant per year | Up to 100 million | Unvalidated |
| Bulk as-built operation size | Up to 10,000 changes | Unvalidated |
| API p95 read latency target | Under 500 ms for common queries | Unvalidated |
| API p95 write latency target | Under 1 second for common operations | Unvalidated |

### 15.2 Required Validation

Before these assumptions become commitments, the project needs:

- Representative dataset generation.
- PostGIS query benchmarks.
- Temporal claim and exclusion-constraint tests.
- Bulk as-built apply benchmarks.
- Audit-chain throughput tests.
- Backup and restore timing tests.
- Tenant-isolation performance tests.

### 15.3 Scale Principles

1. Optimize for measured bottlenecks.
2. Keep transactional workflows within one database until evidence supports extraction.
3. Use read models for heavy reporting rather than overloading write models.
4. Partition only with a clear operational and query justification.
5. Preserve tenant isolation in every scaling strategy.

## 16. Data Migration and Compatibility

### 16.1 Migration Principles

- Migrations are versioned and reviewed.
- Runtime credentials do not own schema changes.
- Migrations preserve existing data.
- Destructive changes require explicit authorization.
- Backward compatibility is documented for public APIs.
- Data backfills are idempotent where possible.
- Migration verification includes row counts, constraints, and business invariants.

### 16.2 Compatibility

Public API compatibility, event schema compatibility, and database compatibility must be explicitly assessed before material changes. Breaking changes require a migration or deprecation plan.

### 16.3 Legacy and Retired Domains

D06 data or references require explicit handling before implementation. No undocumented reintroduction of D06 is permitted.

### 16.4 Migration Scope

The Product Owner must decide the initial migration scope (PO-07), including whether existing customer data, legacy plant records, or external GIS data must be imported at launch.

## 17. Quality, Testing, and Conformance

### 17.1 Test Strategy

The future implementation must include, as applicable:

- Unit tests for domain rules.
- Integration tests for database constraints and transactions.
- Contract tests for domain APIs.
- Tenant-isolation tests.
- Temporal and concurrency tests.
- As-built apply and crash-recovery tests.
- Audit-integrity tests.
- End-to-end workflow tests.
- Security tests.
- Migration and restore tests.
- Performance tests against the validated scale envelope.

### 17.2 Required Evidence

No completion claim is valid without traceable evidence:

- Test commands and outputs.
- Migration execution results.
- Constraint verification.
- Tenant-isolation evidence.
- API contract verification.
- Acceptance-criteria mapping.
- Known limitations and deviations.

### 17.3 Conformance Checklist

The G2 review checklist is maintained in [`conformance-checklist.md`](conformance-checklist.md).

## 18. Architecture Decision Register

The proposed architecture decisions are recorded in [`decision-register.md`](decision-register.md) and in the ADR index under [`decisions/`](decisions/).

| ID | Decision | Prior review / decision | Status after correction |
|---|---|---|---|
| AR-01 | Modular monolith with explicit domain modules | ACCEPT | Accepted in review; final package review pending |
| AR-02 | PostgreSQL/PostGIS as system of record | ACCEPT | Accepted in review; final package review pending |
| AR-03 | Eleven active domains; D06 retired; D05 owns Fiber Plant & Connectivity | AMEND | FM-ARCH-007 amendment received conditional Chief Architect acceptance; AC-01/AC-02 documented; joint review pending |
| AR-04 | Contract-mediated access plus narrow cross-domain FK allowlist | AMEND | Amended for audit and historical references; final review pending |
| AR-05 | Shared ACID unit of work for synchronous domain contracts | ACCEPT WITH CONDITIONS | Conditions: as-built recovery contract and declared event loops |
| AR-06 | Current/historical endpoint claims; future intent in plan versions | ACCEPT | Accepted in review; final package review pending |
| AR-07 | Scope revisions plus per-entity versions for concurrency | ACCEPT | Accepted in review; final package review pending |
| AR-08 | As-built approval separate from operational acceptance | ACCEPT WITH CONDITIONS | Conditions: attempt identity, commit outcome, verification recovery |
| AR-09 | Same-transaction fail-closed critical audit with hash chain | ACCEPT WITH CONDITIONS | Conditions: D11 has no tenant/actor FKs and survives tenant lifecycle |
| AR-10 | Keycloak provisional default; managed OIDC permitted for SaaS | PROVISIONALLY ACCEPT | Conditional on operational verification and PO-06 |
| AR-11 | Active and passive equipment/physical-port inventory in D04; fiber connectivity and tracing in D05 | PROPOSED | Alternative A recommended by FM-ARCH-007; not approved |
| AR-12 | D01 critical audit via D11; D11 tenant/platform audit scopes | Chief Architect authorized for Phase 00 G2 design | ADR-0012 recorded; Master Architecture and G2 remain not approved |

These are review dispositions, not final Master Architecture approval. Implementation remains prohibited.

## 19. Risks and Limitations

### 19.1 Blocking Gaps

| ID | Gap | Impact | Owner |
|---|---|---|---|
| BLK-01 | Approved G1 Master Roadmap artifact missing | Exact phase traceability and approval status cannot be verified | Product Owner / Architect AI |
| BLK-02 | G2 phase design not approved | Implementation cannot begin | Product Owner |
| BLK-03 | Scale envelope unvalidated | Performance commitments cannot be made | Architect AI / Coding AI |
| BLK-04 | Product policy decisions open | Licensing, retention, residency, RPO/RTO, and migration scope remain undefined | Product Owner |
| BLK-05 | Keycloak operational verification pending | Deployment default remains provisional | Architect AI |
| BLK-06 | PostGIS/extension licensing review pending | Distribution and support model may be affected | Product Owner / Legal |
| BLK-07 | G1 roadmap artifact missing from repository | G1 approval is confirmed in the FM-ARCH-007 conversation, but artifact-level capability/phase traceability cannot be verified | Product Owner / Architect AI |
| BLK-08 | Existing v1.1 D05 passive equipment/port data ownership needs a G2 migration decision | Avoids duplicate authority and preserves existing records when D04 physical inventory is introduced | Product Owner / Architect AI |

### 19.2 Architectural Risks

| ID | Risk | Mitigation |
|---|---|---|
| RISK-01 | Hidden domain coupling in a modular monolith | Dependency manifest, contract tests, architecture review |
| RISK-02 | Cross-tenant references through missing composite constraints | Composite tenant FK rules, isolation tests |
| RISK-03 | Temporal claim overlap corrupts current state | Partial unique and exclusion constraints, concurrency tests |
| RISK-04 | As-built retry duplicates plant changes | Idempotent apply, commit markers, recovery tests |
| RISK-05 | Audit loss on critical operations | Same-transaction fail-closed audit |
| RISK-06 | Licensing coupled to operational tenant lifecycle | Opaque tenant reference and contract validation |
| RISK-07 | Premature microservice extraction | Modular monolith until measured need |
| RISK-08 | Unvalidated scale assumptions become commitments | Explicit assumption labeling and benchmark gates |
| RISK-09 | Deployment complexity for air-gapped identity | Keycloak provisional default and deployment validation |
| RISK-10 | Architecture document mistaken for approval | Persistent review-candidate status and gate checks |
| RISK-11 | D04/D05 equipment or port ownership drifts during phase design | Ownership matrix, dependency manifest, and conformance checklist |
| RISK-12 | Event feedback loop becomes an unbounded command cycle | Declared loop controls, idempotent consumers, attempt-bound verification |
| RISK-13 | Audit evidence couples to mutable tenant or principal records | Opaque immutable D11 references and no cross-domain FKs |
| RISK-14 | D04 equipment retirement strands live D05 connections | D05-orchestrated shared transaction, D04 RESTRICT FK, lifecycle contract, critical audit |
| RISK-15 | Splitter-port assignments conflict across active mapping groups | Cross-role per-port exclusivity, temporal non-overlap constraints, serialized mapping-group transaction |
| RISK-16 | A physical trace is misinterpreted as service or optical feasibility | Trace contract explicitly reports physical topology only; separate verification evidence required |

### 19.3 Known Limitations

- The exact database schema is not defined.
- The exact API contracts are not defined.
- The exact frontend workflows are not defined.
- The initial migration scope is not decided.
- Existing D05 passive equipment and port representation requires a G2 migration/compatibility design before implementation.
- Optical loss calculation, wavelength engineering, device configuration, provisioning, monitoring, and service activation are outside this v1.0 requirement and amendment.
- The legal and commercial policy parameters are not decided.
- No performance benchmark has been executed.
- The repository has no application implementation.

## 20. G1 Traceability and Next Gates

### 20.1 G1 Traceability Status

The Product Owner confirms G1 approval in the FM-ARCH-007 project conversation. The authoritative approved Master Roadmap artifact is still absent from the repository. Therefore approval is reported as conversation-confirmed, while capability-to-phase mapping, artifact version, and roadmap-level acceptance evidence remain **UNVERIFIED**. The gap register is in [`g1-traceability.md`](g1-traceability.md); no roadmap content is invented or backdated.

### 20.2 Next Gate Sequence

1. Product Owner, Chief Architect, and Coding AI complete the joint review of the v1.2 package, including the recorded AC-01/AC-02 clarifications.
2. Product Owner supplies the already-approved G1 roadmap artifact to permit trace reconciliation.
3. Architect AI and Product Owner resolve or explicitly defer the existing material Product Owner decisions.
4. G1 traceability is reconciled against the artifact; no new G1 approval is implied by this amendment.
5. The relevant phase is defined and collaboratively designed; G2 approval is recorded.
6. Only then may implementation be separately authorized.

### 20.3 Current Disposition

**REVIEW CANDIDATE — FM-ARCH-006 CORRECTIONS AND FM-ARCH-007 AMENDMENT APPLIED; NOT APPROVED.**

No implementation is authorized by this document.
