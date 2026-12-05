# FiberMap Domain Catalogue

**Status:** REVIEW CANDIDATE — FM-ARCH-006 CORRECTIONS AND FM-ARCH-007 AMENDMENT; NOT APPROVED

**Parent document:** [`FM-ARCH-004-master-architecture-v1.2.md`](FM-ARCH-004-master-architecture-v1.2.md)

## 1. Purpose

This catalogue defines the proposed active domains, their authoritative responsibilities, and their boundary rules. It is a review artifact, not an implementation specification.

## 2. Active Domain Summary

| ID | Domain | Status | Primary Owner of |
|---|---|---|---|
| D01 | Identity | Active | Principal and external identity mapping |
| D02 | Organizations & Access | Active | Tenant, organization, membership, roles, access grants |
| D03 | Geospatial | Active | Place, address, boundary, and spatial reference data |
| D04 | Physical Infrastructure | Active | Physical identity, installation, lifecycle, and ports of active/passive equipment; facilities and supporting assets |
| D05 | Fiber Plant & Connectivity | Active | Fiber cable/strand, connection claims, splitter mappings, topology, physical tracing, and connectivity history |
| D06 | Retired | Retired | No active ownership |
| D07 | Planning & Construction | Active | Plan versions, construction work, as-built proposal and application |
| D08 | Maintenance | Active | Fault, inspection, maintenance work, repair, and maintenance history |
| D09 | Interoperability | Active | Integration definitions, mappings, jobs, and external message handling |
| D10 | Licensing | Active | Entitlements, feature grants, usage metering, subscription state |
| D11 | Audit | Active | Tenant/platform audit scopes, integrity chains, checkpoints, verification |
| D12 | Platform Administration | Active | Platform configuration, feature flags, job scheduling, operational controls |

## 3. Domain Definitions

### D01 — Identity

**Purpose:** Represent authenticated principals and map them to external identity-provider subjects without owning tenant membership or business authorization.

**Authoritative data:**

- Principal identifier.
- External identity-provider subject mapping.
- Authentication metadata required for principal lifecycle.
- Principal status relevant to authentication.

**Allowed dependencies:** D11 only for same-transaction critical audit of principal lifecycle and identity-mapping changes.

**Uses references from:** Not applicable.

**Must not own:**

- Tenant or organization membership.
- Roles or access grants.
- Business resource authorization.
- Customer profile data owned by another domain.

**Boundary notes:**

- A principal may be known to multiple tenants through D02 memberships.
- D01 does not decide whether a principal may act in a tenant.
- Historical audit actor references are immutable identifiers, not mutable profile joins.
- D01 does not depend on tenant/business domains; D11 append is a one-way audit contract and D11 never calls back into D01.

### D02 — Organizations & Access

**Purpose:** Own tenants, organization structure, membership, roles, permissions, and access scopes.

**Authoritative data:**

- Tenant.
- Organization unit.
- Membership.
- Role and permission definitions.
- Role assignment.
- Access grant and resource scope assignment.

**Allowed dependencies:** D01, D11.

**Uses references from:** D01 principal.

**Must not own:**

- Authentication credentials or external identity mappings.
- Fiber, physical infrastructure, or maintenance business records.
- License entitlement or usage metering.
- Audit evidence.

**Boundary notes:**

- D02 is the authority for tenant membership and access policy assignment.
- Domain modules enforce resource-level authorization using D02 decisions.
- Tenant deletion or archival is a high-risk operation requiring explicit authorization.

### D03 — Geospatial

**Purpose:** Provide tenant-scoped geospatial reference data and spatial validation services used by other domains.

**Authoritative data:**

- Place and address reference.
- Administrative boundary reference.
- Coordinate reference system metadata.
- Geospatial validation rules and shared spatial reference records.

**Allowed dependencies:** D02, D11.

**Uses references from:** D02 tenant.

**Must not own:**

- All domain geometry by convenience.
- Fiber plant records.
- Physical infrastructure business records.
- Planning, construction, or maintenance state.

**Boundary notes:**

- Domain-owned geometry remains owned by the business domain that needs it.
- D03 provides shared reference and validation, not hidden ownership of every spatial column.
- Cross-domain spatial references must follow the approved FK allowlist.

### D04 — Physical Infrastructure

**Purpose:** Own physical sites, facilities, active and passive equipment identity, equipment installation, physical-port inventory, and supporting infrastructure.

**Authoritative data:**

- Site, building, floor, room, rack, cabinet, duct, pole, trench, power, environmental, and mounting assets.
- Active equipment such as OLT, Ethernet switch, router, and ONT/ONU; passive equipment such as ODF, patch panel, closure, and splitter hardware.
- Manufacturer/model, serial/asset identifiers, equipment type, physical and known optical specifications, lifecycle.
- Installation/location and optional chassis/shelf/slot/card/module hierarchy; standalone devices are supported.
- Stable physical port identity, interface/port name, type, connector, physical specifications, optical capabilities when known, and lifecycle.

**Allowed dependencies:** D02, D03, D11. D04 has no synchronous D05 dependency.

**Uses references from:** D02 tenant; D03 place.

**Must not own:** fiber cable/strand topology, splice/patch/termination connection records, connection occupancy, splitter mapping groups/routing, trace results, active-device configuration/provisioning/monitoring/telemetry, planning versions, maintenance tickets, or license entitlements.

**Boundary notes:**

- D04 owns physical equipment and port identity; D05 owns fiber connection and mapping relationships that use them.
- D05 uses D04 validation contracts and allowlisted current-port integrity references, never direct D04 writes.
- Retirement/replacement of connected equipment is D05-orchestrated through D04's owner contract in a shared transaction; D04 does not call D05 synchronously.
- D07/D08 retain immutable historical references and validated snapshots, not mutable-target FKs.
- See [`domains/D04-physical-infrastructure.md`](domains/D04-physical-infrastructure.md) and [`ownership-matrix.md`](ownership-matrix.md).

### D05 — Fiber Plant & Connectivity

**Purpose:** Own operational fiber plant, connectivity relationships, splitter mapping, physical topology traversal, trace results, and connectivity history.

**Authoritative data:**

- Fiber cable, strand, strand endpoint, splice, and fiber connection claims.
- Patch, termination, and occupancy relationships using D04 physical ports.
- Splitter mapping group/version, one input-to-many-output assignments, branch traversal, and mapping history.
- Current/historical connectivity claims, endpoint topology, trace and impact-analysis results.

**Allowed dependencies:** D02, D03, D04, D11.

**Uses references from:** D02 tenant; D03 place; D04 physical equipment and ports via contracts and explicit allowlist.

**Must not own:** physical equipment/port identity or specifications, physical installation/lifecycle, plan versions/construction work, maintenance tickets, license entitlements, or identity/access policy.

**Boundary notes:**

- D05 is the sole owner of Fiber Plant & Connectivity after D06 retirement.
- D04 owns active and passive equipment plus physical ports. D05 owns connection claims, occupancy, splitter mapping groups, route traversal, and traces.
- D05 validates D04 port tenant, existence, optical eligibility, and lifecycle before connection; current references are composite-tenant and RESTRICT.
- D05 coordinates all D04 lifecycle transitions capable of invalidating connectivity through D04 owner contracts within a shared transaction; public API/import/admin/bulk bypass is prohibited, with no reverse D04->D05 dependency.
- D07 orchestrates as-built application through D05 contracts; D05 coordinates D04 mutations as applicable.
- D05 geometry remains domain-owned; D03 provides shared geospatial reference.
- See [`domains/D05-fiber-plant-connectivity.md`](domains/D05-fiber-plant-connectivity.md), [`active-device-tracing-contract.md`](active-device-tracing-contract.md), and [`splitter-integrity-specification.md`](splitter-integrity-specification.md).

### D06 — Retired

**Status:** Permanently retired.

**Authoritative data:** None.

**Allowed dependencies:** None.

**Boundary notes:**

- D06 must not be reintroduced without Architect AI review and Product Owner approval.
- Any legacy D06 reference requires an explicit migration or compatibility decision.
- Historical references, if they exist, must be documented and preserved according to an approved retention rule.

### D07 — Planning & Construction

**Purpose:** Own planning intent, construction execution records, as-built proposals, and the orchestration state for applying as-built changes.

**Authoritative data:**

- Plan.
- Plan version.
- Proposed future fiber and physical state.
- Proposed active/passive equipment and port references, planned connections, and splitter mapping intent (not operational D04/D05 state).
- Proposed active/passive equipment and port references, planned connections, and splitter mapping intent (not operational D04/D05 state).
- Construction work or work package.
- As-built proposal.
- As-built approval.
- As-built application attempt and verification state.

**Allowed dependencies:** D01, D02, D03, D04, D05, D11.

**Uses references from:** D01 actor identifiers; D02 tenant; D03, D04, and D05 through validated immutable references and snapshots.

**Must not own:**

- Current operational plant records.
- Current connectivity claims.
- Physical site master data.
- Maintenance records.
- Audit evidence.
- License entitlement.

**Boundary notes:**

- Future intent lives in plan versions and is not a current operational claim.
- As-built approval is not operational acceptance.
- Application to plant is executed through D05 contracts.
- D07 persists application attempts and commit markers for idempotent recovery.
- D07 stores immutable target references and validated snapshots for D03/D04/D05 scope; it does not use cross-domain FKs to mutable business targets.
- D07 may consume D05 plant events only to update its own application/verification state, never to reapply an as-built automatically.
- The recovery contract is defined in [`as-built-recovery-contract.md`](as-built-recovery-contract.md).

### D08 — Maintenance

**Purpose:** Own maintenance demand, inspection, fault, repair, and preventive maintenance history.

**Authoritative data:**

- Fault or incident record.
- Inspection record.
- Maintenance ticket or work order.
- Repair action and outcome.
- Preventive maintenance schedule and history.
- Equipment/port failure, replacement request, and connectivity-impact context obtained through owner contracts.

**Allowed dependencies:** D01, D02, D03, D04, D05, D11.

**Uses references from:** D01 actor identifiers; D02 tenant; D03, D04, and D05 through validated immutable references and snapshots.

**Must not own:**

- Fiber plant master data.
- Physical infrastructure master data.
- Planning versions or as-built proposals.
- License entitlement.
- Audit evidence.

**Boundary notes:**

- Maintenance may request changes through D05 or D04 contracts.
- Maintenance history must not silently overwrite plant history.
- A maintenance action with operational plant impact requires the owning domain's change path.
- D08 stores immutable target references and validated snapshots for D03/D04/D05 targets; it does not use cross-domain FKs to mutable business targets.
- D08 may consume D05 plant events only to update its own maintenance context; it must not automatically reopen or reissue a plant change.

### D09 — Interoperability

**Purpose:** Own external integration configuration, mappings, import/export jobs, and message handling.

**Authoritative data:**

- Integration definition.
- External system mapping.
- Import/export job.
- Event subscription.
- External message delivery state.
- Idempotency record for integration operations.
- Stable external mappings and import/export jobs for equipment, physical ports, connections, and splitter mappings through D04/D05 contracts.

**Allowed dependencies:** D01, D02, D03, D04, D05, D07, D08, D10, D11.

**Uses references from:** Domain contracts and external identifiers; D02 tenant.

**Must not own:**

- Domain business records.
- Current plant or infrastructure state.
- Access policy.
- License entitlement.
- Audit evidence.

**Boundary notes:**

- D09 must not write directly into domain tables.
- External identifiers must be mapped to domain records through contracts.
- Integration failures must not corrupt domain state.
- Imported data must pass domain validation and authorization.

### D10 — Licensing

**Purpose:** Own commercial entitlements, feature grants, usage metering, and subscription state.

**Authoritative data:**

- License entitlement.
- Feature grant.
- Usage meter and usage record.
- Subscription state.
- Enforcement decision inputs.

**Allowed dependencies:** D11.

**Uses references from:** Opaque tenant reference only.

**Must not own:**

- Tenant master data.
- Organization or membership data.
- Operational fiber, infrastructure, planning, or maintenance data.
- Audit evidence.

**Boundary notes:**

- D10 must not have a direct foreign key to D02 tenant.
- Tenant reference validation occurs at the licensing contract boundary.
- Licensing records must remain valid independently of operational tenant data lifecycle.
- Suspended, archived, or externally managed tenant states must be representable.

### D11 — Audit

**Purpose:** Own immutable audit evidence and integrity verification for tenant and platform scopes.

**Authoritative data:**

- Audit event.
- Opaque `TENANT`/`PLATFORM` scope and per-scope sequence.
- Hash chain metadata.
- Signed checkpoint.
- Verification result.

**Allowed dependencies:** None.

**Uses references from:** Opaque immutable tenant/platform-scope and actor identifiers supplied by callers; no foreign key to D01, D02, or any business domain.

**Must not own:**

- Mutable business state.
- Identity profile.
- Access policy.
- License entitlement.
- Integration configuration.

**Boundary notes:**

- Critical audit writes occur in the same transaction as the protected business change.
- D01 uses the one-way D11 append contract for critical principal lifecycle and identity-mapping changes; D11 never calls D01.
- Audit chain scopes are immutable `TENANT` or `PLATFORM` keys; platform events never use a fabricated tenant.
- Audit evidence must be append-only.
- Audit tenant and actor references are immutable identifiers, not foreign keys and not mutable joins.
- Audit retention is a Product Owner policy decision.
- Tenant-offboarding behavior must preserve audit evidence independently of D02 lifecycle.

### D12 — Platform Administration

**Purpose:** Own platform-level configuration and operational controls used by the application.

**Authoritative data:**

- Platform configuration.
- Feature flag.
- Job schedule and administrative job state.
- Operational control metadata.
- Administrative action metadata.

**Allowed dependencies:** D01, D02, D10, D11.

**Uses references from:** D01 principal; D02 tenant; D10 entitlement; D11 audit.

**Must not own:**

- Domain business records.
- Tenant membership or access grants.
- Fiber, physical, planning, maintenance, or licensing business data.
- Audit evidence.

**Boundary notes:**

- D12 may orchestrate administrative workflows but must invoke domain contracts for domain changes.
- Platform administration must not become a bypass around domain authorization.
- All security-sensitive administrative actions must be audited.

## 4. Cross-Domain Reference Summary

| Source Domain | May Reference | Reference Class | FK Allowed |
|---|---|---|---|
| D02 | D01 principal | Principal | Yes, explicit allowlist |
| D03 | D02 tenant | Tenant scope | Yes, explicit allowlist |
| D04 | D02 tenant | Tenant scope | Yes, explicit allowlist |
| D04 | D03 place | Geospatial | Yes, explicit allowlist |
| D05 | D02 tenant | Tenant scope | Yes, explicit allowlist |
| D05 | D03 place | Geospatial | Yes, explicit allowlist |
| D05 | D04 physical asset / physical port | Physical infrastructure / physical port reference | Yes, composite tenant + RESTRICT for current references; contract-mediated validation |
| D07 | D02 tenant | Tenant scope | Yes, explicit allowlist |
| D07 | D03 place / D04 asset / D05 plant | Immutable reference and validated snapshot | No FK |
| D08 | D02 tenant | Tenant scope | Yes, explicit allowlist |
| D08 | D03 place / D04 asset / D05 plant | Immutable reference and validated snapshot | No FK |
| D09 | D02 tenant | Tenant scope | Yes, explicit allowlist |
| D10 | Tenant | Opaque reference | No FK |
| D11 | Tenant and actor | Immutable audit reference | No FK |
| D12 | D02 tenant | Tenant scope | Yes, explicit allowlist |

The machine-readable allowlist is [`cross-domain-fks.yaml`](cross-domain-fks.yaml). It controls if this summary and the allowlist disagree.

## 5. Ownership Change Control

A change to any domain's authoritative ownership requires:

1. A written impact analysis.
2. Architect AI review.
3. Product Owner approval where business scope or policy changes.
4. Dependency manifest and FK allowlist updates.
5. Migration and compatibility assessment.
6. Audit and security impact assessment.
7. No silent reassignment of existing data ownership.
