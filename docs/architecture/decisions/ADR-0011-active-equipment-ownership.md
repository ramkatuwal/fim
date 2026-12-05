# ADR-0011: Active Network Equipment and Optical Port Ownership

**Status:** PROPOSED — FM-ARCH-007 REVIEW CANDIDATE; NOT APPROVED

**Date:** 2026-10-31

**Supersedes:** None (new decision for FM-ARCH-007)

## 1. Context

The Product Owner has confirmed a mandatory FiberMap v1.0 requirement:

> FiberMap must identify individual optical ports on active network devices and trace fiber connectivity to and from those ports.

This includes OLTs, Ethernet switches, routers, ONTs/ONUs, and other relevant fiber-connected active equipment.

The current architecture (v1.1) explicitly leaves "Active network equipment" and "Customer premises equipment" as unassigned in the ownership matrix (see [`ownership-matrix.md`](../ownership-matrix.md), Section 4). The D04/D05 boundary defines fiber-specific equipment (closures, splitters, patch panels, optical ports) as D05-owned, but does not address active devices with optical interfaces.

## 2. Decision

We recommend **Alternative A** from the FM-ARCH-007 alternatives analysis for joint review:

- **D04 Physical Infrastructure** owns the authoritative physical identity, specifications, installation, and lifecycle of active and passive equipment and their physical ports, including active-device optical ports and the physical identity of ODF, patch-panel, and splitter interfaces.
- **D05 Fiber Plant & Connectivity** owns all fiber connectivity relationships involving active-device optical ports, including port-to-fiber connections, splice relationships, and end-to-end fiber tracing.

D05 remains the owner of logical splitter input/output mapping groups, fiber strand endpoints, connection occupancy, and optical branch traversal. This distinguishes a physical interface (D04) from the fiber connection or mapping that uses it (D05).

### 2.1 D04 Responsibilities (Extended)

D04 owns:

- Active and passive equipment records: OLT, switch, router, ONT/ONU, optical distribution frame, patch panel, splitter housing/module, and other relevant fiber-connected equipment types
- Equipment identity: manufacturer, model, serial number, asset identifier, lifecycle status
- Equipment installation: physical location, rack/shelf/chassis/slot/card/module hierarchy where applicable
- Physical port identity: port name, interface identifier, port type, connector type, physical specifications for active and passive equipment
- Optical interface capability: wavelength, fiber mode, interface characteristics when known
- Equipment and port retirement and replacement
- Stable identifiers and read/validation contracts for D05

D04 does **not** own:

- Fiber strand connectivity
- Splice, patch, and termination connection records
- Connection occupancy
- Optical splitter routing relationships
- End-to-end fiber tracing results
- Active-device configuration, provisioning, monitoring, or traffic telemetry

### 2.2 D05 Responsibilities (Extended)

D05 owns all fiber connectivity involving active-device optical ports:

- Fiber strand endpoints that terminate at active-device optical ports
- Splices, patches, terminations, and connection claims involving active ports
- Port occupancy and connection constraints for active ports
- Splitter optical input/output relationships (unchanged)
- End-to-end fiber tracing including active-device endpoints
- Connectivity history and change validation for active port connections
- Connectivity impact analysis

D05 references authoritative D04 equipment and port identities through contracts — it does not maintain a competing physical port inventory.

## 3. Alternatives Considered

### Alternative A: D04 owns physical equipment and ports; D05 owns connectivity (RECOMMENDED)

**Pros:**
- Clear host/hosted separation: D04 owns the physical device (host), D05 owns the connectivity (hosted relationship)
- Extends the physical-inventory/connection distinction consistently across active and passive equipment
- No new domain required
- Tenant isolation through existing D04/D05 composite tenant rules
- Active equipment lifecycle naturally fits D04's physical asset model
- Optical port specifications (wavelength, mode, connector) are physical characteristics

**Cons:**
- Physical port inventory moves from the v1.1 D05 model to D04; D05 retains connectivity claims, occupancy, splitter mapping, and traversal
- Requires explicit contract for D05 to validate port eligibility before creating connections

**Mitigation:** The ownership matrix explicitly assigns physical equipment/port identity to D04 and connectivity/mapping to D05. D05 uses D04 validation contracts and an allowlisted composite-tenant FK for current connection integrity; neither mechanism grants D05 write authority over D04.

### Alternative B: D04 owns equipment; D05 owns all fiber-related ports

**Pros:**
- Keeps physical optical-port inventory in D05 (consistent with v1.1)

**Cons:**
- Active and passive physical port identity (name, interface ID, physical specs) is a property of the equipment, not the fiber plant
- D05 would own the *physical identity* of ports on devices it doesn't own
- Creates ambiguity: does D05 own the ONT's optical port physical specifications?
- Equipment replacement requires coordinated D04+D05 port recreation
- Violates single-authoritative-owner principle for equipment identity

### Alternative C: Separate active-network equipment domain

**Pros:**
- Clean separation of active equipment concerns

**Cons:**
- Unnecessary domain proliferation for v1.0 scope
- Adds cross-domain complexity without clear benefit
- Active equipment is physical infrastructure — naturally belongs in D04
- The mandatory requirement is tracing, not full network management
- No Product Owner requirement for separate domain

## 4. Consequences

### Positive

- Active equipment and ports are first-class physical inventory entities
- End-to-end fiber tracing from active device ports is architecturally supported
- Existing 11-domain model preserved
- D04/D05 boundary remains clean: physical host vs. fiber connectivity
- Tenant isolation through existing composite tenant constraints
- Adds a specific allowlisted D05-current-connectivity to D04-physical-port FK under the existing physical-infrastructure reference class

### Negative / Risks

- The v1.1 ownership boundary is amended: D04 owns physical port inventory for active and passive equipment; D05 owns logical connectivity, splitter mapping, occupancy, and traversal. Existing schemas would require a G2 migration/compatibility design, which is not specified here.
- D05 must validate active port eligibility via D04 contract before creating connections
- Optical-capable equipment retirement/replacement is initiated only through D05's orchestrator, avoiding a reverse synchronous D04-to-D05 dependency
- Historical port references must be preserved per the immutable reference contract

### Neutral

- No SNMP discovery, provisioning, or monitoring in scope (explicitly out of scope per FM-ARCH-007 Section 6)
- Import/export through existing D09 interoperability architecture

## 5. Implementation Notes (for G2)

- D04 equipment model supports both simple standalone devices and modular chassis/slot/card hierarchies
- Optical port attributes include: port_name, interface_id, port_type, connector_type, wavelength_nm, fiber_mode, direction (tx/rx/bidi), lifecycle_status
- D04 provides contract: `validate_port_for_connectivity(port_id, tenant_id)` → eligible/ineligible with reason
- D05 current connectivity uses a composite-tenant FK to D04 physical ports plus D04 eligibility validation; the FK is RESTRICT and port/equipment identity is retired, never hard-deleted while referenced.
- Historical D07/D08 port references remain immutable identifiers plus validated snapshots, with no FK.
- Any D04 equipment/port lifecycle change capable of invalidating D05 connectivity is initiated through D05, even without known live claims. D05 checks/removes/replaces connectivity and invokes the D04 owner contract in one shared transaction; D04 public APIs/imports/admin/bulk operations cannot bypass it, and D04 does not synchronously call D05.
- Active device tracing contract defined in new specification document

## 6. FM-ARCH-007 Final Review Conditions (AC-01 / AC-02)

The Chief Architect's independent review outcome is **ACCEPTED WITH TWO DOCUMENTATION CONDITIONS**. This is an architecture review outcome, not final Master Architecture approval; the overall package remains **REVIEW CANDIDATE — NOT APPROVED** pending joint Product Owner, Chief Architect, and Coding AI review.

- **AC-01 — Retirement enforcement:** Every D04 lifecycle transition capable of invalidating D05 connectivity or endpoint interpretation must pass through D05-coordinated owner contracts. D04 public APIs, administration, imports, scheduled operations, and bulk jobs cannot bypass the coordinator or directly mutate protected D04 state. D05 claims, D04 owner state, authorization, and D11 audit are atomic and fail-closed. Detailed rules are in [`../domains/D04-physical-infrastructure.md`](../domains/D04-physical-infrastructure.md) and [`../domains/D05-fiber-plant-connectivity.md`](../domains/D05-fiber-plant-connectivity.md).
- **AC-02 — Splitter reverse tracing:** Reverse traversal from output to input reports physical topology only, not reverse optical propagation. Valid same-group output convergence is distinguished from ambiguous routes/conflicting claims, and branch identity/order is deterministic. Detailed rules are in [`../active-device-tracing-contract.md`](../active-device-tracing-contract.md) and [`../splitter-integrity-specification.md`](../splitter-integrity-specification.md).

## 7. Traceability

- FM-ARCH-007 Sections 3, 4, 5, 6
- Ownership matrix updates
- Active-device endpoint and tracing contract specification
- Dependency manifest updates
- Alternative assessment in FM-ARCH-007 Section 11
