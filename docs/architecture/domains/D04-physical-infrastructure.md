# D04 — Physical Infrastructure Domain Specification

**Status:** REVIEW CANDIDATE — FM-ARCH-007; NOT APPROVED
**Parent:** [Master Architecture v1.2](../FM-ARCH-004-master-architecture-v1.2.md)
**Authority:** D04 owns physical equipment and physical-port identity; this document is architectural, not an implementation schema.

## 1. Purpose and boundary

D04 is the authoritative inventory for physical facilities, equipment, equipment installation, and physical ports. It includes active network equipment and passive equipment used in fiber networks. D04 owns what the physical object is, where it is installed, its physical specifications, and its lifecycle. D05 owns relationships that connect fiber to those ports and the topology derived from those relationships.

Manual registration, identification, search, authorized lifecycle change, and stable external import/export mapping are in scope. Automated discovery and device management are not.

D04 MUST NOT own fiber strands, splice/patch/termination connections, connection occupancy, splitter routing/mapping groups, fiber traces, service activation, or device configuration/monitoring/telemetry.

## 2. Architectural entity concepts

Equivalent normalized or aggregate models may be selected in G2; these concepts do not prescribe final DDL.

| Concept | D04 authority |
|---|---|
| Equipment type | Categorization, capabilities, optional hierarchy rules |
| Manufacturer/model | Manufacturer, model, product family, physical/optical capability descriptions |
| Equipment | Stable global identity, tenant ownership, serial, asset tag, lifecycle state, type |
| Installation | Tenant-scoped placement, installed-at/removed-at history, host/location references |
| Component position | Optional chassis, shelf, slot, card, module hierarchy; omitted for standalone devices |
| Physical port | Stable identity, equipment owner, port label/interface ID, type, connector, direction, physical specs, lifecycle |
| Optical capability | Optional known wavelength(s), fiber mode, optical interface attributes and provenance |
| Replacement relation | Historical predecessor/successor identities; no identifier reuse |

Supported equipment types include OLT, Ethernet switch, router, ONT/ONU, ODF, patch panel, splitter housing/module, and other relevant active/passive fiber-connected equipment. This inventory does not imply configuration, provisioning, monitoring, or traffic management.

Equipment and ports have stable identifiers that are never reused. Device serials and customer asset identifiers are attributes, not primary identifiers, and may be absent or duplicated subject to tenant policy. Simple standalone units are valid; modular chassis hierarchy is optional.

## 3. Tenant and identity model

Tenant-owned equipment and ports carry the owning tenant context. Globally unique identifiers do not authorize cross-tenant reads or writes. Every D04 contract request and response is tenant-scoped and authorized through D02. Any cross-domain current reference carries tenant identity and is protected by a composite FK where allowed. A device may have a globally unique opaque ID while the authoritative relationship remains `(tenant_id, id)`.

No physical record is made global merely because manufacturer/model data is shared. Reusable catalogue data may be shared only as a non-tenant-owned reference dataset with explicit provenance; tenant equipment instances remain tenant-owned.

## 4. Port contract to D05

D04 exposes read/validation contracts such as:

- `getEquipment(equipmentId, tenantContext)` — stable identity, type, lifecycle, installation summary, entity version.
- `getPort(portId, tenantContext)` — stable port/equipment identity, type, connector, optical capabilities, lifecycle, tenant, versions.
- `validatePortForConnectivity(portId, tenantContext, expectedVersion)` — eligible/ineligible plus reason and version token.
- `transitionPhysicalAssetLifecycle(assetOrPortId, targetState, expectedVersion, operationContext)` — conceptual D04 owner-contract operation for lifecycle transitions. If equipment, a port, installation, location, or a changed attribute can invalidate a D05 connectivity record, it is callable only inside the D05-coordinated shared transaction and requires D05's transaction-scoped impact-clearance context.

Eligibility requires: same tenant; active equipment and port lifecycle; port is an optical-capable interface (not inferred from a label); no incompatible or reserved physical function; and caller authorization. Unknown wavelength, fiber mode, connector, or interface characteristics produce `unknown` capability, not an invented compatible value. D05 separately enforces connection occupancy and topology rules.

D04 contracts never create or mutate D05 connectivity. D05 may not write D04 tables directly. A database FK from D05 current connectivity to a D04 port is referential integrity only and is not a write grant.

## 5. Lifecycle, retirement, replacement

Lifecycle states include at minimum proposed, installed/active, restricted, retired, and replaced (exact enum and transitions remain G2 design). Retirement does not hard-delete equipment or ports and does not reuse identifiers. Installed equipment cannot be retired while current D05 connections remain.

For enforcement, a **D05-referenceable D04 entity** is any D04 equipment, physical port, or host/support/location entity currently referenced by D05, plus any entity or attribute whose lifecycle/change can invalidate D05 connectivity or endpoint interpretation. G2 must maintain an explicit classification of connectivity-relevant D04 transitions. When impact is unknown or the classification is incomplete, D04 fails closed and requires D05 coordination.

The authorized retirement/replacement flow is D05-orchestrated to keep the synchronous graph acyclic:

1. D05 validates tenant, authorization, expected revisions, and all affected current claims.
2. D05 disconnects or reroutes the affected connections and records their history.
3. D05 invokes D04's lifecycle transition contract in the same ACID transaction; D04 enforces ownership and expected version.
4. D11 critical audit is appended in the same transaction; event publication follows the outbox.
5. Any failure rolls back the complete transition. No D04-to-D05 synchronous callback occurs.

Every lifecycle transition of a D05-referenceable D04 entity that could invalidate connectivity—including retirement, replacement, removal, relocation, disabling, or a connectivity-relevant capability/installation change—must pass through the D05-coordinated owner-contract workflow. This applies even if D04 cannot see an active claim or believes the object is unused. D04 validates the tenant, authorization, expected version, and transaction-scoped D05 impact-clearance context, then changes only its own record. D04 has no synchronous dependency on or callback to D05.

This restriction is enforced across every mutation channel: D04 public lifecycle APIs do not directly perform protected transitions; administrative tools, imports, scheduled jobs, and bulk operations cannot call an alternate write path or mint clearance. They must submit the affected operation to the D05 coordinator, which performs impact validation and invokes the D04 owner contract. Bulk requests preflight their complete declared operation set and commit each declared atomic unit with D05 claims, D04 state, and D11 audit in the same transaction; partial D04-first updates followed by asynchronous reconciliation are prohibited. Authorization is checked at D05 and D04 boundaries; D11 critical audit remains same-transaction and fail-closed. The exact unforgeable clearance/transaction-context mechanism is for G2.

Replacement creates new equipment/port identities and an explicit predecessor/successor relation. It never mutates an old port identifier to mean new hardware. Historical connection and plan/maintenance references continue to identify the retired port.

## 6. Cross-domain references and guarantees

| Reference | Owner | Isolation/integrity | Lifecycle/history |
|---|---|---|---|
| D05 current connection -> D04 port | D04 owns target; D05 owns reference edge | Composite tenant FK, `RESTRICT`; D04 eligibility contract | Port retired, not deleted; current connection must be removed atomically before retirement |
| D05 splitter mapping -> physical port | D04 owns target; D05 owns mapping | Tenant-scoped D04 contract; current mapping reference governed by allowlist and group constraints | Mapping assignments temporal; port identity retained |
| D07/D08 historical target -> D04 equipment/port | D04 owns target; D07/D08 own historical snapshot | Opaque immutable reference; no FK | Durable target ID/version and validated snapshot/hash |
| D04 installation -> D03 place | D03 owns place; D04 owns installation | Existing approved composite tenant FK/contract | RESTRICT; retain location history as required |

No delete cascade is permitted. Stable global IDs do not replace tenant checks. Optimistic entity versions and shared-transaction locking protect lifecycle/connection races. Audit of equipment, port, installation, replacement, and lifecycle changes is critical and fail-closed.

## 7. D07, D08, and D09 integration

- **D07:** plan versions may snapshot proposed equipment/port identifiers and specifications using validated immutable references. As-built application creates/changes D04 inventory and D05 connections only through the owners' contracts and in one approved transaction. Proposal/approval is not an active inventory or operational connection.
- **D08:** may report equipment/port failure, request inspection/replacement, and obtain D05 impact analysis. It never edits D04/D05 master records directly.
- **D09:** imports/exports stable equipment and port identifiers with deterministic idempotency/conflict behavior. Imports call D04 contracts for physical inventory and D05 contracts for connectivity; no direct table write. External IDs map through D09 and never replace FiberMap identity.
- **D11:** equipment and connectivity mutations require same-transaction critical audit. D11 stores immutable actor/tenant references without FKs.

## 8. Exclusions and decisions deferred to G2

SNMP discovery, configuration management, provisioning, subscriber/CRM/billing data, monitoring, live optical-power data, traffic telemetry, and automated service assurance are excluded. G2 must determine detailed entity schema, attribute units/provenance, API payloads, permissions, import conflict policy, D05 port reference constraints, and compatibility/migration from v1.1 D05 passive-port records to D04-owned physical port inventory.
