# FiberMap Domain Ownership Matrix

**Status:** REVIEW CANDIDATE — FM-ARCH-006 CORRECTIONS AND FM-ARCH-007 AMENDMENT; NOT APPROVED

**Parent document:** [`FM-ARCH-004-master-architecture-v1.2.md`](FM-ARCH-004-master-architecture-v1.2.md)

**Correction:** FM-ARCH-006 / F-01

## 1. Purpose

This matrix resolves the boundary between D04 Physical Infrastructure and D05 Fiber Plant & Connectivity for active/passive equipment, physical ports, cable endpoints, connectivity claims, splitter mappings, and optical tracing.

The rule is simple: every business entity has exactly one authoritative owner. A domain may hold a reference, snapshot, or projection, but it may not hold a second authoritative record for the same entity.

## 2. Ownership Principles

1. **Single authoritative owner.** One domain owns the write model and lifecycle of each entity.
2. **Physical entity versus relationship.** D04 owns equipment identity, physical specifications, installation, lifecycle, and physical-port inventory for active and passive equipment. D05 owns fiber connections, occupancy claims, topology mappings, and traces that use those entities.
3. **D04 equipment includes active and passive equipment.** OLTs, switches, routers, ONTs/ONUs, ODFs, patch panels, splitter hardware, closures, and supporting physical assets are D04 physical inventory.
4. **D05 owns fiber topology.** Fiber cables/strands, splice/patch/termination connection records, splitter mapping groups/outputs, connection occupancy claims, cable endpoints, branch traversal, and connectivity history are D05 entities.
5. **No duplicate master record.** Equipment and physical ports are authoritative in D04; connection, mapping, occupancy, and trace state are authoritative in D05.
6. **History is retained by the domain that owns the history.** D07 and D08 retain immutable target references and validated snapshots for historical plans and maintenance records. They do not own current plant or physical master data.
7. **Connectivity is D05.** Port-to-port, strand, splice, splitter, and optical mapping relationships are owned by D05.
8. **Audit is D11.** Audit evidence is not a second business master record.

## 3. Entity Ownership Matrix

| Entity / concept | Authoritative owner | D04 responsibility | D05 responsibility | D07 / D08 responsibility | Boundary rule |
|---|---|---|---|---|---|
| Site | D04 | Owns site record and lifecycle | References site for placement | References site by snapshot where history requires | D05 does not own site master |
| Building, floor, room | D04 | Owns structure and location hierarchy | References host location | References by snapshot where required | D04 is the sole owner |
| Rack, cabinet, enclosure | D04 | Owns physical host/enclosure | References installation location | No master ownership | Equipment may be installed within it |
| Duct, pole, trench, conduit | D04 | Owns supporting infrastructure | References support asset | No master ownership | D05 may record fiber placement against D04 support |
| Power, environmental, mounting hardware | D04 | Owns physical equipment and condition | No ownership | No ownership | Not fiber-specific connectivity |
| Non-fiber physical equipment | D04 | Owns physical equipment record | No ownership | No ownership | Must not be repurposed as a fiber plant record |
| Non-optical physical interface | D04 | May own as a physical equipment attribute | No ownership | No ownership | Not a connectivity port |
| Active network equipment (OLT, switch, router, ONT/ONU) | D04 | Owns equipment identity, type, specifications, installation, lifecycle | References by D04 contract; owns connections to its ports | D07/D08 snapshot references | No configuration/provisioning/monitoring ownership |
| ODF, patch panel, splitter hardware, closure | D04 | Owns physical unit and equipment lifecycle | Owns fiber connection claims and splitter logical mapping | D07/D08 snapshot references | Physical equipment is distinct from fiber topology |
| Physical equipment port (active or passive) | D04 | Owns port ID, name/interface ID, type, connector, known optical characteristics, lifecycle | References port; owns occupancy claims and connection/mapping relationships | D07/D08 snapshot references | D04 owns physical identity; D05 owns use/relationship |
| Fiber cable sheath | D05 | Provides host route/support references | Owns cable record and lifecycle | References by snapshot for plans/maintenance | D04 does not own fiber cable |
| Fiber strand | D05 | No ownership | Owns strand record and lifecycle | References by immutable snapshot | D05 is the sole owner |
| Splice | D05 | No ownership | Owns splice record and relationships | References by snapshot | D05 is the sole owner |
| Fiber closure / splice closure | D04 | Owns physical identity, specs, installation, and lifecycle | Owns splice/strand connections and topology | References by snapshot | Physical unit vs. fiber splice relationships |
| Fiber termination panel / patch panel | D04 | Owns panel and physical port inventory | Owns patch/termination connection records using panel ports | References by snapshot | D04 physical ports; D05 connection records |
| Splitter map group/version | D05 | No ownership | Owns one-input/many-output optical mapping and history | References by snapshot | Group is logical mapping, not equipment |
| Splitter map output membership | D05 | No ownership | Owns output role/position and membership interval | References by snapshot | References D04 physical port |
| Splitter module / cassette | D04 | Owns physical unit and physical ports | Owns mapping group, branch semantics, connected topology | References by snapshot | D04 physical inventory; D05 logical fan-out |
| Physical optical port (active or passive equipment) | D04 | Owns stable identity, capabilities/specifications, installation, lifecycle | Owns connection occupancy/claims and use in splitter mapping | References by snapshot for plans/maintenance | Do not duplicate physical port master in D05 |
| Cable endpoint / termination | D05 | No ownership | Owns endpoint identity and termination relationship | References by snapshot | D05 is the sole owner |
| Connectivity claim | D05 | No ownership | Owns current and historical claims | Consumes claim state through contracts/events | D07 may propose future intent, not current claim |
| Splitter optical mapping | D05 | No ownership | Owns input/output memberships, temporal assignment, branch traversal | May propose planned mapping in plan versions | A physical port may be assigned to at most one active group across roles; one input fans out within that group |
| End-to-end physical trace result | D05 | No ownership | Computes ordered path/branch findings from a topology snapshot | May request proposed/as-built validation | Physical connectivity only; not service or optical feasibility |
| Plan / plan version | D07 | No ownership | No ownership | Owns plan intent and version history | Not an operational claim |
| Construction work / work package | D07 | No ownership | No ownership | Owns construction execution records | Not plant master data |
| As-built proposal / approval | D07 | No ownership | Consumes approved proposal through apply contract | Owns proposal, approval, and application state | Approval is not acceptance |
| Maintenance ticket / inspection / repair | D08 | No ownership | May receive plant-change commands | Owns maintenance records | D08 does not own plant master |
| Audit event | D11 | No ownership | Supplies audit evidence to D11 | Supplies audit evidence to D11 | D11 owns audit evidence only |

## 4. Equipment Ownership Rule

The word "equipment" is not a single ownership class.

| Equipment class | Owner | Examples |
|---|---|---|
| Physical facilities equipment | D04 | Racks, cabinets, enclosures, power, environmental, mounting hardware |
| Fiber passive equipment | D04 (physical identity/ports); D05 (connectivity/mapping) | ODF, patch panel, closure, splitter module/cassette |
| Active network equipment | D04 (physical identity/ports); D05 (connectivity) | OLTs, switches, routers |
| Customer premises equipment | D04 (physical identity/ports); D05 (connectivity) | ONTs/ONUs and similar |

## 5. Port Ownership Rule

- D04 owns physical port identity, equipment association, physical type/specifications, optical capability when known, and lifecycle for ports on active and passive equipment.
- D05 owns connection occupancy claims, endpoint relationships, splitter mapping membership/role, and connectivity state.
- D05 may not duplicate physical port records or mutate D04 ports.
- Fiber strand endpoints and logical connection endpoints remain D05 topology entities and reference D04 ports where applicable.
- A physical port has one authoritative D04 identity; its D05 connection/mapping relationships do not constitute duplicate port ownership.

## 6. Closure and Splitter Ownership Rule

- A fiber closure is a D04 physical equipment entity; D05 owns its splice/strand connections.
- A splitter module or cassette is a D04 physical equipment entity; D05 owns its mapping group and branches.
- A splitter map group and its outputs are D05 logical entities.
- D04 owns the equipment and its physical ports as well as the host facility records.
- D05 references those D04 entities and owns only topology relationships/mappings.

## 7. Cable Endpoint and Connectivity Rule

- D05 owns fiber cable endpoints, terminations as connection records, and physical/logical connectivity records.
- D05 owns current and historical connectivity claims.
- D07 owns future intent in plan versions.
- Applying a plan creates or changes D05 claims only through the D05 apply contract.
- D08 maintenance records may reference a plant target through an immutable snapshot; they do not acquire plant ownership.

## 8. Historical Reference Rule

D07 and D08 must preserve historical meaning even when a D05 or D04 target is retired or deleted.

Required pattern:

1. Store an immutable target reference: target domain, target type, target identifier, and target version where available.
2. Store a validated snapshot of the target attributes needed to interpret the historical record.
3. Store the snapshot timestamp and snapshot hash.
4. Revalidate the live target through the owning domain contract at the time of an operational action.
5. Do not create a foreign key from historical plan or maintenance records to mutable D04/D05 targets.

The snapshot is evidence, not a second authoritative master record. It must not be used to mutate the target domain.

## 9. Cross-Domain Reference Consequences

| Reference | Treatment |
|---|---|
| D07 plan target to D05 plant | Immutable reference plus validated snapshot; no FK |
| D07 plan target to D04 physical asset | Immutable reference plus validated snapshot; no FK |
| D08 maintenance target to D05 plant | Immutable reference plus validated snapshot; no FK |
| D08 maintenance target to D04 physical asset | Immutable reference plus validated snapshot; no FK |
| D05 current placement to D04 physical asset | Approved FK with composite tenant integrity and `RESTRICT` |
| D05 current connection/mapping to D04 physical port | Approved composite-tenant FK with `RESTRICT`, plus D04 eligibility contract; no write authority |
| D05 current place to D03 place | Approved optional FK; historical placement snapshot retained |
| D11 audit tenant/actor references | Opaque immutable identifiers; no FK |
| D10 licensing tenant reference | Opaque immutable identifier; no FK |

The authoritative cross-domain database rules are in [`cross-domain-fks.yaml`](cross-domain-fks.yaml).

## 10. Remaining Ownership Risk

The v1.1 D05 passive equipment/port ownership representation is superseded by the FM-ARCH-007 proposal. G2 must specify a compatibility/migration plan before implementation; no existing data is silently reassigned by this architecture amendment.

No other equipment, port, closure, splitter, cable endpoint, connectivity claim, or optical mapping entity may have two authoritative owners.
