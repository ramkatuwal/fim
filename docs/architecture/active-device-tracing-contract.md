# Active-Device Endpoint and Fiber Tracing Contract

**Status:** REVIEW CANDIDATE — FM-ARCH-007; NOT APPROVED
**Owners:** D04 physical endpoint inventory; D05 topology, connectivity, and trace execution.

## 1. Scope

This contract supports manual registration and identification of OLT, Ethernet switch, router, ONT/ONU, and other relevant equipment; per-port optical endpoint inventory; port-to-fiber connection; and end-to-end physical tracing in either direction. It does not define device management or service assurance.

## 2. Endpoint identity and eligibility

An active endpoint is a stable D04 physical port ID qualified by tenant. A port has an owning equipment ID, port name/interface identifier, port type, connector, optional direction, optional wavelength/fiber-mode/interface capabilities, lifecycle status, version, and provenance for known capability values. No capability is inferred from display text. Unknown capability remains unknown.

D05 verifies endpoint existence, tenant match, equipment/port lifecycle, optical capability, expected version, and authorization via D04 contract before creating a current connection claim. D05 enforces topology compatibility and occupancy. D05 has no write access to D04 inventory.

## 3. Trace request and result semantics

Conceptual request: `{tenant_id, endpoint_id, direction, as_of?, topology_revision?, include_history?}`. The endpoint may be either active equipment or any supported passive/fiber endpoint. The request is authorized server-side; tenant and resource scope are mandatory.

Conceptual result includes:

- `trace_id`, tenant, requested start, direction, evaluated time and topology revision/snapshot;
- ordered `segments` with typed elements (D04 equipment/ports, cable, strand, splice, patch, termination, passive port, splitter group/input/output);
- zero or more `branches`, each with its own ordered route and branch origin;
- endpoint and claim IDs/versions, with historical interval markers if requested;
- status and diagnostic findings.

The contract is logical and illustrative; exact payload names and API shape require G2.

## 4. Required statuses/findings

Trace status distinguishes:

- `COMPLETE`: all requested physical route(s) reach endpoint(s) under the selected topology snapshot.
- `INCOMPLETE`: route stops at an endpoint with no onward claim or required topology edge.
- `DISCONNECTED`: valid endpoint but no current connected edge.
- `AMBIGUOUS`: multiple distinct, mutually incompatible candidate routes exist and no valid D05 splitter mapping explains the fan-out/convergence; never use this merely because valid splitter branches share an input.
- `CONFLICT`: mutually exclusive/overlapping assignments, duplicate occupancy, or invalid topology detected.
- `STALE`: caller-supplied revision is not current; no result is represented as current.
- `NOT_FOUND` / `INELIGIBLE`: endpoint absent, wrong tenant, retired, or not optical-capable; avoid leaking cross-tenant existence.

For partial traces, return all unambiguous segments and precise stop reasons; do not silently choose one of several competing routes. A valid splitter convergence is not ambiguous or conflicting. Conflicting graph data is surfaced and traced only to the last unambiguous point. Authorization failures are not converted into endpoint-existence disclosures.

## 5. Traversal rules

Traversal follows effective D05 connection claims, splice/patch/termination edges, and splitter mapping groups. A splitter input produces one branch for each mapped output. The graph may naturally branch at a splitter; result representation preserves branches and does not flatten them into an arbitrary linear path. A splitter's physical ports are D04 inventory; its mapping membership and optical fan-out are D05.

Forward traversal follows the recorded physical topology from splitter input through its mapped outputs. Reverse traversal from a splitter output toward its mapped input follows the inverse **physical-topology** relation only. This physical traversal is not optical propagation in reverse: it does not assert or imply that optical energy propagates from output to input. The trace direction is a query orientation, not a signal-flow claim.

For a valid mapping group, multiple output branches may converge on the group's one input during reverse tracing. Return a convergence node/edge annotated with the splitter group and input, retain each output branch's identity and ordered segment list, and report a `VALID_SPLITTER_CONVERGENCE` finding. This is expected topology, not `AMBIGUOUS` or `CONFLICT`. It does not collapse branch histories or select one branch as the optical source.

`AMBIGUOUS` applies only when multiple distinct candidate physical routes cannot be explained by a valid mapping group, such as competing connections, multiple upstream candidates, or an indeterminate topology snapshot. `CONFLICT` applies to invalid exclusive assignments, overlapping claims, invalid group cardinality, or malformed/cyclic topology. Invalid multiple active mappings on one physical port are conflicts; the permitted many-output fan-out within one group is not.

Traversal is deterministic for a topology snapshot: follow valid claim and mapping IDs; order fan-out by declared output position, then stable membership/endpoint ID as a tie-break; retain stable branch IDs derived from mapping version, output membership, and path identity. Never choose an arbitrary route from conflicting claims. Cycles or malformed mappings are surfaced as `CONFLICT`; traversal is bounded by visited endpoint/claim identity and configured resource limits established in G2.

## 6. Physical connection versus feasibility and service

`COMPLETE` means only that recorded physical topology reaches endpoints. It does **not** mean:

- wavelengths, connector types, fiber mode, direction, or equipment interfaces are compatible;
- splitter ratio or optical loss budget is feasible;
- optical power/light has been measured;
- equipment is configured/provisioned or forwarding traffic;
- subscriber/service is activated or operational.

Where known data is available, a separate informational assessment may label individual dimensions `compatible`, `incompatible`, or `unknown`, with sources/versions. Ratio, rated output count, wavelength range, fiber mode, connector/interface characteristics, and eventually measured loss can be represented as versioned, provenance-bearing inputs without making them mandatory for topology tracing. A simple deterministic compatibility check can be layered over known attributes; no end-to-end optical feasibility claim is made without a separately approved calculation model and validated inputs. Initial release needs no complete optical engineering simulation.

## 7. History, audit, and D07/D08

Historical traces use time-bounded D05 claims and mapping assignments, with D04 equipment/port identities retained after retirement. Every trace states the as-of instant and snapshot/version. D07 proposed ports/connections remain plan intent until accepted through owner contracts. D08 consumes D05 impact analysis and requests changes through D05. D09 imports use deterministic identifiers and conflict results.

Trace reads are tenant-authorized and logged according to approved policy; topology mutation and equipment retirement/replacement produce same-transaction fail-closed D11 audit. No cross-tenant graph traversal is permitted.

## 8. Example traces

1. `OLT PON port -> patch-panel port -> feeder strand -> splice -> splitter input -> splitter output branch -> distribution strand -> drop strand -> ONT optical port` returns a branched/ordered physical path as topology dictates. This does not assert service activation.
2. `Switch optical interface -> patch-panel port -> fiber path -> router optical interface` returns one path or explicit incomplete/conflict findings.

## 9. Validation obligations for G2

Test both endpoint directions, splitter branching, missing segments, disconnected ports, cross-tenant endpoints, retired ports, ambiguous/overlapping claims, stale revisions, historical as-of traces, and trace/retirement races. Runtime tests are not executed by this architecture amendment.
