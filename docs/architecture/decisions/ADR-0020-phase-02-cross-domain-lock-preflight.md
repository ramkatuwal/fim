# ADR-0020: Phase 02 D04/D05 Lock Preflight

**Status:** IMPLEMENTATION DECISION — Phase 02 authorized scope; independent Architect review pending

**Date:** 2026-11-02

## 1. Context

The approved Phase 02 total lock order requires D04 target and clearance locks before D05 endpoint, topology-shard, claim, mapping and snapshot locks. A D04 eligibility read alone is not sufficient for a connection-versus-retirement race: the target may become retired after eligibility preflight and before the D05 claim commits.

## 2. Decision

- Add the private D04 owner contract `physical.lock_port_for_connectivity(tenant, principal, port, expectedVersion)`.
- The D04 contract authorizes the caller, locks the associated equipment and then the port in stable L2 target order, rechecks the locked version and lifecycle, and runs D04 connectivity eligibility validation.
- D05 connection commands acquire every involved D04 lock through this contract, sorted by `(equipment_id, physical_port_id)`, before locking D05 endpoints/shards/claims.
- D05 coordinated port attribute and retirement commands gather and lock their full D05 affected sets and revision shards before invoking the D04 transition contract. They re-read and compare affected-set identities under locks before any business write.
- D04 remains the only writer of its master tables. D05 does not read or lock D04 tables directly.

## 3. Consequences

- A connection that wins L2 first can commit; a later retirement re-evaluates its affected set and closes the claim atomically. A retirement that wins first leaves the connection to fail D04 validation after its lock wait.
- D04 and D05 writes now follow the approved prelock order in the modified port operations.
- The contract is a narrow D04 internal API, executable by the D05 command-owner only; public/runtime D04 access remains denied.
- Costs include one additional D04 owner function and equipment/port row locks for port connectivity mutations.

## 4. Alternatives considered

### Validate without retaining D04 target locks

Rejected: eligibility can become stale before D05 claim commit and create a claim on a retired port.

### Let D05 issue direct `FOR UPDATE` on D04 rows

Rejected: violates D04 ownership and the contract-mediated access boundary.

## 5. Authority and dependencies

- Implemented within the authorized Phase 02 cross-domain lock-order clarification and final execution authorization.
- No change to D04/D05 business ownership or lifecycle authority.
- P02 `ba5ea52113e6` now includes T49's D04 owner-attribute transition versus splitter-map publication barrier and retains T51's reverse-order wait-graph cases. P02-T48/T49/T51 results are in the consolidated evidence index and review request 003. Independent Architect review remains pending before M3 closure.

## 6. References

- `docs/phases/phase-02/G2-P02-TECHNICAL-CLARIFICATION-ADDENDUM-001-v0.2.md` §3
- `docs/phases/phase-02/G2-P02-TEST-MAPPING-ADDENDUM-001.md` P02-T48–T51
- Migration `db/migrations/027-phase-02-d05-connectivity.sql`

## 7. Security ACL correction (2026-11-03)

The D04-owned `physical.coordinated_port_attributes` `SECURITY DEFINER` function initially retained PostgreSQL's default `PUBLIC EXECUTE` grant. Revoking only the direct D05 grant therefore did not block calls, making the first attempted D04 failure-injection test invalid. Migration 027 now revokes all execution from `PUBLIC`, API login, and both D04/D05 runtime roles, then grants execution only to `fm_d05_command_owner`. The upgrade test verifies the function owner and effective privileges for API, runtime, and command-owner roles. This is an ACL correction to the approved private owner-contract boundary; it does not alter the D04/D05 call graph or business behavior.
