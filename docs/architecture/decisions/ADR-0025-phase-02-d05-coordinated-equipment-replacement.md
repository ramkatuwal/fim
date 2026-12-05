# ADR-0025: Coordinate Splitter Equipment Replacement Through D05

**Status:** Implementation decision within authorized Phase 02 scope; independent Architect review pending.

## Context

D04 owns active physical equipment and port state, while D05 owns connectivity claims, splitter assignments and trace history. Replacing referenced splitter equipment directly through D04 would leave D05 claims, mappings and snapshots inconsistent. The equipment operation must cover the complete port set and its current D05 impact set within one transaction.

## Decision

- Add D05 `fiber.replace_splitter_equipment_with_connectivity` and `POST /api/v1/tenants/{tenantId}/fiber/splitter-equipment/{equipmentId}/replace`.
- Preflight and lock mapping groups, D04 equipment/ports, impacted endpoints, topology shards, claims, assignments and current D04 snapshots; re-read and compare the complete affected set before mutation.
- Retire each referenced active port through the existing D05 port-retirement coordinator. Register transaction-bound clearances and invoke D04 owner contracts for equipment removal and replacement. Keep all D04/D05 changes, snapshots, D11 audit, outbox facts and idempotency records in the same transaction.
- Keep predecessor and successor identities distinct. Do not transfer claims or mappings or auto-reference the successor; callers must explicitly establish subsequent connectivity.
- Reject stale versions, changed port/mapping/impact sets, invalid lifecycle and non-splitter equipment. Identical public request replay returns the recorded successor without repeating transitions.

## Consequences and review questions

- Each referenced predecessor port's snapshots preserve its prior states and the resulting removed/replaced state under half-open intervals; verify the chosen interval timestamps and equipment-version identity through historical traces.
- D05 receives no D04 table write access; only the exact D04 owner functions are granted to the D05 command owner. Verify function ownership, fixed search path, public/runtime revocations, tenant scoping, and authorization.
- The coordinator composes multiple port-retirement, equipment-removal and equipment-replacement operations and their idempotency/audit/outbox facts. Review lock ordering and deadlock exposure against ADR-0020/T51, complete affected-set race protection, and rollback on failure at every sub-step.
- This operation is scoped to installed splitter equipment with D05 references. It does not define generic equipment movement or non-splitter replacement behavior.

## Verification

P02 `ba5ea52113e6` retains splitter equipment replacement with active connectivity/mapping, closure/history and distinct successor assertions; the same run passes upgrade 015→034, PITR restoration and tenant audit-chain continuity. Full log checksum is in `P02-REGRESSION-EVIDENCE-INDEX-001.md`. Independent review remains pending.

Follow-up P02 isolated run `9a21a37fc805` (`artifacts/integration-tests/9a21a37fc805.log`, SHA-256 `053ff88d12702114ab70550789ed3ce16b8b405a99687df5db7068b9365b75a6`) adds a D04 equipment-row gate against a competing `fiber.create_connection` on an occupied port during `fiber.replace_splitter_equipment_with_connectivity`. The run records the replacement waiter on the held D04 row and the connection contender waiting behind the replacement transaction; replacement commits (`201`) and the contender is rejected stale (`412`) after revalidation. This covers one pairing only and does not prove the complete composed lock graph or scale behavior.
