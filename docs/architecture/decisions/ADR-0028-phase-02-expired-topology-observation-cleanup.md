# ADR-0028: Bounded Cleanup of Expired Topology Observations

**Status:** Implementation decision within authorized Phase 02 scope; independent Chief Architect review pending.
**Date:** 2026-11-06

## Context

Current complete traces can persist short-lived, tenant-scoped `trace_observation` rows and their endpoint/shard children so mutations can validate opaque signed topology tokens. The accepted CL-01 contract permits cleanup of expired derived observations but prohibits deletion of D05 operational history. Before migration 034 there was no executable cleanup contract for T47's post-TTL cleanup case.

## Decision implemented in migration 034

- Add `fiber.purge_expired_trace_observations(tenant_id,batch_size)`, a fixed-search-path `SECURITY DEFINER` function owned by `fm_d05_command_owner`.
- The function validates a bounded batch size (1–10,000), sets and restores transaction-local tenant context, selects only rows with `expires_at <= clock_timestamp()` in deterministic expiry/trace order, and uses `FOR UPDATE SKIP LOCKED` for concurrent worker safety.
- Deleting an expired root observation uses its existing `ON DELETE CASCADE` relationships to remove only `trace_observation_endpoint` and `trace_observation_shard` children. Claims, strands, D04 snapshots, revision shards, D11 audit, outbox, and successful idempotency records are not targeted or modified.
- `fm_worker_login` receives schema `USAGE` and `EXECUTE` on this function only; it receives no direct D05 table delete privilege. `fm_api_login` and `fm_d05_runtime` cannot execute the cleanup function.
- Cleanup is an infrastructure maintenance operation, not a customer command. It does not append D11 business audit or enqueue a business outbox event. The phase does not add a scheduler; the existing internal worker/maintenance invocation is responsible for calling the bounded contract when configured.
- Scheduling ownership, bounded invocation guidance, telemetry, backlog/failure monitoring, retry behavior, and deployment-specific threshold ownership are documented in [`P02-ADR-0028-BOUNDED-CLEANUP-OPERATIONS-001.md`](../../phases/phase-02/P02-ADR-0028-BOUNDED-CLEANUP-OPERATIONS-001.md). It uses only the existing worker function and adds no scheduling or API surface.

## Assumptions and review questions

1. Expired trace observations are disposable derived preconditions, not retained business/audit history; their disappearance is safe because a token referencing an absent row is concealed as unavailable.
2. The internal worker is an acceptable caller for tenant-scoped D05 maintenance when it supplies the tenant ID; it is trusted infrastructure, not a tenant-authorized user.
3. Bounded worker-driven cleanup may be scheduled outside this P02 API surface. No D12 job definition or timer is introduced in this migration.
4. Deleting technical observations does not require D11 critical audit under the approved policy for operational trace reads; the function cannot delete topology or D04 history.

The independent review should confirm the worker-to-D05 execution boundary, forced-RLS behavior, cascade scope, batch locking and the no-business-audit interpretation. This ADR does not represent independent approval.

## Consequences and risks

- Expired token validation remains safely concealed both before and after cleanup.
- `SKIP LOCKED` prevents two worker batches from contending on the same observation; a batch limit bounds transaction work.
- Worker scheduling cadence is not implemented here. Until a caller is wired, expired observations can remain stored but do not authorize mutations.
- Migration 034 is forward-only and must be included in upgrade, PITR, offline bundle, and independent review evidence.

## Verification

P02 `ba5ea52113e6` applies migrations 016–034. T47 issues a short-lived complete observation, verifies expired-token concealment, invokes the cleanup function through `fm_worker_login`, verifies root/child rows are removed, verifies operational-state counts remain unchanged, and retries the now-unknown token with the same concealed result. The upgrade test checks function ownership and worker-only execute grants. Independent review is pending.
