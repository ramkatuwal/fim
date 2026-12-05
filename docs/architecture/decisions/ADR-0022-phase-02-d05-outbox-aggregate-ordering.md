# ADR-0022: Preserve D05 Outbox Order Per Tenant Aggregate

**Status:** Implementation decision within authorized Phase 02 scope; independent Chief Architect review pending.

## Context

D05 emits versioned tenant events (`plant.changed.v1`, `connectivity.claim.changed.v1`, `splitter.mapping.changed.v1`, and `active_port.connection.changed.v1`). The generic worker lease query orders ready events by availability/creation time, which alone can lease a later aggregate version before an earlier D05 event after retries, timestamp skew, or parallel worker activity. D05 consumers need an ordered view of mutations for the same tenant aggregate while retaining at-least-once delivery and inbox deduplication.

## Decision

Migration 028 makes `infra.claim_outbox_batch` enforce FIFO eligibility for producer `D05`, grouped by `(scope_kind, scope_id, producer_domain, aggregate_ref)`. A row is eligible only when every preceding aggregate version (and preceding event ID for same-version ties) is `DELIVERED`. Ready events for unrelated aggregates and non-D05 producers retain the existing global availability/creation ordering and `SKIP LOCKED` concurrency.

A D05 `DEAD` predecessor blocks later events for that aggregate instead of silently skipping a missing state transition. Repair/replay must resolve the earlier event before the aggregate resumes. Retry count, exponential backoff, payload redaction, and dedupe remain unchanged.

## Consequences and risks

- Retry and multiple workers cannot overtake an earlier undelivered D05 aggregate event.
- One dead-letter event pauses only its own aggregate; other tenants and aggregates continue.
- Operators need a replay/remediation workflow for D05 dead-letter predecessors before releasing later versions. The current phase documents, but does not implement, an operator UI for that action.
- A design-only recovery proposal is recorded at [`P02-ADR-0022-DEAD-OUTBOX-RECOVERY-DESIGN-PROPOSAL-001.md`](P02-ADR-0022-DEAD-OUTBOX-RECOVERY-DESIGN-PROPOSAL-001.md). It is not an operational procedure or authorization to repair event rows; Chief Architect review and any required G2/PO approval remain prerequisites.
- The query adds an indexed-by-existing-key predecessor probe; benchmark cost remains unmeasured under T39 and must be included in later scale/query-plan evidence.

## Verification

- Migration 028 upgrade test verifies migration presence, retained worker function owner, and its predecessor-version gate.
- P02 `ba5ea52113e6` includes the aggregate version/timestamp ordering test and all four D05 event schemas in the ordered delivery/retry/deduplication matrix; P01/P00 final regression runs also pass.
- Query/index/WAL/throughput implications remain unmeasured because T39's read-only capacity gates fail; do not infer performance from functional tests.

## Review request

Independent Chief Architect review is required for the D11/D05 cross-domain ordering contract, the DEAD-predecessor blocking behavior, and query/index performance implications. No independent approval is implied by this implementation record.
