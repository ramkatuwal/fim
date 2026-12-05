# As-Built Application Recovery Contract

**Status:** REVIEW CANDIDATE — FM-ARCH-006 CORRECTIONS APPLIED; NOT APPROVED

**Parent document:** [`FM-ARCH-004-master-architecture-v1.2.md`](FM-ARCH-004-master-architecture-v1.2.md)

**Correction:** FM-ARCH-006 / F-04

## 1. Purpose

This contract defines how an approved as-built proposal is applied without repeating committed network mutations after a worker crash, timeout, duplicate delivery, or lost response.

D07 owns the application attempt and its recovery state. D05 owns the plant mutation. D11 owns the audit evidence. The plant mutation, the D07 commit marker, and critical audit evidence commit in one transaction.

## 2. Required Guarantees

1. **At-most-once committed mutation.** A committed as-built application is never applied again.
2. **At-least-once safe delivery.** Duplicate apply requests return the existing result or continue a proven uncommitted attempt.
3. **Persisted attempt identity.** Every application has a stable, server-generated attempt identifier before mutation.
4. **Durable commit outcome.** The system can determine whether the plant mutation committed.
5. **No blind retry after an unknown outcome.** An unknown commit outcome requires reconciliation, not reapplication.
6. **Verification is repeatable.** Post-commit verification may run again without changing plant state.
7. **Approval is not acceptance.** Acceptance requires successful application and verification.
8. **Tenant isolation.** Attempt lookup, retry, and reconciliation are tenant-scoped and authorization-checked.

## 3. Attempt Identity

An application attempt is identified by:

| Field | Rule |
|---|---|
| `application_attempt_id` | Server-generated, globally unique, immutable, unguessable |
| `tenant_id` | Required; must match proposal and caller scope |
| `proposal_id` | Approved as-built proposal |
| `proposal_version` | Exact proposal version applied |
| `idempotency_key` | Required client or orchestration key, unique per tenant and proposal |
| `scope_revision` | Expected scope revision |
| `operation_set_hash` | Canonical hash of the approved operation set |
| `expected_targets` | Persisted immutable target references and expected entity versions |
| `requested_by` | Authenticated principal or approved automation identity |
| `created_at` | Persistence time before mutation |

Constraints:

- `(tenant_id, proposal_id, idempotency_key)` is unique.
- A duplicate request with the same idempotency key resolves to the existing attempt.
- A different idempotency key for the same proposal creates a distinct attempt only after the prior attempt is proven not committed or is explicitly abandoned.
- An attempt identifier is never reused for a different proposal, tenant, or operation set.

## 4. Persisted Records

D07 persists:

- Attempt identity and idempotency key.
- Approved proposal reference and version.
- Canonical operation-set hash.
- Expected scope revision and target revisions.
- Current attempt state and state timestamps.
- Commit marker and commit timestamp.
- D05 result reference and result hash.
- Verification state, evidence, timestamp, and verifier.
- Failure classification and reason.
- Reconciliation state and operator or automated action.
- Critical audit event reference.

D05 persists an application idempotency record keyed by `application_attempt_id`, containing the committed result and result hash. The unique key is enforced by D05 in the same transaction as the plant mutation.

D11 receives critical audit evidence in the same transaction. The audit record carries the attempt identifier, tenant identifier, actor identifier, operation-set hash, and commit result.

## 5. State Machine

```text
REQUESTED
  -> VALIDATED
  -> APPLYING
  -> COMMITTED
  -> VERIFIED
  -> ACCEPTED

VALIDATED
  -> REJECTED

APPLYING
  -> FAILED_PRECOMMIT
  -> RECONCILIATION_REQUIRED

COMMITTED
  -> COMMITTED_VERIFICATION_FAILED
  -> RECONCILIATION_REQUIRED
```

| State | Meaning | Plant mutation allowed |
|---|---|---|
| `REQUESTED` | Attempt identity persisted; validation not complete | No |
| `VALIDATED` | Proposal, scope, revisions, permissions, and tenant checks passed | No |
| `APPLYING` | Apply may be in progress or may have crashed before commit determination | Only through the idempotent apply transaction |
| `COMMITTED` | Commit marker exists; plant mutation and audit committed | No reapplication |
| `VERIFIED` | Post-commit verification succeeded | No |
| `ACCEPTED` | Authorized operational acceptance recorded | No |
| `REJECTED` | Validation failed; no mutation attempted | No |
| `FAILED_PRECOMMIT` | Apply transaction is proven rolled back | New execution of the same attempt only |
| `COMMITTED_VERIFICATION_FAILED` | Commit exists but verification failed | No; reconcile or open corrective work |
| `RECONCILIATION_REQUIRED` | Commit outcome or result consistency cannot be proven | No automatic reapplication |

## 6. Apply Protocol

### 6.1 Preflight

1. Authenticate the caller and resolve tenant scope.
2. Load the attempt by idempotency key or create a new `REQUESTED` attempt.
3. If the attempt is already `COMMITTED`, `VERIFIED`, or `ACCEPTED`, return the persisted result without mutation.
4. If the attempt is `RECONCILIATION_REQUIRED` or `COMMITTED_VERIFICATION_FAILED`, refuse a new apply and route to reconciliation.
5. Validate proposal approval, proposal version, operation-set hash, expected scope revision, target revisions, entitlements, and authorization.
6. Persist `VALIDATED` with the validated inputs.
7. Persist `APPLYING` before opening the mutation transaction.

### 6.2 Mutation Transaction

The mutation transaction must include, atomically:

1. D05 plant changes.
2. The D05 application idempotency record keyed by `application_attempt_id`.
3. The D07 commit marker row.
4. D07 state transition to `COMMITTED`.
5. Critical audit evidence in D11.
6. The transactional outbox record for the plant-change event.

If any step fails, the transaction rolls back. The attempt remains `APPLYING` and is classified by recovery as not committed only after the rollback or absence of a commit marker is proven.

### 6.3 Commit Outcome

After a timeout, lost response, or worker crash, the system reads the durable commit records.

| Observation | Classification | Action |
|---|---|---|
| D07 commit marker exists and matches attempt and operation hash | `COMMITTED` | Do not reapply; continue verification |
| No D07 commit marker and no D05 application record exist, and the transaction is proven rolled back | `NOT_COMMITTED` | Same attempt may be retried idempotently |
| Commit marker exists but D05 result or audit reference is inconsistent | `RECONCILIATION_REQUIRED` | Block automatic apply; reconcile |
| Commit records cannot be read because of transient failure | `UNKNOWN` | Do not mutate; retry the read or reconcile later |
| D05 application record exists without a D07 commit marker | `RECONCILIATION_REQUIRED` | Treat as invariant violation; do not reapply |

An `UNKNOWN` outcome must never be treated as `NOT_COMMITTED`.

## 7. Retry and Duplicate Delivery

1. Retries use the same `application_attempt_id` and idempotency key until the attempt is proven `NOT_COMMITTED` or is abandoned through an explicit audited action.
2. D05 checks its application idempotency record inside the mutation transaction. If a committed result exists, it returns that result without mutation.
3. A duplicate apply request that arrives after commit returns the persisted result.
4. A duplicate `plant.changed.v1` event is deduplicated by `event_id` and does not trigger a plant mutation.
5. Automatic retries are bounded and observable. Exhausted retries enter `RECONCILIATION_REQUIRED`.
6. A retry after `FAILED_PRECOMMIT` may execute the same attempt only after the absence of a commit marker is proven.
7. A new attempt against the same proposal is permitted only when no prior attempt is committed, verified, or accepted, and the abandonment is audited.

## 8. Verification Recovery

Verification runs after commit and must not mutate plant state.

1. Verification reads the committed D05 result and compares it with the approved expected state, operation-set hash, and target revisions.
2. Verification evidence is persisted with the verifier, timestamp, inputs, and result hash.
3. If the worker crashes before verification completes, recovery reruns verification for the committed attempt.
4. A failed verification moves the attempt to `COMMITTED_VERIFICATION_FAILED`. The plant mutation is not retried or reverted automatically.
5. Corrective work requires a new approved plan or proposal and a new attempt.
6. Acceptance is allowed only from `VERIFIED`.

## 9. Notification Recovery

- The plant-change event is written to the transactional outbox in the mutation transaction.
- Notification delivery uses at-least-once delivery with event-id deduplication.
- A failure to deliver a notification after commit does not roll back or repeat the plant mutation.
- The outbox record remains replayable until acknowledged or moved to a dead-letter queue.
- Consumers must treat the event as a fact and must not convert it into an automatic reapply command.

## 10. Reconciliation

Reconciliation is required when:

- The commit outcome is unknown after safe read retries.
- The D07 commit marker and D05 result disagree.
- Audit evidence is missing or inconsistent with the commit marker.
- Verification repeatedly fails for reasons other than plant state.
- A duplicate application record is detected.

Reconciliation must:

1. Preserve all evidence.
2. Determine the committed state from durable records.
3. Avoid a second plant mutation.
4. Record the finding and resolution.
5. Produce a signed-off operator action or approved automated resolution.
6. Open corrective work where plant state does not match the approved intent.

## 11. Acceptance Gate

Operational acceptance requires all of the following:

- Attempt state is `VERIFIED`.
- Commit marker and D05 result hashes match.
- Verification evidence is present.
- Critical audit evidence is present.
- The accepting actor or approved policy is authorized.
- The attempt and proposal belong to the same tenant.

Acceptance does not reapply the change.

## 12. Retention and Audit

- Application attempts, commit markers, verification evidence, and reconciliation records are retained with the associated plan history.
- Retention must not be shorter than the applicable audit policy. PO-03 remains open.
- No purge may break the ability to prove whether an attempt committed.
- Audit records are append-only and are not deleted by tenant or plant lifecycle cascades.

## 13. Test Obligations for G2

The phase design must include tests for:

1. Successful apply and verification.
2. Duplicate request before commit.
3. Duplicate request after commit with a lost response.
4. Worker crash before commit.
5. Worker crash after commit but before verification.
6. Worker crash after commit but before notification.
7. Timeout with unknown commit outcome.
8. D05 record present without D07 commit marker.
9. D07 commit marker present without D05 result.
10. Duplicate event delivery.
11. Verification failure without automatic reapplication.
12. Cross-tenant attempt lookup and retry denial.
13. Concurrent apply requests with the same idempotency key.
14. Concurrent apply requests with different idempotency keys for one proposal.
15. Audit-write failure causing the entire mutation transaction to roll back.
16. Outbox replay without duplicate plant mutation.

## 14. Open Design Inputs

- Canonical operation-set serialization and hashing algorithm.
- Exact transaction isolation level and lock ordering.
- Reconciliation operator permissions and escalation.
- Retention duration under PO-03.
- Whether acceptance may be automated and under which policy.
- D05 result payload and hash canonicalization.
