# ADR-0008: As-Built Approval Is Separate from Operational Acceptance

**Status:** Accepted with conditions — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-08

## Context

Approving an as-built proposal does not prove that the proposed changes were applied successfully to operational plant records. Treating approval as acceptance would create unverified operational truth.

## Decision

Separate as-built approval from operational acceptance.

Operational acceptance requires:

1. Valid as-built proposal.
2. Successful application to the owning domain.
3. Post-apply verification.
4. Recorded application evidence.
5. Authorized acceptance.

Persist application attempts, expected revisions, commit markers, results, verification evidence, and failure reasons. Recovery must be idempotent.

## Consequences

- Plant state changes only through an explicit application workflow.
- Retries do not duplicate changes.
- Partial failure is visible and recoverable.
- Users may need distinct approval and acceptance permissions.
- The workflow requires stable application-attempt identity.
- Commit outcome, verification recovery, and duplicate delivery follow `docs/architecture/as-built-recovery-contract.md`.

## Alternatives Considered

- **Approval automatically applies changes:** Rejected because it removes the application verification boundary.
- **Apply without persisted attempts:** Rejected because crash recovery and auditability would be unreliable.

## Approval

FM-ARCH-006 accepted this decision with conditions. The recovery contract is mandatory; final state-machine details and permissions require G2 design.
