# ADR-0023: Separate D05 Operation Identity from Request Correlation

**Status:** Implementation decision within authorized Phase 02 scope; independent Architect review pending.

## Context

The API correlation middleware accepts a valid inbound `X-Correlation-ID` or creates one per HTTP request. Fiber controllers passed `request.correlationId` to D05 command functions as `p_request_id`. Migration 029 initially copied that text into `operationId`, `requestId`, `correlationId`, and `causationId`. The approved G2 contract requires all four concepts in versioned events but does not require universal equality. In particular, correlation IDs may be caller-provided and reused across requests; they must not be treated as unique command-operation identifiers.

## Decision

- `requestId` and `correlationId` retain the request correlation value supplied to the D05 command.
- `operationId` is a server-generated UUID established transaction-locally when D05 request context is set. The private D05 helper creates one if a trusted internal command path has no application context, then reuses it for all D05 events within that transaction.
- For a direct command-originated D05 event, `causationId` identifies that command and equals `operationId`. A later event caused by another event must preserve the upstream event identity as causation; the current phase's direct producer does not emit such derived events.
- The identifiers are metadata only and confer no tenant, actor, or authorization authority.

## Consequences

- A retried HTTP request may have a different operation ID if a new request/correlation context is created; idempotency, not operation ID, prevents duplicate business effects. A successful transaction emits one operation ID across its D05 events.
- The event schema remains version 1 because the fields already exist; semantics are clarified without changing field names or required payload shape.
- D11 audit append and D05 outbox enqueue remain fail-closed in the same caller transaction.
- `DatabaseService.setRequestContext` sets a transaction-local server-generated operation UUID. No migration table or caller-visible API changes are introduced.

## Verification and review

- P02 `ba5ea52113e6` verifies request/correlation identity preservation, a distinct transaction operation UUID, direct-command causation semantics, all four event envelopes, and rollback/retry on D11/outbox failures. Upgrade 015→034 verifies helper ownership and grants.
- Independent review should confirm identifier semantics, transaction scope, and compatibility with future D07/D08/D09 consumers. This ADR does not imply independent approval.
