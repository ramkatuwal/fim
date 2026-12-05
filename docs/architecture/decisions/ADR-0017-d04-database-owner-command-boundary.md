# ADR-0017: D04 Database Owner-Command Boundary

**Status:** PROPOSED — PHASE 01 ARCHITECTURE RECONCILIATION; NOT APPROVED

**Date:** 2026-11-01

**Supersedes:** Phase 01 v0.1 direct-table privilege proposal

## 1. Context

Phase 01 v0.1 proposed granting `SELECT, INSERT, UPDATE` on D04 tables to `fm_d04_runtime`. That allows ordinary runtime SQL to mutate lifecycle, replacement, installation, connectivity-sensitive attributes, and potentially omit D02 authorization, D11 audit, outbox, idempotency, or the clearance protocol. Application-layer discipline is not a database enforcement boundary.

Phase 00's trusted API process sets transaction-local tenant/principal context and enforces D02 permissions. A compromised trusted API process remains outside the database's cryptographic identity boundary, but ordinary application SQL must not be able to bypass owner contracts.

## 2. Decision

Propose a database-enforced D04 command boundary:

- `fm_schema_owner` owns D04 base tables.
- `fm_d04_command_owner` is a non-login, non-superuser function-owner role. It is not granted to API/worker logins, and has no `BYPASSRLS`, DDL, `CREATEROLE`, or `DELETE` capability.
- `fm_d04_runtime` receives no direct table `SELECT`, `INSERT`, `UPDATE`, or `DELETE` privileges. It receives `EXECUTE` only on explicit D04 read/command contracts.
- Each create/update/install/move/remove/lifecycle/replacement/port/capability operation uses a typed `SECURITY DEFINER` owner function with fixed `search_path = pg_catalog`, fully qualified object names, parameterized inputs, and no dynamic SQL.
- Every mutating owner function calls D02's permission contract, binds to tenant/principal request context, checks row version and domain invariants, mutates D04 state, appends critical D11 audit, enqueues outbox, and records idempotency in the same transaction.
- D04 connectivity-reference/clearance helpers are private. They are not executable by runtime roles. Phase 02 grants their use only to the non-login D05 command-owner functions.
- D02 owns a migration-controlled role/permission matrix and `access.authorize_tenant_permission`. The contract verifies active tenant, active membership, active principal through D01's owner contract, and the requested permission. TypeScript authorization is not an independent source of truth.
- Runtime RLS remains enabled and forced. Command-owner functions are not table owners and do not bypass RLS. Tenant context is mandatory.
- `PUBLIC` execute is revoked from all functions; only exact contract grants are made.

The only write paths for D04 business rows are the reviewed D04 owner functions and deployment-only migration access. Calling a public owner contract is not a bypass: the contract repeats authorization and all D04 invariants and persists audit/outbox atomically.

## 3. Alternatives considered

### Alternative A: Runtime DML grants plus application convention

- Normal SQL can bypass lifecycle/clearance/audit/outbox logic.
- Rejected.

### Alternative B: Database triggers only

- Triggers can enforce row-local rules but do not reliably enforce D02 authorization, complete operation intent, D05 affected-claim coordination, idempotency, or outbox/event semantics.
- Rejected as the primary boundary; triggers remain defense in depth.

### Alternative C: One generic JSON mutation function

- Expands the command surface and risks field/operation confusion and dynamic update behavior.
- Rejected; use typed per-command functions.

### Alternative D: New database login per domain

- Adds credential/configuration complexity to the Phase 00 modular monolith and is not required when runtime roles have exact function grants.
- Deferred unless deployment topology changes.

## 4. D02 authorization contract

The permission table is D02-owned, immutable to runtime, and changed only by reviewed forward migrations. D04 command functions call the D02 authorization function independently of the API service. It verifies active tenant/membership/principal and the precise permission required for that command. A caller cannot obtain D04 write access merely by setting a role or transaction-local GUC.

The context GUC is trusted-process context, not a signed identity assertion. The database ensures that the named actor is an active member with the required permission; the API remains responsible for establishing the authenticated principal. This matches the Phase 00 stated threat model and does not claim protection against stolen trusted database credentials or a compromised API process.

## 5. Consequences

Positive:

- Ordinary runtime SQL cannot directly mutate D04 rows.
- Lifecycle, installation, replacement, and protected capability changes cannot bypass D04 command invariants.
- Critical audit and outbox become unavoidable for supported runtime writes.
- D05 receives only a private owner contract, not direct D04 table writes.

Negative/risks:

- SQL owner functions become part of the public domain contract and require careful review/test coverage.
- D02 permission data moves from a TypeScript-only map to a D02-owned migration-controlled authorization contract.
- Runtime behavior must be tested under actual API login/runtime-role grants, not migration owner.

## 6. Required evidence

- Direct DML against every D04 base table fails as `fm_api_login`, `fm_d04_runtime`, and future `fm_d05_runtime`.
- Private owner/clearance functions are not executable by runtime roles.
- Unauthorized principal, tenant, permission, stale version, invalid lifecycle, or missing clearance causes no state/audit/outbox mutation.
- Valid command function commits state, D11 audit, outbox, and idempotency atomically.
- Runtime role cannot `SET ROLE` to `fm_d04_command_owner` or `fm_schema_owner`.
- RLS still applies inside security-definer functions; missing context/cross-tenant references deny.

## 7. Approval authority and references

- Chief Architect review is required because this changes the D02 authorization enforcement boundary and D04 database grants.
- Product Owner approval is required for the complete Phase 01 G2 design, not for this implementation mechanism separately.
- No implementation is authorized by this ADR.
- References: Phase 01 design v0.2; ADR-0011; ADR-0016; Phase 00 security/tenant context contract.
