# D01 — Identity Domain Contract (Phase 00)

**Status:** G2 DESIGN — PENDING PRODUCT OWNER APPROVAL
**Parent:** [Master Architecture v1.2](../FM-ARCH-004-master-architecture-v1.2.md)
**Dependency:** D11 critical-audit append only; D01 has no dependency on a business domain.

## 1. Ownership and boundary

D01 maps an external OIDC issuer/subject pair to a stable FiberMap principal ID and owns principal lifecycle/status. The identity provider authenticates credentials. D01 does not own tenant membership, roles, permissions, workspace data, session authorization policy, passwords, or commercial entitlements.

Issuer/subject is the identity key. Email, display name, and other profile claims are mutable attributes, never account-linking keys. Account linking or changing issuer/subject requires a separately authorized, auditable operation; Phase 00 does not auto-link by email.

## 2. Contracts

All contracts run inside the caller's Unit of Work where they mutate data. Missing actor/tenant context is denied except for explicitly scoped platform bootstrap/identity lifecycle operations.

| Contract | Semantics | Failure |
|---|---|---|
| `resolvePrincipal(issuer, subject, allowCreate, verifiedClaims)` | Canonicalize/allowlist issuer, resolve unique issuer+subject mapping, create only on authenticated OIDC callback when `allowCreate` is enabled by Phase 00 policy; append D11 `principal.created` or mapping-change audit in the same transaction | Reject unknown issuer, missing subject, invalid OIDC verification, disabled principal, or audit failure; audit failure rolls back principal mutation |
| `getPrincipal(principalId)` | Internal, authorized lookup of immutable principal ID and active/disabled status | Not found/disabled handled without leaking data across tenants |
| `changePrincipalLifecycle(principalId, target, actor, reason, expectedVersion)` | Authorized disable/enable or identity mapping change; D11 append in same transaction; emit lifecycle event via outbox after commit | Conflict on stale version; fail closed on authorization/audit/outbox persistence failure |

OIDC protocol validation is performed by the BFF/authentication adapter before a claim can be supplied to `resolvePrincipal`: state, nonce, PKCE, issuer, audience, signature/JWKS, expiry, and callback URI are validated. D01 does not accept client-supplied `verified=true` assertions.

## 3. D11 critical-audit contract and dependency

D01 synchronously calls D11 only for critical principal lifecycle and issuer/subject mapping mutations. The D11 command participates in the same PostgreSQL transaction. If D11 append fails, the D01 transaction fails. D11 never calls D01, preventing a cycle. The dependency is recorded as one-way D01 → D11 in the v2.2 manifest and ADR-0012.

Principal lifecycle events are emitted only after commit for D02 cache/session invalidation; asynchronous delivery does not replace the critical D11 audit. D02 independently validates principal status before access decisions under its existing D02 → D01 query contract.

## 4. Tenant and platform scope

D01 principals are global and not protected by tenant RLS. Principal responses expose only identity fields needed by the caller. D01 platform/bootstrap mutations are audited under D11's opaque `PLATFORM` scope; a membership-specific action is also audited by D02 under its `TENANT` scope. No fictitious tenant is used for global identity administration.

## 5. Phase 00 exclusions and tests

No password store, local credential flow, email-based merge, federation broker, SCIM, self-registration, or customer SSO configuration UI is included. Tests cover issuer/audience/signature/state/nonce/PKCE failures, duplicate callback/idempotent principal resolution, subject uniqueness, disable/reenable behavior, stale versions, tenant-independent identity, and D11 failure rollback. Exact D01 table grants and OIDC provider settings are specified in the Phase 00 design.
