# ADR-0013: Phase 00 BFF OIDC Transaction and Session Implementation

**Status:** Implementation decision within Product Owner-approved G2 Phase 00 scope; submitted for independent Chief Architect review.
**Date:** 2026-10-31
**Scope:** D01 identity mapping, neutral `infra` OIDC/session persistence, D11 fail-closed principal audit.

## Context

Phase 00 requires authorization-code OIDC with PKCE, single-use state/nonce validation, persistent opaque BFF sessions, CSRF enforcement, local logout invalidation, and no retained OAuth tokens. The phase design fixes the domain ownership and security rules but leaves this internal protocol-state representation to implementation.

## Decision

- Generate independent 256-bit state, nonce, PKCE verifier, session ID, and CSRF material. Persist state digest, nonce, and AES-256-GCM-encrypted PKCE verifier in `infra.oidc_login_state` with a five-minute expiry and one-time atomic consume function. Bind browser callback to a `Secure; HttpOnly; SameSite=Lax; Path=/` `__Host-fm_oidc_state` cookie. Callback replay and mismatched browser state are rejected.
- Use `openid-client` 6.8.8 discovery pinned to the configured issuer and callback URI. Require authorization-code flow, S256 PKCE, expected state and nonce, validated issuer/signature/audience/time claims, and a nonempty subject. No OIDC access, refresh, or ID token is persisted or returned to browser code.
- Resolve `(issuer, subject)` through D01. Principal creation and the D11 `principal.created` PLATFORM event use the same database transaction and roll back together on audit failure. Disabled principals do not establish a session.
- Issue a fresh random opaque `__Host-fm_session` cookie on successful callback, regardless of any pre-existing browser value. Persist only an HMAC digest of the session ID, principal ID, CSRF digest, timestamps, and revocation/expiry state through narrow `infra` functions. Recheck D01 active status for each authenticated request; session defaults are 30-minute idle and 12-hour absolute expiry.
- Derive a per-session synchronizer token from the session secret and random cookie ID; persist only its HMAC digest. Require exact same-origin `Origin` and constant-time CSRF-token validation on logout and future mutations.
- Revoke the local session before RP-initiated logout and clear the cookie. No ID token hint is available by design. Keycloak 26.8.1 may therefore show its explicit logout confirmation page; the browser completes that confirmation and returns to the fixed same-origin post-logout URI.
- API runtime roles receive `EXECUTE` on the narrowly scoped session and audit functions, not table access. The D01 principal mutation and D11 append remain owner-domain contracts.

## Rationale and alternatives

One-time database state prevents callback replay across API instances and restarts; a host-only state cookie binds the response to the initiating browser. Encrypting the short-lived PKCE verifier at rest reduces impact of a database-only disclosure. Server-side session revocation and principal-status rechecks provide immediate logout/disable behavior. Persisting an ID token for silent IdP logout was rejected because the approved design expressly prohibits token retention; redirecting without `id_token_hint` preserves that rule and delegates confirmation to the IdP.

## Security, compatibility, and residual risks

The design does not rely on browser storage for identity tokens; session identifiers are never logged. `infra` functions use fixed search paths and non-login owners. D01 creation calls D11 in the same transaction. The implementation requires the approved migrations before API startup; Compose enforces this with a one-shot migration service. The local HTTP exception is limited to explicit development configuration; HTTPS cookies remain enabled for localhost testing.

The Keycloak confirmation interaction is a UX tradeoff, not a domain/security-policy change. The integration test completes this confirmation and verifies local session invalidation. No production session lifetime or IdP policy is inferred from Phase 00 test defaults.
