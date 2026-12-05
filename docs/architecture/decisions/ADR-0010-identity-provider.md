# ADR-0010: Keycloak Provisional Default and Managed OIDC for SaaS

**Status:** Provisionally accepted — FM-ARCH-006; final package review pending

**Date:** 2026-10-31

**Decision ID:** AR-10

## Context

FiberMap must support customer-hosted and air-gapped deployments as well as managed SaaS. Requiring a custom OIDC provider as the default would increase deployment and support burden.

## Decision

- Keycloak is the provisional default identity provider for customer-hosted and air-gapped deployments.
- Managed OIDC is permitted for SaaS deployments.
- A custom OIDC provider is not a default requirement.

## Consequences

- Customer-hosted deployments have a self-contained identity option.
- SaaS can use a managed identity service.
- Identity-provider abstraction must not leak provider-specific behavior into domain logic.
- Keycloak operational verification remains pending.
- SSO scope remains a Product Owner decision.

## Alternatives Considered

- **Custom OIDC provider as default:** Rejected due to operational and support overhead.
- **SaaS-only managed identity:** Rejected because it does not meet customer-hosted or air-gapped requirements.
- **Multiple mandatory identity providers:** Rejected for the initial architecture due to complexity.

## Approval

FM-ARCH-006 provisionally accepted this decision. Keycloak remains provisional until operational verification and Product Owner SSO scope are complete.
