# FiberMap Architecture

This directory contains the public technical architecture baseline: domain
ownership, dependency rules, cross-domain contracts, and architecture decision
records. It describes the intended system. Implementation maturity varies by
domain; see the top-level `README.md`.

## Baseline and domain model

| Document | Purpose |
| --- | --- |
| [`FM-ARCH-004-master-architecture-v1.2.md`](FM-ARCH-004-master-architecture-v1.2.md) | Consolidated master architecture |
| [`domain-catalog.md`](domain-catalog.md) | Domain catalogue, ownership and boundaries |
| [`ownership-matrix.md`](ownership-matrix.md) | Entity-level ownership for equipment, ports, connectivity and mappings |
| [`domains/D01-identity.md`](domains/D01-identity.md) | Identity contract and critical-audit transaction boundary |
| [`domains/D04-physical-infrastructure.md`](domains/D04-physical-infrastructure.md) | Physical equipment, ports, installation and lifecycle |
| [`domains/D05-fiber-plant-connectivity.md`](domains/D05-fiber-plant-connectivity.md) | Fiber topology, connectivity claims, traces and port integration |
| [`domains/D11-audit.md`](domains/D11-audit.md) | Tenant/platform audit scopes, append, hash, privilege and verification |

## Contracts and constraints

| Document | Purpose |
| --- | --- |
| [`dependency-manifest.yaml`](dependency-manifest.yaml) | Machine-readable domain dependency rules |
| [`cross-domain-fks.yaml`](cross-domain-fks.yaml) | Narrow cross-domain foreign-key allowlist |
| [`splitter-integrity-specification.md`](splitter-integrity-specification.md) | Splitter group exclusivity, history and concurrency |
| [`active-device-tracing-contract.md`](active-device-tracing-contract.md) | Active/passive endpoint trace statuses and branches |
| [`as-built-recovery-contract.md`](as-built-recovery-contract.md) | As-built attempt identity, commit outcome and duplicate delivery |

## Architecture decision records

See [`decisions/README.md`](decisions/README.md) for the index. Records cover the
modular monolith, PostgreSQL/PostGIS, domain boundaries, contract-mediated
access, shared transactions, temporal claims, concurrency, audit integrity,
identity, physical inventory, connectivity clearance and Phase 02 topology and
outbox decisions.

## Scope note

This documentation is provided for development and independent review. It does
not constitute production qualification, operational approval or a security
certification. Security-sensitive operating procedures, credentials, trust
material and environment-specific runbooks are intentionally not part of this
source release.
