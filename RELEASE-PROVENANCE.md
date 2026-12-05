# Release Provenance and Publication Scope

## Source baseline

| Item | Value |
| --- | --- |
| Source workspace | `/opt/FIM` |
| Branch | `main` |
| Baseline commit | `483eaec37b7431359fd97973bff6ca379fe755d6` |
| Baseline commit subject | `P02-WIP: checkpoint M3/M4 implementation` |
| Working tree at audit | 411 modified/untracked entries (preserved; not staged, reset, cleaned or stashed) |
| Source used for this snapshot | Current working-tree files, not the committed baseline alone |
| Snapshot construction | Isolated copy; the source workspace was not modified |

The repository has 34 local commits. Because the remote repository is empty and
the local history contains internal governance, acceptance and security-evidence
commits, publication is designed as a **clean initial source snapshot** rather
than a push of local history. No local history is rewritten.

## Review-package reconciliation

The independently reviewed C3 witness package was reconciled against the source:

| Item | Value |
| --- | --- |
| Reference archive | `docs/governance/FIM-C3-WITNESS-REVIEW-PACKAGE.tar.gz` |
| Archive SHA-256 | `c8208a28d6c3fdea557328da8c99ee40a11c94831a9fa40fb1f1ede857063081` |
| Archived files compared | 62 |
| Differences in witness source, verifier, tests and packaging | 0 |
| Archived `SHA256SUMS` / witness `manifest.sha256` | Verified |

The witness source, verifier, tests and packaging in this snapshot are therefore
the reviewed C3 software. The internal review archive itself is not republished.

## Classification summary

The full tree was enumerated and classified:

| Category | Files | Meaning |
| --- | ---: | --- |
| PUBLIC | 325 | Eligible source, tests, packaging, config templates and technical architecture contracts |
| EXCLUDE | 217 | Internal governance/phase/review records and security evidence |
| GENERATED | 101 | Build output, caches, logs, credentials, archives and local runtime state |
| **Total audited** | **643** | Before adding the release-authoring files below |

Ten release-authoring files were added (LICENSE, NOTICE, README, CONTRIBUTING,
SECURITY, CODE_OF_CONDUCT, THIRD-PARTY-NOTICES, this file, the public
architecture index and the CI workflow) plus the per-file classification record.
The published snapshot contains **337 files**, including this provenance record
and `RELEASE-TEST-EVIDENCE.txt`. `MANIFEST.sha256` is authoritative for the exact
file list and hashes.

Exact decisions for every audited path are in `RELEASE-CLASSIFICATION.tsv`.

## Exclusions

The following were deliberately excluded from the public snapshot:

- `.git/`, `node_modules/`, `.pnpm-store/`, `artifacts/` (35 GB of local
  evidence), `.local-secrets/`, `__pycache__/`, `dist/`, `coverage/` and logs.
- `.env` and all local credential/bootstrap material. Only `.env.example`
  (empty values) is published.
- `docs/governance/**` and `docs/phases/**`: internal authority records,
  acceptance evidence, risk registers, host qualification, vulnerability
  disposition and operational security reports.
- Root-level G1/B1 reconciliation and approval candidates, recovery-review
  records, the C3 review archive and internal architecture review/approval
  artifacts.
- `scripts/release/residual-vulnerability-dispositions.json`: security
  disposition data that could disclose unfixed issues.
- `Containerfile.p00-g3-test`, `Containerfile.p00-g3-oidc-fix-test` and
  `docker-compose.p00-g3-encrypted-qualification.yml`: environment-specific
  qualification overlays, including host-specific paths and ephemeral patching.

Technical architecture contracts (master architecture, domain catalogue,
ownership matrix, domain contracts, dependency manifests and ADRs) were retained
because they are security-relevant design documentation and contain no
credentials, private keys, customer data or real infrastructure addresses.

## Security and IP audit

| Check | Result |
| --- | --- |
| Private key blocks | None in the public snapshot |
| Certificates / trust anchors | None in the public snapshot |
| Cloud, GitHub, Slack, Stripe, JWT tokens | None found |
| Credential assignments with real values | None found; matches were synthetic test values |
| Private IP addresses | Only RFC 1918 example CIDRs in `apps/api/test/config.spec.ts` |
| Customer/tenant/employee data | None found in the public snapshot |
| Real hostnames / infrastructure addresses | None found; test domains use `example.test`/`localhost` |
| Hardcoded `/opt/FIM` paths | Present in release/scale tooling; portability limitation, not a secret |
| Third-party source | Not vendored; `node_modules/` is not published |
| License inventory | 240 packages: 199 MIT, 13 ISC, 11 Apache-2.0, 6 BlueOak, 4 MPL-2.0, 3 BSD-3-Clause, 1 0BSD, 1 PSF-2.0, 2 dual MIT/Apache-2.0 |

No third-party component is relicensed. MPL-2.0 and Apache-2.0 obligations are
described in `THIRD-PARTY-NOTICES.md`.

### Dependency vulnerability remediation

The initial audit of the baseline lockfile reported one high and three moderate
advisories in the pinned `glob` and `minimatch` overrides:

- `glob` `14.0.2` — GHSA-qxr8-q827-836c, GHSA-c6wh-w8c3-cv3g.
- `minimatch` `11.0.1` — GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4.

The release snapshot updates `pnpm-workspace.yaml` overrides to `glob` `14.0.6`
and `minimatch` `11.0.10`. A subsequent `pnpm audit` reports **0** known
vulnerabilities (0 critical, 0 high, 0 moderate, 0 low). Lint, typecheck, unit
tests and build were re-run after the change and pass. The lockfile and
`THIRD-PARTY-NOTICES.md` were regenerated. This is the only dependency change
relative to the source baseline.

## Test evidence

The portable witness suite was run directly against this public snapshot:

| Item | Value |
| --- | --- |
| Command | `bash witness/tests/run-all.sh` |
| Result | `AGGREGATE_EXIT=0` |
| Assertions passed | 114 |
| Suite markers | 21 |
| Failures | 0 (the string `FAILED` appears only as the expected outcome of a tampered-package test) |
| Witness Python compile | `COMPILE_OK` |

The JavaScript/TypeScript gates were run using a temporary Node `24.22.2`
toolchain and pnpm `12.16.1`, because the system Node is `18.19.1` and pnpm is
not installed globally:

| Gate | Command | Result |
| --- | --- | --- |
| Frozen install | `pnpm install --frozen-lockfile` | Pass (240 packages) |
| Lint | `pnpm lint` | Pass (103 files) |
| Typecheck | `pnpm typecheck` | Pass |
| Unit tests | `pnpm test` | Pass (API 29, web 3, worker 11; 43 tests) |
| Build | `pnpm build` | Pass (contracts, web, API, worker) |

Integration and browser end-to-end suites were not run because they require the
Compose database, Keycloak, TLS test assets and Playwright browsers. The CI
workflow runs lint, typecheck, unit tests and the witness suite; integration and
browser suites remain a follow-up gate.

## Licensing decision

FiberMap source is prepared under the Apache License, Version 2.0 (`LICENSE`).
`NOTICE` records project attribution. The copyright holder is represented as
"the FiberMap project contributors"; **the Product Owner must confirm the legal
copyright holder and contributor-rights position before publication**. This is a
material ownership decision and is not resolved by this snapshot.

## GitHub destination and authentication

| Item | Value |
| --- | --- |
| Repository | `https://github.com/ramkatuwal/fim` |
| Owner | `ramkatuwal` (User) |
| Visibility | Public |
| Default branch | `main` (repository is empty) |
| Branches / tags / commits | None |
| Existing license / files | None |
| Anonymous HTTPS read | Works (`git ls-remote` returns no refs) |
| SSH authentication | `git@github.com: Permission denied (publickey)` |
| Installed SSH keys / agent | None |
| Git credential helper / token | None |
| GitHub CLI | Not installed |

Because no write-capable authentication is available, the release branch,
commit, push, pull request and CI execution were **not performed**. The isolated
snapshot is commit-ready but intentionally not committed.

## Preserved boundaries

No Q011 source or OCI identity was modified. No production signing, trust
activation, deployment, G3 acceptance, B3/T39 work or P03 implementation was
performed. The original dirty worktree remains intact.
