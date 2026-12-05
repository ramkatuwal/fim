# ADR-0030 — Curated Debian Runtime Closure and Node Security Baseline

**Status:** Proposed for independent Architect review; implemented as Qualification-011 engineering candidate evidence only. It does not establish PO source authority, release trust, or phase acceptance.  
**Date:** 2026-11-22  
**Context:** P02 runtime packaging / P00 security qualification

## Context

Qualification-010's exact Debian 13.8 Trixie runtime image produced 48 HIGH Trivy OS-package rows across 12 CVEs. A same-database re-scan confirmed the findings against the preserved Q010 OCI archive. Debian Security Tracker still marked the affected util-linux, ACL, SQLite, OpenSSL, systemd, ncurses and Perl source versions vulnerable in Trixie. The pinned Trixie snapshot did not offer newer Trixie package versions for those findings.

Several findings were located in OS administration/build-oriented packages not required by FiberMap's API, browser, worker or migration commands. Other findings involved SQLite, which is bundled within Node.js; removing the Debian shared SQLite library alone would not close the built-in Node SQLite API. The Q010 Node base (24.22.2) bundled SQLite 3.53.4 with FTS5 and SESSION enabled. Node 24.22.3's Nov 11 security release bundles SQLite 3.54.1 and also incorporates current upstream Node security fixes.

## Decision

For the Qualification-011 engineering candidate:

1. Keep the existing official Node-on-Debian Trixie packaging family and the pinned Trixie archive snapshot. Do not switch to Alpine, distroless, or a different libc family.
2. Pin the official `node:24.22.3-trixie-slim` linux/amd64 platform manifest by digest `sha256:60587baa7c895cf438d44f691e4ac8248b36c13b26be77332f874bebb3a64201`.
3. Keep full Debian/Node package-management and build tooling in non-runtime stages. Assemble the final root filesystem from a strict, checked allowlist of six Debian packages (`dash`, `debianutils`, `gcc-14-base`, `libc6`, `libgcc-s1`, `libstdc++6`) plus the exact Node binary, Node entrypoint, loader/os-release metadata and runtime account files.
4. Record each retained OS package version/source/dependency and each copied file path/hash in `runtime-os-inventory.json`; fail closed on missing required paths/dependencies, unsafe paths, incompatible duplicate payloads, and missing non-documentation files.
5. Preserve `/bin/sh`/dash for `scripts/migrate.sh` and the image entrypoint. Rework the migration shell script to rely on POSIX shell builtins and Node timers rather than Bash/coreutils `dirname`/`sleep`.
6. Build the final allowlist filesystem from scratch, retain non-root `node`, read-only/capability/no-new-privileges Compose controls, the application healthcheck, Node's built-in trust bundle and OpenSSL/ICU/SQLite runtime, and the existing npm production dependency closure.
7. Generate a complete CycloneDX runtime-image BOM by merging npm dependencies, exact Debian OS package components and Node-bundled component versions; bind it and unsigned provenance to the exact OCI subject/config and frozen source identities.

This is an engineering packaging decision inside the existing P02 release-packaging scope. It does not change domain ownership, APIs, business rules, database schema or migration behavior.

## Alternatives considered

- **Refresh Trixie packages only:** the dated Trixie snapshot and a newer snapshot had no fixes for the affected source packages. Retained, necessary runtime libraries still have open non-HIGH findings.
- **Install util-linux/SQLite/OpenSSL/systemd/ncurses/Perl from Debian unstable:** this would mix Debian suites in a Trixie base and expand dependencies; it is not a supported Trixie security update. Node's bundled SQLite also required its own supported Node update.
- **Switch to Alpine/musl or distroless:** rejected. This would create a major compatibility and operations change involving libc, Node native dependencies, PostgreSQL/TLS/migrator diagnostics and offline support, without a demonstrated need. No native `.node` addons are present, but the current approved Debian family can be retained with a narrow closure.
- **Remove glibc/libstdc++ runtime libraries:** rejected because Node's executable dynamically depends on `libc6`, `libgcc_s.so.1`, and `libstdc++.so.6`; a candidate chroot probe and `ldd` inspection demonstrated those required dependencies. These account for remaining MEDIUM/UNKNOWN findings and remain visible rather than being silently omitted.
- **Suppress the scanner findings or accept all remaining risk:** rejected. No suppression, severity override, or blanket risk acceptance was applied.

## Consequences and verification

- The runtime root is materially smaller and does not contain apt/dpkg executables, mount/nsenter, systemd libraries, ACL/SQLite/OpenSSL Debian shared libraries, ncurses/terminfo, Perl, bash, or compiler toolchain packages. Runtime diagnostics use Node/application logs and externally controlled host tools; package installation or ad hoc shell utilities are not available inside the application container.
- Node remains dynamically linked to libc/libgcc/libstdc++; those packages cannot be removed without changing runtime compatibility. The scanner's residual MEDIUM/UNKNOWN findings are therefore reported, not declared false positives.
- OpenSSL 3.5.9 remains bundled in Node. The Debian CVE-2026-124709 is QUIC-only; the pinned Node binary reports no QUIC built-in module and empty ngtcp2/nghttp3 components. HTTPS/TLS remains enabled and was tested with normal certificate rejection and explicit private test-CA trust.
- Node's SQLite 3.54.1 reports FTS5 and SESSION compile options; the SQLite 3.54.0+ upstream fixes address the Q010 SQLite HIGH advisories.
- A clean source snapshot and separate complete build reproduced identical OCI config plus all 15 layer digests/rootfs diff IDs. Final Trivy 0.76.2 exact-image results: 0 HIGH/CRITICAL, 20 MEDIUM, 14 LOW, 3 UNKNOWN; no Node package vulnerabilities or image secret findings. Source/package, security, P00/P02 and offline candidate evidence is recorded in `docs/phases/phase-00/FIM-ENG-OCI-SECURITY-REMEDIATION-011-REPORT.md`.
- Remaining maintenance risk: Debian Trixie has no supported package fix listed for the current retained GCC/libc MEDIUM/UNKNOWN findings. No production release threshold/exception policy is inferred by this ADR.

## Approval and release boundary

This ADR records a technical implementation decision by Coding AI for the assigned engineering qualification. Independent Architect review is pending. Product Owner decisions remain separately reserved for formal source authority, release trust/signing policy, P00-23 historical backup confidentiality/key custody, and designated-host B3/T39. The candidate is unsigned, untrusted and release-ineligible. No production signature, publication, promotion, deployment, host activity, T39, or P00/P02 G3 acceptance is authorized or claimed.
