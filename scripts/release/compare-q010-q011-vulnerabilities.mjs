#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const HIGH_TRIAGE = {
  'CVE-2026-76642': {
    sourcePackage: 'util-linux', fixedVersion: '2.42.3-1 (Debian unstable; no Trixie backport/DSA listed)',
    tracker: 'Trixie 2.41.5-0+deb13u1 vulnerable; no-DSA minor issue',
    title: 'failed external mount helper can still run privileged post-mount hooks',
    class: 'NOT_APPLICABLE', correction: 'all util-linux binaries and libraries omitted from curated application runtime',
    exposure: 'mount helpers and X-mount hooks absent; candidate UID node and Compose least-privilege controls remain',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-76642',
  },
  'CVE-2026-78408': {
    sourcePackage: 'util-linux', fixedVersion: '2.42.4-1 (Debian unstable; no Trixie backport/DSA listed)',
    tracker: 'Trixie 2.41.5-0+deb13u1 vulnerable; no-DSA minor issue',
    title: 'nsenter --join-cgroup can retain root cgroup migration authority',
    class: 'NOT_APPLICABLE', correction: 'all util-linux binaries and libraries omitted from curated application runtime',
    exposure: 'nsenter absent; no setuid/admin utility in candidate; runtime user node',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-78408',
  },
  'CVE-2026-78409': {
    sourcePackage: 'util-linux', fixedVersion: '2.42.3-1 (Debian unstable; no Trixie backport/DSA listed)',
    tracker: 'Trixie 2.41.5-0+deb13u1 vulnerable; no-DSA minor issue',
    title: 'X-mount.subdir detached-tree resolution can follow intermediate symlinks',
    class: 'NOT_APPLICABLE', correction: 'all util-linux binaries and libraries omitted from curated application runtime',
    exposure: 'mount/X-mount implementation absent; application has no fstab or mount feature',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-78409',
  },
  'CVE-2026-78410': {
    sourcePackage: 'util-linux', fixedVersion: '2.42.3-1 (Debian unstable; no Trixie backport/DSA listed)',
    tracker: 'Trixie 2.41.5-0+deb13u1 vulnerable; no-DSA minor issue',
    title: 'restricted bind mounts can redirect privileged mount ownership/mode operations',
    class: 'NOT_APPLICABLE', correction: 'all util-linux binaries and libraries omitted from curated application runtime',
    exposure: 'mount and fstab helper absent; no application mount operation exists',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-78410',
  },
  'CVE-2026-54369': {
    sourcePackage: 'acl', fixedVersion: '2.4.0-1 (Debian unstable; Trixie explicitly not individually backported)',
    tracker: 'Trixie 2.3.2-2 vulnerable; no-DSA, fix planned via package update',
    title: 'libacl pathname APIs can traverse attacker-controlled symlinks',
    class: 'NOT_APPLICABLE', correction: 'libacl1 and ACL utilities omitted from curated runtime; no app ACL API or native addon',
    exposure: 'the vulnerable library is absent from the final rootfs; privileged ACL operations are not part of FiberMap',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-54369',
  },
  'CVE-2026-119373': {
    sourcePackage: 'sqlite3', fixedVersion: '3.54.1-2 (Debian unstable)',
    tracker: 'Trixie 3.46.1-7+deb13u2 vulnerable; no-DSA minor issue',
    title: 'FTS5 rowid-list merge heap buffer overflow',
    class: 'CONFIRMED_REMEDIATED', correction: 'system libsqlite3 removed; upstream Node 24.22.3 embeds SQLite 3.54.1',
    exposure: 'Node node:sqlite remains available with FTS5 compiled in; the bundled upstream version includes the 3.54.0 fix',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-119373',
  },
  'CVE-2026-119374': {
    sourcePackage: 'sqlite3', fixedVersion: '3.54.1-2 (Debian unstable)',
    tracker: 'Trixie 3.46.1-7+deb13u2 vulnerable; no-DSA minor issue',
    title: 'FTS5 secure-delete heap buffer overflow',
    class: 'CONFIRMED_REMEDIATED', correction: 'system libsqlite3 removed; upstream Node 24.22.3 embeds SQLite 3.54.1',
    exposure: 'Node node:sqlite remains available with FTS5 compiled in; the bundled upstream version includes the 3.54.0 fix',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-119374',
  },
  'CVE-2026-119379': {
    sourcePackage: 'sqlite3', fixedVersion: '3.54.1-2 (Debian unstable)',
    tracker: 'Trixie 3.46.1-7+deb13u2 vulnerable; no-DSA minor issue',
    title: 'SQLite session changeset heap buffer overflow',
    class: 'CONFIRMED_REMEDIATED', correction: 'system libsqlite3 removed; upstream Node 24.22.3 embeds SQLite 3.54.1',
    exposure: 'Node node:sqlite remains available with SESSION compiled in; the bundled upstream version includes the 3.54.0 fix',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-119379',
  },
  'CVE-2026-124709': {
    sourcePackage: 'openssl', fixedVersion: 'Unfixed in Debian unstable at review time; no Trixie fix listed',
    tracker: 'Trixie 3.5.9-1~deb13u1 vulnerable; Debian unstable also unfixed',
    title: 'OpenSSL QUIC rejected-stream memory exhaustion',
    class: 'NOT_APPLICABLE', correction: 'Debian libssl/provider packages removed; candidate Node build has no QUIC modules or ngtcp2/nghttp3 support',
    exposure: 'OpenSSL 3.5.9 is bundled in Node, but the affected QUIC server path is not compiled/exposed; HTTPS/TLS is tested separately',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-124709',
  },
  'CVE-2026-16742': {
    sourcePackage: 'systemd', fixedVersion: '261.2-1 (Debian unstable; no Trixie backport/DSA listed)',
    tracker: 'Trixie 257.13-1~deb13u1 vulnerable; no-DSA minor issue',
    title: 'systemd-homed local privilege escalation',
    class: 'NOT_APPLICABLE', correction: 'libsystemd0/libudev1 and all systemd/homed binaries omitted from curated runtime',
    exposure: 'no systemd-homed service or systemd-linked Node runtime; candidate is standalone container process running as node',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-16742',
  },
  'CVE-2025-69720': {
    sourcePackage: 'ncurses', fixedVersion: '6.6+20251231-1 or later (Debian unstable; no Trixie fix listed)',
    tracker: 'Trixie 6.5+20250216-2 vulnerable; no-DSA minor issue',
    title: 'infocmp stack buffer overflow',
    class: 'NOT_APPLICABLE', correction: 'ncurses-bin, ncurses-base and libtinfo6 omitted; infocmp, terminfo and shell utility users absent',
    exposure: 'the vulnerable CLI and supporting libraries are absent; runtime has no terminal UI/infocmp execution path',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2025-69720',
  },
  'CVE-2026-9538': {
    sourcePackage: 'perl', fixedVersion: '5.42.3-1 (Debian unstable; Trixie fix postponed pending upstream regression confidence)',
    tracker: 'Trixie 5.40.1-6+deb13u1 vulnerable/postponed; no supported Trixie fix listed',
    title: 'Archive::Tar memory exhaustion from crafted entry size',
    class: 'NOT_APPLICABLE', correction: 'Perl, Archive::Tar and tar utility omitted from curated runtime',
    exposure: 'no Perl interpreter/library or Perl invocation remains in runtime; build tooling is in non-runtime stages only',
    trackerUrl: 'https://security-tracker.debian.org/tracker/CVE-2026-9538',
  },
};

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const scanRows = (scan) => scan.Results.flatMap((result) => (result.Vulnerabilities ?? []).map((vulnerability) => ({
  target: result.Target,
  packageName: vulnerability.PkgName,
  installedVersion: vulnerability.InstalledVersion,
  fixedVersion: vulnerability.FixedVersion ?? null,
  status: vulnerability.Status ?? null,
  id: vulnerability.VulnerabilityID,
  severity: vulnerability.Severity ?? 'UNKNOWN',
  title: vulnerability.Title ?? null,
  primaryUrl: vulnerability.PrimaryURL ?? null,
  references: vulnerability.References ?? [],
})));

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const options = new Map();
    const argv = process.argv.slice(2);
    for (let i = 0; i < argv.length; i += 2) {
      if (!argv[i]?.startsWith('--') || !argv[i + 1]) throw new Error('arguments must be --name value pairs');
      options.set(argv[i].slice(2), argv[i + 1]);
    }
    for (const key of ['before', 'after', 'after-os-inventory', 'output']) {
      if (!options.has(key)) throw new Error(`missing --${key}`);
    }
    const [beforeBytes, afterBytes, afterOsBytes] = await Promise.all([
      readFile(resolve(options.get('before'))), readFile(resolve(options.get('after'))),
      readFile(resolve(options.get('after-os-inventory'))),
    ]);
    const before = JSON.parse(beforeBytes);
    const after = JSON.parse(afterBytes);
    const afterOs = JSON.parse(afterOsBytes);
    const beforeRows = scanRows(before);
    const afterRows = scanRows(after);
    const beforeHigh = beforeRows.filter((row) => row.severity === 'HIGH');
    const afterHigh = afterRows.filter((row) => row.severity === 'HIGH');
    const triages = Object.entries(HIGH_TRIAGE).map(([id, triage]) => {
      const findings = beforeHigh.filter((row) => row.id === id);
      if (findings.length === 0) throw new Error(`no Q010 HIGH findings for ${id}`);
      if (afterHigh.some((row) => row.id === id)) throw new Error(`${id} remains HIGH in Q011 image scan`);
      const beforePackages = new Map(before.Results.flatMap((result) => result.Class === 'os-pkgs' ? result.Packages ?? [] : [])
        .map((item) => [item.Name, item]));
      const finalOsPackages = new Set(afterOs.packages.map((item) => item.name));
      const binaries = [...new Set(findings.map((row) => row.packageName))].sort();
      const versions = [...new Set(findings.map((row) => row.installedVersion))].sort();
      const finalPackageFindings = afterRows.filter((row) => binaries.includes(row.packageName));
      return {
        id,
        ...triage,
        before: {
          scanner: before.Trivy.Version,
          databaseUpdatedAt: before.CreatedAt,
          os: before.Metadata.OS,
          imageId: before.Metadata.ImageID,
          highRows: findings.length,
          binaryPackages: binaries.map((name) => ({
            name,
            source: beforePackages.get(name)?.SrcName ?? 'unresolved in Trivy package inventory',
            sourceVersion: beforePackages.get(name)?.SrcVersion ?? null,
            installedVersion: versions.length === 1 ? versions[0] : [...new Set(findings.filter((row) => row.packageName === name).map((row) => row.installedVersion))],
            repository: beforePackages.get(name)?.Repository?.Class ?? 'unresolved',
            arch: beforePackages.get(name)?.Arch ?? null,
            installedInQ010Runtime: Boolean(beforePackages.has(name)),
          })),
        },
        after: {
          highRows: afterHigh.filter((row) => row.id === id).length,
          matchingFindings: afterRows.filter((row) => row.id === id).length,
          binariesStillInstalledAsDebianPackages: binaries.filter((name) => finalOsPackages.has(name)),
          disposition: triage.class,
        },
        reconciliation: findings.map((row) => ({ package: row.packageName, installedVersion: row.installedVersion, status: row.status, fixedVersionInScan: row.fixedVersion })),
      };
    });
    if (beforeHigh.length !== 48 || afterHigh.length !== 0 || triages.length !== 12) {
      throw new Error(`expected Q010 48 HIGH rows/12 CVEs and Q011 zero HIGH; got ${beforeHigh.length}/${triages.length}/${afterHigh.length}`);
    }
    const result = {
      schema: 'fibermap-q010-q011-vulnerability-comparison/v1',
      generatedAt: new Date().toISOString(),
      beforeScan: { path: resolve(options.get('before')), sha256: sha(beforeBytes), trivy: before.Trivy, createdAt: before.CreatedAt, artifactId: before.ArtifactID, os: before.Metadata.OS },
      afterScan: { path: resolve(options.get('after')), sha256: sha(afterBytes), trivy: after.Trivy, createdAt: after.CreatedAt, artifactId: after.ArtifactID, os: after.Metadata.OS },
      afterRuntimeInventory: { path: resolve(options.get('after-os-inventory')), sha256: sha(afterOsBytes), packages: afterOs.packages.map((p) => ({ name: p.name, version: p.version, source: p.source })) },
      beforeCounts: Object.fromEntries(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map((severity) => [severity, beforeRows.filter((row) => row.severity === severity).length])),
      afterCounts: Object.fromEntries(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map((severity) => [severity, afterRows.filter((row) => row.severity === severity).length])),
      highFindingRowsBefore: beforeHigh.length,
      highFindingRowsAfter: afterHigh.length,
      distinctHighCves: triages.length,
      highFindings: triages,
      remainingFindings: afterRows.map((row) => row),
    };
    const output = resolve(options.get('output'));
    await writeFile(output, `${JSON.stringify(result, null, 2)}\n`);
    process.stdout.write(`${JSON.stringify({
      result: 'PASS_HIGH_FINDING_RECONCILIATION', output, sha256: sha(await readFile(output)),
      highRowsBefore: result.highFindingRowsBefore, highRowsAfter: result.highFindingRowsAfter,
      distinctHighCves: result.distinctHighCves, afterCounts: result.afterCounts,
    }, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`Q010/Q011 scan comparison failed: ${error.stack ?? error.message}\n`);
    process.exitCode = 1;
  }
}
