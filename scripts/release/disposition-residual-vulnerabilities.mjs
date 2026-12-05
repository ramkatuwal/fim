#!/usr/bin/env node

import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
);

function parseArgs(argv) {
  const args = {
    scan: null,
    dispositions: path.join(
      REPO_ROOT,
      'scripts/release/residual-vulnerability-dispositions.json',
    ),
    output: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (flag === '--scan' && value) {
      args.scan = path.resolve(value);
      index += 1;
    } else if (flag === '--dispositions' && value) {
      args.dispositions = path.resolve(value);
      index += 1;
    } else if (flag === '--output' && value) {
      args.output = path.resolve(value);
      index += 1;
    } else if (flag === '--help' || flag === '-h') {
      console.log(
        'Usage: disposition-residual-vulnerabilities.mjs --scan <trivy.json> [--dispositions <json>] [--output <json>]',
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete argument: ${flag}`);
    }
  }
  if (!args.scan) {
    throw new Error('--scan is required');
  }
  return args;
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

function uniqueSorted(values) {
  return [...new Set(values)].sort();
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const scanBytes = await readFile(args.scan);
  const scan = JSON.parse(scanBytes.toString('utf8'));
  const dispositionDocument = JSON.parse(
    await readFile(args.dispositions, 'utf8'),
  );

  const osResults = (scan.Results ?? []).filter(
    (result) => result.Class === 'os-pkgs' && Array.isArray(result.Vulnerabilities),
  );
  if (osResults.length !== 1) {
    fail(`expected exactly one os-pkgs result, found ${osResults.length}`);
  }

  const rows = osResults[0].Vulnerabilities;
  const byCve = new Map();
  for (const row of rows) {
    const cve = row.VulnerabilityID;
    if (!byCve.has(cve)) {
      byCve.set(cve, {
        cve,
        scannerSeverities: new Set(),
        packages: new Map(),
        titles: new Set(),
        primaryUrls: new Set(),
        statuses: new Set(),
        rowCount: 0,
      });
    }
    const aggregate = byCve.get(cve);
    aggregate.scannerSeverities.add(row.Severity);
    aggregate.rowCount += 1;
    aggregate.titles.add(row.Title);
    aggregate.primaryUrls.add(row.PrimaryURL);
    aggregate.statuses.add(row.Status);
    const packageKey = `${row.PkgName}@${row.InstalledVersion}`;
    aggregate.packages.set(packageKey, {
      name: row.PkgName,
      installedVersion: row.InstalledVersion,
      purl: row.PkgIdentifier?.PURL ?? null,
    });
  }

  const dispositions = new Map();
  for (const disposition of dispositionDocument.dispositions ?? []) {
    if (dispositions.has(disposition.cve)) {
      fail(`duplicate disposition for ${disposition.cve}`);
    }
    dispositions.set(disposition.cve, disposition);
  }

  const missing = [...byCve.keys()].filter((cve) => !dispositions.has(cve));
  const stale = [...dispositions.keys()].filter((cve) => !byCve.has(cve));
  if (missing.length > 0) {
    fail(`unclassified scan CVEs: ${missing.join(', ')}`);
  }
  if (stale.length > 0) {
    fail(`dispositions without a matching scan CVE: ${stale.join(', ')}`);
  }

  const records = [];
  for (const cve of uniqueSorted(byCve.keys())) {
    const aggregate = byCve.get(cve);
    const disposition = dispositions.get(cve);
    const scannerSeverities = [...aggregate.scannerSeverities].sort();
    if (scannerSeverities.length !== 1) {
      fail(`${cve} has conflicting scanner severities: ${scannerSeverities.join(', ')}`);
    }
    if (scannerSeverities[0] !== disposition.scannerSeverity) {
      fail(
        `${cve} scanner severity ${scannerSeverities[0]} does not match disposition ${disposition.scannerSeverity}`,
      );
    }
    records.push({
      cve,
      scannerSeverity: scannerSeverities[0],
      classifiedSeverity: disposition.classifiedSeverity,
      sourcePackage: disposition.sourcePackage,
      debianStatus: disposition.debianStatus,
      fixedVersion: disposition.fixedVersion,
      reachability: disposition.reachability,
      rationale: disposition.rationale,
      compensatingControls: disposition.compensatingControls,
      approvalRequires: disposition.approvalRequires,
      recommendedAction: disposition.recommendedAction,
      rowCount: aggregate.rowCount,
      statuses: uniqueSorted([...aggregate.statuses]),
      title: uniqueSorted([...aggregate.titles]).join(' | '),
      packages: [...aggregate.packages.values()].sort((left, right) =>
        left.name.localeCompare(right.name),
      ),
      trackerUrl: `https://security-tracker.debian.org/tracker/${cve}`,
      primaryUrls: uniqueSorted([...aggregate.primaryUrls]),
    });
  }

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  for (const record of records) {
    severityCounts[record.scannerSeverity] += 1;
  }
  if (severityCounts.CRITICAL !== 0 || severityCounts.HIGH !== 0) {
    fail(
      `residual disposition must not cover HIGH/CRITICAL findings: ${severityCounts.CRITICAL} CRITICAL, ${severityCounts.HIGH} HIGH`,
    );
  }

  const output = {
    schema: 'fibermap.residual-vulnerability-disposition.v1',
    generatedFrom: {
      scan: args.scan,
      scanSha256: sha256(scanBytes),
      artifactId: scan.ArtifactID ?? null,
      artifactName: scan.ArtifactName ?? null,
      scannedAt: scan.CreatedAt ?? null,
      trivyVersion: scan.Trivy?.Version ?? null,
      vulnerabilityDb: scan.Metadata?.VulnerabilityDB ?? null,
      os: scan.Metadata?.OS ?? null,
      imageId: scan.Metadata?.ImageID ?? null,
      dispositionSource: args.dispositions,
      dispositionSourceSha256: sha256(
        await readFile(args.dispositions),
      ),
      candidate: dispositionDocument.candidate ?? null,
    },
    policy: dispositionDocument.policy,
    summary: {
      rowCount: rows.length,
      distinctCveCount: records.length,
      scannerSeverityDistinctCveCounts: severityCounts,
      highOrCriticalRows: rows.filter(
        (row) => row.Severity === 'HIGH' || row.Severity === 'CRITICAL',
      ).length,
      suppressedRows: 0,
      poResidualRiskDecisionCves: records
        .filter((record) => record.approvalRequires === 'PO_RESIDUAL_RELEASE_RISK')
        .map((record) => record.cve),
      engineeringOnlyCves: records
        .filter((record) => record.approvalRequires === 'NONE')
        .map((record) => record.cve),
    },
    records,
  };

  const serialized = `${JSON.stringify(output, null, 2)}\n`;
  if (args.output) {
    await writeFile(args.output, serialized, 'utf8');
    console.log(`Wrote ${args.output}`);
  } else {
    process.stdout.write(serialized);
  }
  console.log(
    `OK: ${rows.length} rows, ${records.length} distinct CVEs, ` +
      `${severityCounts.MEDIUM} MEDIUM/${severityCounts.LOW} LOW/${severityCounts.UNKNOWN} UNKNOWN; ` +
      `0 HIGH/CRITICAL; 0 suppressed`,
  );
}

main().catch((error) => {
  fail(error instanceof Error ? error.message : String(error));
});
