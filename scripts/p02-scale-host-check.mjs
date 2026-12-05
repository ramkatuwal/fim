#!/usr/bin/env node

import { execFileSync, spawnSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { realpath, statfs } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import os from 'node:os';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const GIB = 1024 ** 3;
const MIN_FREE_BYTES = 300 * GIB;
const RECOMMENDED_FREE_BYTES = 1024 ** 4;
const MIN_RAM_BYTES = 64 * GIB;
const MIN_SEQUENTIAL_MIB_S = 500;
const MIN_RANDOM_IOPS = 12_000;
const MIN_IO_TEST_BYTES = 16 * GIB;
const MAX_IO_EVIDENCE_AGE_MS = 24 * 60 * 60 * 1000;

export function parseArgs(argv) {
  const result = { command: argv[0] ?? 'plan', path: root };
  for (let i = 1; i < argv.length; i += 1) {
    const flag = argv[i];
    const value = argv[i + 1];
    if(flag==='--require-calibrated'){result.requireCalibrated=true;continue;}
    if (['--path', '--io-report', '--database', '--output', '--calibration-evidence','--run-id'].includes(flag) && value) {
      result[{ '--path': 'path', '--io-report': 'ioReport', '--database': 'database', '--output': 'output',
        '--calibration-evidence':'calibrationEvidence','--run-id':'runId' }[flag]] = value;
      i += 1;
    } else {
      throw new Error(`Unknown or incomplete argument: ${flag}`);
    }
  }
  if (!['plan', 'verify'].includes(result.command)) throw new Error('usage: p02-scale-host-check.mjs plan|verify [options]');
  return result;
}

function readMeminfo() {
  const content = readFileSync('/proc/meminfo','utf8');
  const values = Object.fromEntries(content.split('\n').map((line) => {
    const match = /^(MemTotal|MemAvailable):\s+(\d+)\s+kB$/.exec(line);
    return match ? [match[1], Number(match[2]) * 1024] : [];
  }).filter((entry) => entry.length));
  let cgroupLimitBytes = null;
  try {
    const raw = readFileSync('/sys/fs/cgroup/memory.max','utf8').trim();
    if (raw !== 'max') cgroupLimitBytes = Number(raw);
  } catch {}
  const total = values.MemTotal ?? 0;
  const available = values.MemAvailable ?? 0;
  return { totalBytes: total, availableBytes: available, cgroupLimitBytes,
    effectiveAvailableBytes: cgroupLimitBytes === null ? available : Math.min(available, cgroupLimitBytes) };
}

function physicalCpuCount() {
  try {
    const text = readFileSync('/proc/cpuinfo','utf8');
    const cores = new Set();
    for (const block of text.split(/\n\s*\n/)) {
      const physical = /^physical id\s*:\s*(\d+)/m.exec(block)?.[1];
      const core = /^core id\s*:\s*(\d+)/m.exec(block)?.[1];
      if (physical !== undefined && core !== undefined) cores.add(`${physical}:${core}`);
    }
    return cores.size || null;
  } catch { return null; }
}

function mountIdentity(target) {
  try {
    const output = execFileSync('findmnt', ['--noheadings', '--output', 'SOURCE,FSTYPE,TARGET', '--target', target], { encoding: 'utf8' }).trim();
    const [source, filesystem, mountPoint] = output.split(/\s+/);
    return { source, filesystem, mountPoint };
  } catch { return { source: null, filesystem: null, mountPoint: null }; }
}

async function readIoReport(reportPath, expectedPath, expectedDatabase, expectedRunId) {
  if (!reportPath) return { supplied: false, passed: false, reason: 'storage I/O evidence file is missing' };
  const reportPathValue=path.isAbsolute(reportPath)?reportPath:path.resolve(root,reportPath);
  const absoluteReport=await realpath(reportPathValue);
  const allowedReports=path.resolve(root,'artifacts/p02-benchmarks')+path.sep;
  if(!absoluteReport.startsWith(allowedReports)) throw new Error('I/O evidence must be retained under artifacts/p02-benchmarks/');
  const reportBytes=await readFile(absoluteReport);
  const reportSha256=createHash('sha256').update(reportBytes).digest('hex');
  const sidecarParts=(await readFile(`${absoluteReport}.sha256`,'utf8')).trim().split(/\s+/);
  if(sidecarParts[0]!==reportSha256) throw new Error('I/O evidence checksum sidecar does not match');
  const report = JSON.parse(reportBytes.toString('utf8'));
  const pathMatches = await realpath(report.scratchPath).then((p) => p === expectedPath).catch(() => false);
  const databaseMatches = !expectedDatabase || report.databaseName === expectedDatabase;
  const runMatches = !expectedRunId || report.runId === expectedRunId;
  const disposableVerified = report.disposableHost === true && report.networkIsolated === true;
  const ageMs = Date.now() - Date.parse(report.testedAt ?? '');
  const fresh = Number.isFinite(ageMs) && ageMs >= 0 && ageMs <= MAX_IO_EVIDENCE_AGE_MS;
  const fileSizePass = Number(report.testFileBytes) >= MIN_IO_TEST_BYTES;
  const result = report.results ?? {};
  const ioPass = Number(result.sequentialReadMiBps) >= MIN_SEQUENTIAL_MIB_S &&
    Number(result.sequentialWriteMiBps) >= MIN_SEQUENTIAL_MIB_S &&
    Number(result.randomRead4kIops) >= MIN_RANDOM_IOPS &&
    Number(result.randomWrite4kIops) >= MIN_RANDOM_IOPS;
  return {
    supplied: true, passed: pathMatches && databaseMatches && runMatches && disposableVerified && fresh && fileSizePass && ioPass,
    reportPath:absoluteReport,sha256:reportSha256, scratchPathMatches: pathMatches, databaseMatches, runMatches, disposableVerified, fresh, fileSizePass, ioPass,
    testedAt: report.testedAt ?? null, testFileBytes: report.testFileBytes ?? null,
    fioVersion: report.fioVersion ?? null, results: result,
    failedRequirements: [!pathMatches && 'scratch path must match exactly', !databaseMatches && 'database target mismatch',
      !runMatches && 'I/O evidence run ID mismatch', !disposableVerified && 'report must confirm disposable host and isolated network',
      !fresh && 'I/O evidence older than 24 hours or timestamp invalid', !fileSizePass && 'I/O test file must be at least 16 GiB',
      !ioPass && `requires >=${MIN_SEQUENTIAL_MIB_S} MiB/s sequential read/write and >=${MIN_RANDOM_IOPS} 4 KiB read/write IOPS`].filter(Boolean),
  };
}

export async function inspectHost(args) {
  const target = await realpath(args.path);
  const filesystem = await statfs(target, { bigint: true });
  const freeBytes = Number(filesystem.bavail * filesystem.bsize);
  const mem = readMeminfo();
  const modelArgs=['scripts/p02-scale-preflight.py','--tier','all','--path',target];
  if(args.calibrationEvidence) modelArgs.push('--calibration-evidence',args.calibrationEvidence);
  const modelResult = spawnSync('python3', modelArgs, {
    cwd: root, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024,
  });
  if (![0, 2].includes(modelResult.status ?? -1)) throw new Error(`Read-only model preflight failed: ${modelResult.stderr}`);
  const model = JSON.parse(modelResult.stdout);
  const databaseName = args.database ?? null;
  if(args.command==='verify'&&!args.runId)throw new Error('verify mode requires the explicit T39 run ID');
  const ioEvidence = args.command === 'verify' ? await readIoReport(args.ioReport, target, databaseName,args.runId)
    : { supplied: false, passed: false, reason: 'plan mode does not verify storage I/O' };
  const gates = {
    freeSpace300GiB: freeBytes >= MIN_FREE_BYTES,
    recommendedScratch1TiB:freeBytes>=RECOMMENDED_FREE_BYTES,
    modelFreeSpaceAndRam: model.disk_pass && model.memory_pass,
    availableRam64GiB: mem.effectiveAvailableBytes >= MIN_RAM_BYTES,
    minimumPhysicalCores: (physicalCpuCount() ?? 0) >= 16,
    storageIo: ioEvidence.passed,
    databaseNameBound: args.command !== 'verify' || /^fibermap_p02_bench_[a-zA-Z0-9_-]+$/.test(databaseName ?? ''),
    calibratedModel: model.estimates_are_calibrated===true,
    calibrationRequired:args.requireCalibrated===true,
  };
  const mount = mountIdentity(target);
  const passed=Object.entries(gates).every(([name,value])=>name==='calibratedModel'&&!args.requireCalibrated?true:value);
  return {
    schemaVersion: 1, checkedAt: new Date().toISOString(), mode: args.command,
    safeBoundary: 'read-only host inspection; no database connection and no dataset generation',
    path: target, mount, filesystem: { totalBytes: Number(filesystem.blocks * filesystem.bsize), availableBytes: freeBytes },
    memory: mem, logicalCpuCount: os.cpus().length, physicalCoreCount: physicalCpuCount(),
    databaseName, model, ioEvidence, gates, passed,
    minimums: { freeBytes300GiB: MIN_FREE_BYTES, availableRam64GiB: MIN_RAM_BYTES,
      recommendedFreeBytes1TiB:RECOMMENDED_FREE_BYTES,
      sequentialMiBps: MIN_SEQUENTIAL_MIB_S, random4kIops: MIN_RANDOM_IOPS, testFileBytes: MIN_IO_TEST_BYTES },
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const evidence = await inspectHost(args);
  const output = `${JSON.stringify(evidence, null, 2)}\n`;
  process.stdout.write(output);
  if (args.output) {
    const absolute = path.resolve(root, args.output);
    const allowed = path.resolve(root, 'artifacts/p02-benchmarks') + path.sep;
    if (!absolute.startsWith(allowed)) throw new Error('--output must be a new file under artifacts/p02-benchmarks/');
    if(existsSync(absolute)||existsSync(`${absolute}.sha256`))throw new Error('host evidence output/checksum already exists');
    await mkdir(path.dirname(absolute), { recursive: true });
    await writeFile(absolute, output, { flag: 'wx', mode: 0o600 });
    const digest=createHash('sha256').update(output).digest('hex');
    await writeFile(`${absolute}.sha256`,`${digest}  ${path.basename(absolute)}\n`,{flag:'wx',mode:0o600});
  }
  process.exitCode = evidence.passed ? 0 : 2;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => { process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`); process.exitCode = 2; });
}
