#!/usr/bin/env node

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { realpath } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { inspectHost } from './p02-scale-host-check.mjs';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const require = createRequire(path.join(root, 'apps/api/package.json'));
const { Pool } = require('pg');
const TIERS = new Set(['all', 'strands-1m', 'strands-10m', 'geometry-5m', 'claims-50m']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REQUIRED_CONFIRMATION = 'I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE';

function parseArgs(argv) {
  const result = { command: argv[0] ?? 'plan', tier: 'all', iterations: 10 };
  for (let index = 1; index < argv.length; index += 1) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (flag === '--tier' && value) {
      result.tier = value;
      index += 1;
    } else if (flag === '--iterations' && value) {
      result.iterations = Number(value);
      index += 1;
    } else if (flag === '--tenant' && value) {
      result.tenantId = value;
      index += 1;
    } else if (flag === '--principal' && value) {
      result.principalId = value;
      index += 1;
    } else if (flag === '--start-kind' && value) {
      result.startKind = value;
      index += 1;
    } else if (flag === '--start-id' && value) {
      result.startId = value;
      index += 1;
    } else if (flag === '--cable-id' && value) {
      result.cableId = value;
      index += 1;
    } else if (flag === '--support-asset-id' && value) {
      result.supportAssetId = value;
      index += 1;
    } else if (flag === '--tube-id' && value) {
      result.tubeId = value;
      index += 1;
    } else if (flag === '--direction' && value) {
      result.direction = value;
      index += 1;
    } else if (flag === '--run-id' && value) {
      result.runId = value;
      index += 1;
    } else if (flag === '--output' && value) {
      result.output = value;
      index += 1;
    } else if (flag === '--path' && value) {
      result.path = value;
      index += 1;
    } else if (flag === '--calibration-evidence' && value) {
      result.calibrationEvidence = value;
      index += 1;
    } else {
      throw new Error(`Unknown or incomplete argument: ${flag}`);
    }
  }
  return result;
}

function capacityPreflight(tier, targetPath, calibrationEvidence) {
  const args = ['scripts/p02-scale-preflight.py', '--tier', tier];
  if (targetPath) args.push('--path', targetPath);
  if (calibrationEvidence) args.push('--calibration-evidence', calibrationEvidence);
  const result = spawnSync('python3', args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (![0, 2].includes(result.status ?? -1)) {
    throw new Error(`Read-only capacity preflight failed unexpectedly: ${result.stderr}`);
  }
  return { code: result.status, result: JSON.parse(result.stdout) };
}

async function plan(args) {
  if (!TIERS.has(args.tier)) throw new Error(`Unsupported profile: ${args.tier}`);
  const preflight = capacityPreflight(args.tier, args.path, args.calibrationEvidence);
  process.stdout.write(
    `${JSON.stringify(
      {
        harness: 'P02 disposable read-only workload measurement',
        dataGeneration: 'not performed by this runner',
        profile: args.tier,
        capacityPreflightExitCode: preflight.code,
        capacity: preflight.result,
        nextRequirements: [
          'dedicated disposable benchmark host and database',
          'calibrated WAL/index/temp/recovery coefficients',
          'approved representative dataset generator and cleanup plan',
        ],
      },
      null,
      2,
    )}\n`,
  );
  return preflight.code;
}

async function validateMeasureArgs(args) {
  if (!TIERS.has(args.tier) || args.tier === 'all')
    throw new Error('measure requires one named tier; run --tier all in plan mode for the combined gate');
  if (!Number.isInteger(args.iterations) || args.iterations < 1 || args.iterations > 100)
    throw new Error('--iterations must be between 1 and 100');
  if (!UUID.test(args.tenantId ?? '') || !UUID.test(args.principalId ?? ''))
    throw new Error('measure requires valid --tenant and --principal UUIDs');
  if (args.cableId && !UUID.test(args.cableId)) throw new Error('--cable-id must be a UUID');
  if (args.supportAssetId && !UUID.test(args.supportAssetId)) throw new Error('--support-asset-id must be a UUID');
  if (!args.cableId && !args.supportAssetId) throw new Error('measure requires --cable-id or --support-asset-id');
  if (args.tubeId && !UUID.test(args.tubeId)) throw new Error('--tube-id must be a UUID');
  if(args.cableId&&(!UUID.test(args.startId??'')||!['STRAND_END','D04_PORT'].includes(args.startKind??'')))
    throw new Error('cable workload requires --start-kind and --start-id for topology tracing');
  if(args.cableId&&!['FORWARD','REVERSE'].includes(args.direction??'FORWARD')) throw new Error('--direction must be FORWARD or REVERSE');
  if (process.env.TEST_ISOLATED_DB !== 'true')
    throw new Error('measure requires TEST_ISOLATED_DB=true');
  if (process.env.FIM_BENCH_DISPOSABLE_CONFIRMATION !== REQUIRED_CONFIRMATION)
    throw new Error('the disposable benchmark database confirmation is missing');
  if (!process.env.FIM_BENCH_DATABASE_URL)
    throw new Error('FIM_BENCH_DATABASE_URL is required; application/default URLs are never used');
  if (!process.env.FIM_BENCH_CONFIRM_DATABASE)
    throw new Error('FIM_BENCH_CONFIRM_DATABASE is required');
  if(!UUID.test(args.runId??'')||process.env.FIM_BENCH_RUN_ID!==args.runId)
    throw new Error('--run-id must be a UUID matching FIM_BENCH_RUN_ID');
  if (!process.env.FIM_BENCH_SCRATCH_PATH || !process.env.FIM_BENCH_IO_EVIDENCE_PATH)
    throw new Error('FIM_BENCH_SCRATCH_PATH and FIM_BENCH_IO_EVIDENCE_PATH are required');
  if (!args.calibrationEvidence || !args.calibrationEvidence.startsWith('artifacts/p02-benchmarks/'))
    throw new Error('measuring requires --calibration-evidence under artifacts/p02-benchmarks/');
  const scratch=await realpath(args.path??process.env.FIM_BENCH_SCRATCH_PATH).catch(()=>null);
  const configuredScratch=await realpath(process.env.FIM_BENCH_SCRATCH_PATH).catch(()=>null);
  if(!scratch||scratch!==configuredScratch)throw new Error('--path must resolve to the explicitly verified FIM_BENCH_SCRATCH_PATH');
  if (!args.output || !args.output.startsWith('artifacts/p02-benchmarks/'))
    throw new Error('--output must be a new path under artifacts/p02-benchmarks/');
  const output=path.resolve(root,args.output),allowed=path.resolve(root,'artifacts/p02-benchmarks')+path.sep;
  if(!output.startsWith(allowed)||existsSync(output)||existsSync(`${output}.sha256`))
    throw new Error('--output must be a new path under artifacts/p02-benchmarks/');
}

async function measure(args) {
  await validateMeasureArgs(args);
  const scratchPath=args.path??process.env.FIM_BENCH_SCRATCH_PATH;
  const preflight = capacityPreflight(args.tier, scratchPath, args.calibrationEvidence);
  if (
    preflight.code !== 0 ||
    preflight.result.estimates_are_calibrated !== true ||
    preflight.result.disk_pass !== true ||
    preflight.result.memory_pass !== true
  ) {
    process.stderr.write(
      `${JSON.stringify({
        execution: 'BLOCKED',
        reason: 'capacity must pass disk, memory, and calibrated-estimate gates before database access',
        capacity: preflight.result,
      }, null, 2)}\n`,
    );
    return 2;
  }

  const benchmarkUrl = new URL(process.env.FIM_BENCH_DATABASE_URL);
  const confirmedDatabase = process.env.FIM_BENCH_CONFIRM_DATABASE;
  if (
    !benchmarkUrl.pathname.slice(1).startsWith('fibermap_p02_bench_') ||
    confirmedDatabase !== benchmarkUrl.pathname.slice(1) || !confirmedDatabase.endsWith(args.runId)
  ) {
    throw new Error('benchmark database name must use and exactly match fibermap_p02_bench_*');
  }
  const hostEvidence=await inspectHost({command:'verify',path:process.env.FIM_BENCH_SCRATCH_PATH,
    ioReport:process.env.FIM_BENCH_IO_EVIDENCE_PATH,database:confirmedDatabase,
    calibrationEvidence:args.calibrationEvidence,runId:args.runId,requireCalibrated:true});
  if(!hostEvidence.passed||hostEvidence.filesystem.availableBytes<300*1024**3||hostEvidence.memory.effectiveAvailableBytes<64*1024**3){
    process.stderr.write(`${JSON.stringify({execution:'BLOCKED',reason:'host capacity/storage-I/O gates failed',hostEvidence},null,2)}\n`);
    return 2;
  }

  const pool = new Pool({ connectionString: benchmarkUrl.toString(), max: 1, application_name: 'p02-scale-readonly' });
  let result;
  try {
    const client = await pool.connect();
    try {
      const identity = await client.query(
        `SELECT current_database() AS database_name, current_setting('server_version') AS server_version,
                current_user AS current_role`,
      );
      if (identity.rows[0]?.database_name !== confirmedDatabase)
        throw new Error('connected database identity differs from the explicit disposable target');
      await client.query('BEGIN READ ONLY');
      try {
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [args.tenantId]);
      await client.query("SELECT set_config('app.principal_id',$1,true)", [args.principalId]);
      await client.query('SET LOCAL ROLE fm_d05_runtime');
       const statsBefore = await client.query(
        `SELECT xact_commit::text, blks_read::text, blks_hit::text, tup_inserted::text,
                tup_updated::text, tup_deleted::text, temp_files::text, temp_bytes::text,
                deadlocks::text
           FROM pg_catalog.pg_stat_database WHERE datname=current_database()`,
      );
       const counts = await client.query(
          `SELECT
             (SELECT count(*)::text FROM fiber.strand WHERE tenant_id=$1::uuid) AS strands,
             (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid) AS claims,
             (SELECT count(*)::text FROM fiber.cable WHERE tenant_id=$1::uuid AND route IS NOT NULL) AS cable_routes,
             (SELECT COALESCE(sum(pg_catalog.pg_total_relation_size(c.oid)),0)::text
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname='fiber' AND c.relkind IN ('r','i','m')) AS total_d05_bytes`,
          [args.tenantId],
        );
      const querySpecs=[];
      if(args.cableId) querySpecs.push(
        {name:'cable-list',role:'fm_d05_runtime',sql:`SELECT resource FROM fiber.list_cables($1::uuid,$2::uuid,NULL,NULL,NULL,NULL,NULL,
          NULL,NULL,NULL,NULL,100,NULL)`,params:[args.tenantId,args.principalId]},
        {name:'cable-detail',role:'fm_d05_runtime',sql:'SELECT fiber.get_cable($1::uuid,$2::uuid,$3::uuid) AS resource',
          params:[args.tenantId,args.principalId,args.cableId]},
        {name:'strand-list',role:'fm_d05_runtime',sql:'SELECT resource FROM fiber.list_strands($1::uuid,$2::uuid,$3::uuid,$4::uuid,100,NULL)',
          params:[args.tenantId,args.principalId,args.cableId,args.tubeId??null]},
        {name:'topology-trace',role:'fm_d05_runtime',sql:`SELECT fiber.trace_topology($1::uuid,$2::uuid,$3,$4::uuid,$5,
          NULL,NULL,NULL,2000,100) AS resource`,
          params:[args.tenantId,args.principalId,args.startKind,args.startId,args.direction??'FORWARD']});
      if(args.supportAssetId) querySpecs.push({name:'support-asset-detail',role:'fm_d04_runtime',
        sql:'SELECT physical.get_support_asset($1::uuid,$2::uuid,$3::uuid) AS resource',
        params:[args.tenantId,args.principalId,args.supportAssetId]});
      if(args.supportAssetId) querySpecs.push({name:'support-asset-spatial-bbox',role:'fm_d04_command_owner',
        sql:`SELECT count(*)::text AS matching_features FROM physical.support_asset a
          WHERE a.tenant_id=$1::uuid AND a.geometry IS NOT NULL AND
            public.ST_Intersects(a.geometry,public.ST_MakeEnvelope(-120,25,-119,26,4326)::public.geography)`,
        params:[args.tenantId]});
      const readMeasurements={};const queryPlans={};
      for(const spec of querySpecs){
        await client.query(`SET LOCAL ROLE ${spec.role}`);
        const plan=await client.query(`EXPLAIN (FORMAT JSON,COSTS,VERBOSE,SETTINGS) ${spec.sql}`,spec.params);
         queryPlans[spec.name]=plan.rows[0]?.['QUERY PLAN']??null;
         const latencies=[];const rowsPerIteration=[];const traces=[];
         for(let iteration=0;iteration<args.iterations;iteration++){
           const started=performance.now();const response=await client.query(spec.sql,spec.params);
           latencies.push(performance.now()-started);rowsPerIteration.push(response.rowCount??0);
           if(spec.name==='topology-trace')traces.push(response.rows[0]?.resource);
         }
        readMeasurements[spec.name]={latenciesMs:latencies,p50Ms:percentile(latencies,.50),
           p95Ms:percentile(latencies,.95),p99Ms:percentile(latencies,.99),rowsPerIteration,
           ...(spec.name==='topology-trace'?{direction:args.direction??'FORWARD',
             statuses:traces.map(t=>t?.status??'NO_RESULT'),visitedEndpoints:traces.map(t=>t?.visitedEndpointCount??0)}:{})};
        await client.query('RESET ROLE');
      }
      const statsAfter = await client.query(
        `SELECT xact_commit::text, blks_read::text, blks_hit::text, tup_inserted::text,
                tup_updated::text, tup_deleted::text, temp_files::text, temp_bytes::text,
                deadlocks::text
           FROM pg_catalog.pg_stat_database WHERE datname=current_database()`,
      );
      const tableIo = await client.query(
        `SELECT schemaname,relname,
                seq_scan::text,idx_scan::text,n_tup_ins::text,n_tup_upd::text,n_tup_del::text,
                COALESCE(heap_blks_read,0)::text AS heap_blks_read,
                COALESCE(heap_blks_hit,0)::text AS heap_blks_hit
           FROM pg_catalog.pg_stat_user_tables t
           LEFT JOIN pg_catalog.pg_statio_user_tables io USING(schemaname,relname)
          WHERE schemaname IN ('fiber','physical')
          ORDER BY schemaname,relname`,
      );
        await client.query('COMMIT');
        result = {
          runId:args.runId,
          profile: args.tier,
          measuredAt: new Date().toISOString(),
          database: identity.rows[0],
          tenantId: args.tenantId,
          counts: counts.rows[0],
          databaseStatsBefore: statsBefore.rows[0],
          databaseStatsAfter: statsAfter.rows[0],
          tableIo,
          queryPlans,
          readMeasurements,
          iterations: args.iterations,
          memory: { totalBytes: os.totalmem(), freeBytes: os.freemem() },
          filesystem: filesystemSnapshot(scratchPath),
          hostEvidence,
          dataGeneration: 'none; this runner only measures an already provisioned disposable fixture',
        };
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      }
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }

  const outputPath = path.resolve(root, args.output);
  const allowedRoot = path.resolve(root, 'artifacts/p02-benchmarks') + path.sep;
  if (!outputPath.startsWith(allowedRoot)) throw new Error('benchmark output escapes the artifact directory');
  await mkdir(path.dirname(outputPath), { recursive: true });
  const bytes = Buffer.from(`${JSON.stringify(result, null, 2)}\n`);
  await writeFile(outputPath, bytes, { flag: 'wx', mode: 0o600 });
  const digest=createHash('sha256').update(bytes).digest('hex');
  await writeFile(`${outputPath}.sha256`,`${digest}  ${path.basename(outputPath)}\n`,{flag:'wx',mode:0o600});
  process.stdout.write(`${JSON.stringify({ output: args.output, sha256: digest }, null, 2)}\n`);
  return 0;
}

function percentile(values, quantile) {
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.max(0, Math.ceil(sorted.length * quantile) - 1)];
}

function filesystemSnapshot(target) {
  const text = execFileSync('df', ['-B1', '--output=size,used,avail', target], { encoding: 'utf8' });
  const row = text.trim().split('\n').at(-1)?.trim().split(/\s+/).map(Number);
  if (!row || row.length !== 3) throw new Error('unable to measure benchmark filesystem');
  return { totalBytes: row[0], usedBytes: row[1], availableBytes: row[2] };
}

try {
  const args = parseArgs(process.argv.slice(2));
  if (args.command === 'plan') process.exitCode = await plan(args);
  else if (args.command === 'measure') process.exitCode = await measure(args);
  else throw new Error('usage: p02-scale-benchmark.mjs plan|measure --tier <profile>');
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 2;
}
