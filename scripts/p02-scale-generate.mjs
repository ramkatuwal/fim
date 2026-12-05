#!/usr/bin/env node

// Seed generator for P02-T39. `plan` is non-connecting. `generate` is only
// permitted on a preflight- and I/O-verified, disposable p02_bench database.
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { inspectHost } from './p02-scale-host-check.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const require = createRequire(path.join(ROOT, 'apps/api/package.json'));
const { Pool } = require('pg');
const BATCH = 5_000;
const GIB = 1024 ** 3;
const GENERATE_CONFIRMATION = 'I_CONFIRM_THIS_IS_A_NEW_DISPOSABLE_P02_BENCHMARK_DATABASE';
const DB_CONFIRMATION = 'I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE';
const PROFILES = Object.freeze({
  calibration: { strands: 100_000, geometry: 50_000, claimJointRecords: 500_000, memoryGiB: 8 },
  'strands-1m': { strands: 1_000_000, geometry: 0, claimJointRecords: 0, memoryGiB: 8 },
  'strands-10m': { strands: 10_000_000, geometry: 0, claimJointRecords: 0, memoryGiB: 24 },
  'geometry-5m': { strands: 0, geometry: 5_000_000, claimJointRecords: 0, memoryGiB: 24 },
  'claims-50m': { strands: 10_000_000, geometry: 0, claimJointRecords: 50_000_000, memoryGiB: 48 },
  all: { strands: 10_000_000, geometry: 5_000_000, claimJointRecords: 50_000_000, memoryGiB: 48 },
});

export function parseArgs(argv) {
  const args = { command: argv[0] ?? 'plan', tier: 'all', batchSize: BATCH };
  for (let i = 1; i < argv.length; i += 1) {
    const key = argv[i];
    const value = argv[i + 1];
    if (key === '--tier' && value) { args.tier = value; i += 1; }
    else if (key === '--seed' && value) { args.seed = value; i += 1; }
    else if (key === '--run-id' && value) { args.runId = value; i += 1; }
    else if (key === '--tenant' && value) { args.tenantId = value; i += 1; }
    else if (key === '--principal' && value) { args.principalId = value; i += 1; }
    else if (key === '--batch-size' && value) { args.batchSize = Number(value); i += 1; }
    else if (key === '--manifest' && value) { args.manifest = value; i += 1; }
    else if (key === '--confirm-generate' && value) { args.confirmGenerate = value; i += 1; }
    else throw new Error(`Unknown or incomplete argument: ${key}`);
  }
  if (!['plan', 'generate'].includes(args.command)) throw new Error('usage: p02-scale-generate.mjs plan|generate --tier <profile>');
  if (!PROFILES[args.tier]) throw new Error(`unsupported profile: ${args.tier}`);
  if (!Number.isInteger(args.batchSize) || args.batchSize < 100 || args.batchSize > 20_000)
    throw new Error('--batch-size must be an integer from 100 through 20000');
  return args;
}

function claimPlan(strands, claimJointRecords) {
  if (claimJointRecords === 0) return { pathClaimsPerWave: 0, spliceClaimsPerMainWave: 0,
    spliceClaimsByWave: [0,0,0], claimRows: 0, spliceJointRows: 0, claimJointRows: 0,
    patchRows: 0, writeReserveStrands: 0, writeSamplePairs: 0, seededClaimJointRows: 0,
    extraPatchWaves: [], mainPathStrands: strands };
  const writeSamplePairs = Math.min(1_000, Math.max(100, Math.floor(strands * 0.001)));
  const writeReserveStrands = writeSamplePairs + 1;
  const mainPathStrands = strands - writeReserveStrands;
  const pathClaimsPerWave = mainPathStrands - 1;
  const spliceJointRows = Math.round(claimJointRecords * 0.4);
  const firstSpliceClaims = Math.floor(spliceJointRows / 3);
  const spliceClaimsByWave = [firstSpliceClaims, firstSpliceClaims, spliceJointRows - 2 * firstSpliceClaims];
  const mainClaimRows = pathClaimsPerWave * 3;
  const writeSampleClaimRows = claimJointRecords === 50_000_000 || claimJointRecords === 500_000 ? writeSamplePairs : 0;
  const seededClaimJointRows = claimJointRecords - writeSampleClaimRows;
  const extraPatchRows = seededClaimJointRows - mainClaimRows - spliceJointRows;
  const claimRows = mainClaimRows + extraPatchRows;
  const patchRows = claimRows - spliceJointRows;
  const extraPatchWaves = [];
  for (let left = extraPatchRows; left > 0; left -= writeSamplePairs)
    extraPatchWaves.push(Math.min(writeSamplePairs, left));
  if (extraPatchRows < 0 || pathClaimsPerWave < 1 || spliceClaimsByWave.some((n) => n > pathClaimsPerWave))
    throw new Error('profile cannot be represented by the planned non-cyclic claim waves');
  return { pathClaimsPerWave, spliceClaimsByWave, mainClaimRows, claimRows, spliceJointRows,
    claimJointRows: seededClaimJointRows, seededClaimJointRows, patchRows,
    writeReserveStrands, writeSamplePairs: writeSampleClaimRows, extraPatchRows, extraPatchWaves,
    mainPathStrands };
}

export function buildPlan(tier, seed) {
  const profile = PROFILES[tier];
  const claims = claimPlan(profile.strands, profile.claimJointRecords);
  const cableCount = profile.strands ? Math.max(1, profile.strands / 10_000) : 0;
  const planned = {
    schemaVersion: 1, profile: tier, seed, cardinality: {
      strands: profile.strands, geometryFeatures: profile.geometry,
      claimRows: claims.claimRows, spliceJointRows: claims.spliceJointRows,patchRows:claims.patchRows,
      claimJointRecordCap: profile.claimJointRecords, claimJointRowsSeeded: claims.seededClaimJointRows,
      claimJointRowsAfterWriteSample: claims.seededClaimJointRows + claims.writeSamplePairs,
      supportStrandPopulationCountedOnce: profile.claimJointRecords > 0,
      writeReserveStrands: claims.writeReserveStrands, writeSampleConnections: claims.writeSamplePairs,
      writeSampleCableUpdates: claims.mainPathStrands>0?Math.min(cableCount,1_000):0,
      writeSampleGeometryUpdates: profile.geometry>0?Math.min(profile.geometry,1_000):0,
      extraHistoricalPatchWaveSizes: claims.extraPatchWaves,
    },
    shape: { cableCount, tubesPerCable: profile.strands ? 10 : 0,
      strandEndsPerStrand: profile.strands ? 2 : 0, endpointReferencesPerStrandEnd: profile.claimJointRecords ? 1 : 0,
      endpointCount: profile.claimJointRecords ? profile.strands * 2 : 0,
      endpointClaimEdgesPerMainWave: claims.pathClaimsPerWave,
      writeReservePathStartPair: claims.writeSamplePairs ? claims.mainPathStrands + 1 : 0,
      spliceClaimsPerMainWave: claims.spliceClaimsByWave,
      temporalWaves: profile.claimJointRecords ? 3 + claims.extraPatchWaves.length : 0,
      claimKindMix: profile.claimJointRecords ? { SPLICE: claims.spliceJointRows, PATCH: claims.patchRows } : {},
    },
    batchSize: BATCH,
    fixtureSemantics: [
      'Uses a deterministic seeded topology and database-generated strand_end UUIDs; row content and edge assignment are reproducible, physical strand_end IDs are captured in the manifest.',
      'Claim/joint cap counts connection_claim + splice_joint rows together; patch subtype and endpoint rows are additional relations and are reported separately.',
      'Three main temporal waves form a linear path over the non-reserved strands; separately closed historical patch paths fill the combined claim/joint cap without introducing a cycle. The active write-reserve path is not connected until the measured owner-command write sample.',
      'Synthetic seed rows are inserted as trusted fixture data under the owner roles with normal RLS, FK, exclusion, and deferred completeness checks enabled; seed inserts do not emit per-row D11/outbox events.',
      'The generator uses shared cable guards for descendant inventory and claim writers. It never deletes data or resumes a partially loaded database.',
    ],
    safety: { planModeConnectsToDatabase: false, generationRequiresDisposableDatabase: true,
      requiresCapacityAndStorageIoEvidence: true, requiresExplicitCliConfirmation: true,
      destructiveCleanup: 'none; discard only the entire uniquely named disposable database/volume after evidence export' },
  };
  return planned;
}

export function geometryForFeature(index) {
  const longitude=-125+(index%100_000)*0.0005;
  const latitude=25+(index%10_000)*0.0005;
  if(index%10<7) return {type:'Point',coordinates:[longitude,latitude]};
  if(index%10<9) return {type:'LineString',coordinates:[[longitude,latitude],[longitude+0.001,latitude+0.001]]};
  return {type:'Polygon',coordinates:[[[longitude,latitude],[longitude+0.001,latitude],
    [longitude+0.001,latitude+0.001],[longitude,latitude+0.001],[longitude,latitude]]]};
}

export function geometryFeatureSample(seed, runId, index) {
  const tag=seed.toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,8);
  const code=`p02-${tag}-${runId.slice(0,6)}-${index}`;
  return { id:deterministicUuid(`${seed}:geometry:${index}`),code,
    name:`Synthetic asset ${index}`,
    supportType:['DUCT','POLE','TRENCH','CONDUIT'][index%4],geometry:geometryForFeature(index) };
}

function uuidSql(value) {
  const hash = `md5(${value})`;
  return `(substr(${hash},1,8)||'-'||substr(${hash},9,4)||'-'||substr(${hash},13,4)||'-'||substr(${hash},17,4)||'-'||substr(${hash},21,12))::uuid`;
}

function deterministicUuid(value) {
  const h=createHash('md5').update(value).digest('hex');
  return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20,32)}`;
}

export function validateGenerateArgs(args) {
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  if (!args.seed || !/^[a-zA-Z0-9_-]{8,128}$/.test(args.seed)) throw new Error('--seed must be 8–128 ASCII letters, digits, dash or underscore');
  if(!uuid.test(args.runId??''))throw new Error('--run-id must be a UUID for generation');
  if(process.env.FIM_BENCH_RUN_ID!==args.runId)throw new Error('FIM_BENCH_RUN_ID must exactly match --run-id');
  if (!uuid.test(args.tenantId ?? '') || !uuid.test(args.principalId ?? '')) throw new Error('--tenant and --principal UUIDs are required');
  if (args.confirmGenerate !== GENERATE_CONFIRMATION) throw new Error('explicit --confirm-generate token is required');
  if (process.env.TEST_ISOLATED_DB !== 'true') throw new Error('generation requires TEST_ISOLATED_DB=true');
  if (process.env.FIM_BENCH_DISPOSABLE_CONFIRMATION !== DB_CONFIRMATION) throw new Error('disposable database confirmation is missing');
  if (!process.env.FIM_BENCH_DATABASE_URL || !process.env.FIM_BENCH_CONFIRM_DATABASE)
    throw new Error('FIM_BENCH_DATABASE_URL and FIM_BENCH_CONFIRM_DATABASE are required; defaults are never used');
  const url = new URL(process.env.FIM_BENCH_DATABASE_URL);
  const database = decodeURIComponent(url.pathname.slice(1));
  if (!/^fibermap_p02_bench_[a-zA-Z0-9_-]+$/.test(database) || database !== process.env.FIM_BENCH_CONFIRM_DATABASE)
    throw new Error('database URL must exactly match the explicitly confirmed fibermap_p02_bench_* target');
  if(!database.endsWith(args.runId))throw new Error('benchmark database name must end with the explicit T39 run ID');
  if (!process.env.FIM_BENCH_SCRATCH_PATH || !process.env.FIM_BENCH_IO_EVIDENCE_PATH)
    throw new Error('FIM_BENCH_SCRATCH_PATH and FIM_BENCH_IO_EVIDENCE_PATH are required');
  if(args.tier!=='calibration'&&!process.env.FIM_BENCH_CALIBRATION_EVIDENCE_PATH)
    throw new Error('mandatory profiles require FIM_BENCH_CALIBRATION_EVIDENCE_PATH from a completed calibration run');
  if (!args.manifest || !args.manifest.startsWith('artifacts/p02-benchmarks/'))
    throw new Error('--manifest must be a new path under artifacts/p02-benchmarks/');
  return { database, url };
}

async function checkHost(args, database) {
  const evidence = await inspectHost({ command: 'verify', path: process.env.FIM_BENCH_SCRATCH_PATH,
    ioReport: process.env.FIM_BENCH_IO_EVIDENCE_PATH, database,
    calibrationEvidence:process.env.FIM_BENCH_CALIBRATION_EVIDENCE_PATH,runId:args.runId,
    requireCalibrated:args.tier!=='calibration' });
  if (!evidence.passed) throw new Error(`host safety gates failed: ${JSON.stringify(evidence.gates)}`);
  if (evidence.memory.effectiveAvailableBytes < 64 * GIB || evidence.filesystem.availableBytes < 300 * GIB)
    throw new Error('host does not satisfy the unchanged 300 GiB free / 64 GiB available execution floors');
  return evidence;
}

async function withRole(client, role, tenantId, principalId, action) {
  await client.query('BEGIN');
  try {
    await client.query(`SET LOCAL ROLE ${role}`);
    await client.query("SELECT set_config('app.tenant_id',$1,true), set_config('app.principal_id',$2,true)", [tenantId, principalId]);
    await client.query('SET CONSTRAINTS ALL DEFERRED');
    const value = await action();
    await client.query('COMMIT');
    return value;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  }
}

async function assertTarget(client, args) {
  const identity = await client.query(`SELECT current_database() AS db, current_user AS role,
    (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user) AS is_superuser,
    to_regclass('fiber.cable_lifecycle_guard') IS NOT NULL AS migration_035,
    to_regprocedure('fiber._lock_claim_lifecycle_guards(uuid,uuid[])') IS NOT NULL AS guard_function,
    to_regprocedure('fiber._lock_cable_lifecycle_guard(uuid,uuid,boolean)') IS NOT NULL AS inventory_guard_function,
    to_regclass('fiber.connection_claim_endpoint') IS NOT NULL AS claims_table,
    to_regclass('physical.support_asset') IS NOT NULL AS geometry_table`);
  const id = identity.rows[0];
  if (id.db !== process.env.FIM_BENCH_CONFIRM_DATABASE || !id.is_superuser)
    throw new Error('connected database/role does not match the confirmed isolated benchmark target');
  if (!id.migration_035 || !id.guard_function || !id.inventory_guard_function || !id.claims_table || !id.geometry_table)
    throw new Error('database is missing required Phase 02 schema/migrations 027 and 035');
  await client.query('BEGIN');
  try {
    await client.query("SELECT set_config('app.tenant_id',$1,true),set_config('app.principal_id',$2,true)",[args.tenantId,args.principalId]);
    const authorization = await client.query(`SELECT
      access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.read') AS read_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.cable.create') AS inventory_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.splice') AS splice_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.patch') AS patch_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'support_asset.create') AS geometry_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'site.create') AS site_ok`, [args.tenantId, args.principalId]);
    const a = authorization.rows[0];
    if (!a.read_ok || (PROFILES[args.tier].strands > 0 && !a.inventory_ok) ||
        (PROFILES[args.tier].claimJointRecords > 0 && (!a.splice_ok || !a.patch_ok)) ||
        (PROFILES[args.tier].geometry > 0 && (!a.geometry_ok || !a.site_ok)))
      throw new Error('benchmark principal lacks one or more tenant permissions for this profile');
    const counts = await client.query(`SELECT
        (SELECT count(*) FROM fiber.cable WHERE tenant_id=$1) AS cables,
        (SELECT count(*) FROM fiber.strand WHERE tenant_id=$1) AS strands,
        (SELECT count(*) FROM fiber.connection_claim WHERE tenant_id=$1) AS claims,
        (SELECT count(*) FROM fiber.connection_endpoint WHERE tenant_id=$1) AS endpoints,
        (SELECT count(*) FROM fiber.splice_assembly WHERE tenant_id=$1) AS splice_assemblies,
        (SELECT count(*) FROM fiber.topology_revision_shard WHERE tenant_id=$1) AS revision_shards,
        (SELECT count(*) FROM physical.support_asset WHERE tenant_id=$1) AS support_assets,
        (SELECT count(*) FROM physical.site WHERE tenant_id=$1 AND site_code LIKE $2||'%') AS benchmark_sites`,
      [args.tenantId,`p02-${args.seed.toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,12)}`]);
    const c = counts.rows[0];
    if (Object.values(c).some((value) => BigInt(value) !== 0n))
      throw new Error('target tenant has pre-existing benchmark data; use a fresh disposable tenant/database, no cleanup is performed');
    const tenant = await client.query('SELECT 1 FROM access.tenant WHERE id=$1::uuid', [args.tenantId]);
    if (!tenant.rowCount) throw new Error('confirmed benchmark tenant does not exist');
  } finally {
    await client.query('ROLLBACK').catch(()=>undefined);
  }
}

async function seedSite(client, args, plan) {
  const siteId = deterministicUuid(`${args.seed}:site`);
  const suffix = args.seed.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12);
  if (!suffix) throw new Error('seed must contain at least one alphanumeric character');
  const code = `p02-${suffix}-${plan.runId.slice(0, 8)}`;
  await withRole(client, 'fm_d04_command_owner', args.tenantId, args.principalId, async () => {
    await client.query(`INSERT INTO physical.site(tenant_id,id,site_code,site_code_key,name,name_key,timezone)
      VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,'UTC')`, [args.tenantId,siteId,code,code.toLowerCase(),`P02 benchmark site ${suffix}`,`p02 benchmark site ${suffix}`]);
  });
  return siteId;
}

async function insertGeometry(client, args, plan, siteId, count) {
  for (let start=1; start<=count; start+=args.batchSize) {
    const end=Math.min(count,start+args.batchSize-1);
    await withRole(client,'fm_d04_command_owner',args.tenantId,args.principalId,async()=>{
      await client.query(`INSERT INTO physical.support_asset(
        tenant_id,id,site_id,support_type,asset_code,asset_code_key,name,name_key,geometry)
      SELECT $1::uuid, ${uuidSql("$2::text||':geometry:'||g::text")}, $3::uuid,
        CASE g%4 WHEN 0 THEN 'DUCT' WHEN 1 THEN 'POLE' WHEN 2 THEN 'TRENCH' ELSE 'CONDUIT' END,
        $4||'-'||g::text, lower($4||'-'||g::text), 'Synthetic asset '||g::text, lower('synthetic asset '||g::text),
        public.ST_GeogFromText(CASE WHEN g%10<7 THEN
          format('POINT(%s %s)',-125.0+(g%100000)*0.0005,25.0+(g%10000)*0.0005)
        WHEN g%10<9 THEN format('LINESTRING(%s %s,%s %s)',-125.0+(g%100000)*0.0005,
          25.0+(g%10000)*0.0005,-124.999+(g%100000)*0.0005,25.001+(g%10000)*0.0005)
        ELSE format('POLYGON((%s %s,%s %s,%s %s,%s %s,%s %s))',
          -125.0+(g%100000)*0.0005,25.0+(g%10000)*0.0005,
          -124.999+(g%100000)*0.0005,25.0+(g%10000)*0.0005,
          -124.999+(g%100000)*0.0005,25.001+(g%10000)*0.0005,
          -125.0+(g%100000)*0.0005,25.001+(g%10000)*0.0005,
          -125.0+(g%100000)*0.0005,25.0+(g%10000)*0.0005) END)
      FROM generate_series($5::bigint,$6::bigint) g`, [args.tenantId,args.seed,siteId,
        `p02-${args.seed.toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,8)}-${plan.runId.slice(0,6)}`,start,end]);
    });
  }
}

async function insertFiberInventory(client,args,plan) {
  const n=plan.cardinality.strands;
  if (!n) return;
  const cables=n/10_000;
  const strandsPerTube=n/(cables*10);
  if (!Number.isInteger(cables)||!Number.isInteger(strandsPerTube)) throw new Error('profile strand count must divide into deterministic cable/tube shape');
  const suffix=args.seed.toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,8);
  await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
    await client.query(`INSERT INTO fiber.cable(tenant_id,id,cable_code,cable_code_key,name,name_key,cable_type,created_by_ref,updated_by_ref)
      SELECT $1::uuid,${uuidSql("$2::text||':cable:'||g::text")},
        'p02-'||$3||'-c'||lpad(g::text,7,'0'),lower('p02-'||$3||'-c'||lpad(g::text,7,'0')),
        'Synthetic cable '||g::text,lower('synthetic cable '||g::text),'DISTRIBUTION',$4::uuid,$4::uuid
      FROM generate_series(1,$5::integer) g`,[args.tenantId,args.seed,suffix,args.principalId,cables]);
  });
  const tubeCount=cables*10;
  await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
    const guardIds=await client.query('SELECT id FROM fiber.cable WHERE tenant_id=$1::uuid ORDER BY id',[args.tenantId]);
    for(const row of guardIds.rows)
      await client.query('SELECT fiber._lock_cable_lifecycle_guard($1::uuid,$2::uuid,false)',[args.tenantId,row.id]);
    await client.query(`INSERT INTO fiber.tube(tenant_id,id,cable_id,tube_number,tube_number_key)
      SELECT $1::uuid,${uuidSql("$2::text||':tube:'||g::text")},
        ${uuidSql("$2::text||':cable:'||ceil(g::numeric/10)::bigint::text")},
        lpad(((g-1)%10+1)::text,2,'0'),lpad(((g-1)%10+1)::text,2,'0')
      FROM generate_series(1,$3::integer) g`,[args.tenantId,args.seed,tubeCount]);
  });
  for(let start=1;start<=n;start+=args.batchSize){
    const end=Math.min(n,start+args.batchSize-1);
    await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
      const guardIds=await client.query(`SELECT DISTINCT c.id FROM fiber.cable c
        JOIN generate_series($2::bigint,$3::bigint) g
          ON c.id=${uuidSql("$4::text||':cable:'||((g-1)/$5::integer+1)::text")}
        WHERE c.tenant_id=$1::uuid ORDER BY c.id`,
        [args.tenantId,start,end,args.seed,10*strandsPerTube]);
      for(const row of guardIds.rows)
        await client.query('SELECT fiber._lock_cable_lifecycle_guard($1::uuid,$2::uuid,false)',[args.tenantId,row.id]);
      await client.query(`INSERT INTO fiber.strand(tenant_id,id,cable_id,tube_id,strand_number,strand_number_key,color,fiber_type)
        SELECT $1::uuid,${uuidSql("$2::text||':strand:'||g::text")},
          ${uuidSql("$2::text||':cable:'||((g-1)/$3::integer+1)::text")},
          ${uuidSql("$2::text||':tube:'||(((g-1)/$4::integer)+1)::text")},
          lpad((((g-1)%$4::integer)%$5::integer+1)::text,6,'0'),
          lpad((((g-1)%$4::integer)%$5::integer+1)::text,6,'0'),
          CASE g%12 WHEN 0 THEN 'BLUE' WHEN 1 THEN 'ORANGE' WHEN 2 THEN 'GREEN' WHEN 3 THEN 'BROWN'
            WHEN 4 THEN 'SLATE' WHEN 5 THEN 'WHITE' WHEN 6 THEN 'RED' WHEN 7 THEN 'BLACK'
            WHEN 8 THEN 'YELLOW' WHEN 9 THEN 'VIOLET' WHEN 10 THEN 'ROSE' ELSE 'AQUA' END,
          CASE g%5 WHEN 0 THEN 'MULTI_MODE' WHEN 1 THEN 'SINGLE_MODE' ELSE 'UNKNOWN' END
        FROM generate_series($6::bigint,$7::bigint) g`,[args.tenantId,args.seed,10*strandsPerTube,strandsPerTube,strandsPerTube,start,end]);
    });
  }
}

async function buildEndpoints(client,args,plan) {
  if (!plan.cardinality.claimJointRecordCap) return null;
  await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
    await client.query(`CREATE TEMP TABLE p02_bench_endpoint_map ON COMMIT PRESERVE ROWS AS
      WITH ranked AS (SELECT s.id strand_id,row_number() OVER(ORDER BY s.id) strand_ordinal
        FROM fiber.strand s WHERE s.tenant_id=$1::uuid),
      mapped AS (SELECT r.strand_ordinal,e.end_code,e.id strand_end_id,
          row_number() OVER(ORDER BY r.strand_ordinal,e.end_code) endpoint_seq,
          CASE e.end_code WHEN 'B' THEN 2*r.strand_ordinal-1 ELSE 2*r.strand_ordinal-2 END path_ordinal
        FROM ranked r JOIN fiber.strand_end e ON e.tenant_id=$1::uuid AND e.strand_id=r.strand_id)
      SELECT strand_ordinal,end_code,strand_end_id,endpoint_seq,path_ordinal,
        ${uuidSql("$3::text||':endpoint:'||strand_end_id::text")} endpoint_id
      FROM mapped`,[args.tenantId,plan.cardinality.strands,args.seed]);
    await client.query('CREATE UNIQUE INDEX ON p02_bench_endpoint_map(endpoint_seq)');
    await client.query('CREATE INDEX ON p02_bench_endpoint_map(path_ordinal)');
    await client.query('ANALYZE p02_bench_endpoint_map');
  });
  const endpoints=plan.cardinality.strands*2;
  for(let start=1;start<=endpoints;start+=args.batchSize){
    const end=Math.min(endpoints,start+args.batchSize-1);
    await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
      await client.query(`INSERT INTO fiber.connection_endpoint(tenant_id,id,kind)
        SELECT $1::uuid,endpoint_id,'STRAND_END' FROM p02_bench_endpoint_map
        WHERE endpoint_seq BETWEEN $2::bigint AND $3::bigint`,[args.tenantId,start,end]);
      await client.query(`INSERT INTO fiber.endpoint_strand_end_ref(tenant_id,endpoint_id,strand_end_id,strand_id)
        SELECT $1::uuid,endpoint_id,strand_end_id,m.strand_id FROM p02_bench_endpoint_map m
        JOIN fiber.strand_end e ON e.tenant_id=$1::uuid AND e.id=m.strand_end_id
        WHERE endpoint_seq BETWEEN $2::bigint AND $3::bigint`,[args.tenantId,start,end]);
    });
  }
  await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
    await client.query(`INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
      SELECT $1::uuid,g,1 FROM generate_series(0,4095) g ON CONFLICT(tenant_id,shard_id) DO NOTHING`,[args.tenantId]);
  });
  const startEndpointId=(await client.query('SELECT strand_end_id FROM p02_bench_endpoint_map WHERE path_ordinal=1')).rows[0]?.strand_end_id;
  const firstPair=plan.shape.writeReservePathStartPair;
  const lastPair=firstPair+plan.cardinality.writeSampleConnections-1;
  const writePairs=plan.cardinality.writeSampleConnections===0?[]:(await client.query(`
    SELECT a.pair_no::text,a.end_a::text,a.end_b::text,a.endpoint_a::text,a.endpoint_b::text
    FROM (SELECT ((path_ordinal+1)/2)::bigint pair_no,strand_end_id end_a,endpoint_id endpoint_a
          FROM p02_bench_endpoint_map WHERE path_ordinal>0 AND path_ordinal%2=1) a
    JOIN (SELECT (path_ordinal/2)::bigint pair_no,strand_end_id end_b,endpoint_id endpoint_b
          FROM p02_bench_endpoint_map WHERE path_ordinal>0 AND path_ordinal%2=0) b USING(pair_no)
    WHERE a.pair_no BETWEEN $1::bigint AND $2::bigint ORDER BY a.pair_no`,[firstPair,lastPair])).rows;
  if(writePairs.length!==plan.cardinality.writeSampleConnections) throw new Error('write reserve endpoint pair count mismatch');
  return { startEndpointId,writePairs };
}

function pairCte() {
  return `WITH pairs AS (
    SELECT ((a.path_ordinal+1)/2)::bigint pair_no,a.strand_end_id end_a,b.strand_end_id end_b,
      a.endpoint_id endpoint_a,b.endpoint_id endpoint_b
    FROM p02_bench_endpoint_map a JOIN p02_bench_endpoint_map b ON b.path_ordinal=a.path_ordinal+1
    WHERE a.path_ordinal>0 AND a.path_ordinal%2=1 AND ((a.path_ordinal+1)/2) BETWEEN $4::bigint AND $5::bigint
  )`;
}

async function insertClaimBatch(client,args,runId,runAt,wave,start,end,spliceLimit,extraWaveCount,extraKind=null) {
  const cte=pairCte();
  await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
    await client.query(`${cte} SELECT fiber._lock_claim_lifecycle_guards($1::uuid,
      array_agg(DISTINCT end_id ORDER BY end_id)) FROM
      (SELECT end_a end_id FROM pairs UNION ALL SELECT end_b FROM pairs) ends`,
      [args.tenantId,args.seed,wave,start,end]);
    const fields=(waveNo,field)=>{
      const base=`$2::text||':claim:'||${waveNo}::text||':'||pair_no::text`;
      return uuidSql(field==='operation' ? `replace(${base},':claim:',':operation:')` : base);
    };
    const timeExpr=`CASE $3::integer
      WHEN 1 THEN $6::timestamptz-interval '3 years' WHEN 2 THEN $6::timestamptz-interval '2 years'
      WHEN 3 THEN $6::timestamptz-interval '1 year'
      ELSE $6::timestamptz-($10::integer+7-$3::integer)*interval '1 year' END`;
    const endExpr=`CASE $3::integer
      WHEN 1 THEN $6::timestamptz-interval '2 years' WHEN 2 THEN $6::timestamptz-interval '1 year'
      WHEN 3 THEN NULL::timestamptz
      ELSE $6::timestamptz-($10::integer+6-$3::integer)*interval '1 year' END`;
    const kindExpr=extraKind ? `'${extraKind}'` : `CASE WHEN $3::integer>=4 THEN 'PATCH'
      WHEN pair_no<=$7::bigint THEN 'SPLICE' ELSE 'PATCH' END`;
    await client.query(`${cte} INSERT INTO fiber.connection_claim(
      tenant_id,id,claim_kind,status,valid_from,valid_to,created_at,closed_at,operation_id,actor_ref,metadata)
      SELECT $1::uuid,${fields('$3','claim')},${kindExpr},
        CASE WHEN $3::integer=3 THEN 'ACTIVE' ELSE 'CLOSED' END,
        ${timeExpr},${endExpr},${timeExpr},${endExpr},${fields('$3','operation')},$8::uuid,
        jsonb_build_object('benchRunId',$9::text,'seed',$2::text,'wave',$3::integer,'pairOrdinal',pair_no)
      FROM pairs`,[args.tenantId,args.seed,wave,start,end,runAt,spliceLimit,args.principalId,runId,extraWaveCount]);
    const claimId=fields('$3','claim');
    await client.query(`${cte} INSERT INTO fiber.connection_claim_endpoint(
      tenant_id,claim_id,claim_kind,claim_valid_from,claim_valid_to,role,endpoint_id,valid_from,valid_to)
      SELECT $1::uuid,${claimId},${kindExpr},${timeExpr},${endExpr},v.role,v.endpoint_id,${timeExpr},${endExpr}
      FROM pairs CROSS JOIN LATERAL (VALUES ('A',endpoint_a),('B',endpoint_b)) v(role,endpoint_id)`,
      [args.tenantId,args.seed,wave,start,end,runAt,spliceLimit,args.principalId,runId,extraWaveCount]);
    const assembly=uuidSql("$2::text||':splice-assembly'");
    if(extraKind==='SPLICE'){
      await client.query(`${cte} INSERT INTO fiber.splice_joint(tenant_id,claim_id,assembly_id,end_a_id,end_b_id)
        SELECT $1::uuid,${claimId},${assembly},end_a,end_b FROM pairs`,
        [args.tenantId,args.seed,wave,start,end]);
    } else if(extraKind==='PATCH'){
      await client.query(`${cte} INSERT INTO fiber.patch(tenant_id,claim_id,endpoint_a_id,endpoint_b_id,patch_identifier,provenance)
        SELECT $1::uuid,${claimId},endpoint_a,endpoint_b,'p02-'||substr($2::text,1,12)||'-'||pair_no::text,
          jsonb_build_object('benchRunId',$9::text) FROM pairs`,
        [args.tenantId,args.seed,wave,start,end,runAt,spliceLimit,args.principalId,runId]);
    } else if(wave<=3){
      await client.query(`${cte} INSERT INTO fiber.splice_joint(tenant_id,claim_id,assembly_id,end_a_id,end_b_id)
        SELECT $1::uuid,${claimId},${assembly},end_a,end_b FROM pairs WHERE pair_no<=$7::bigint`,
        [args.tenantId,args.seed,wave,start,end,runAt,spliceLimit]);
      await client.query(`${cte} INSERT INTO fiber.patch(tenant_id,claim_id,endpoint_a_id,endpoint_b_id,patch_identifier,provenance)
        SELECT $1::uuid,${claimId},endpoint_a,endpoint_b,'p02-'||substr($2::text,1,12)||'-'||pair_no::text,
          jsonb_build_object('benchRunId',$9::text) FROM pairs WHERE pair_no>$7::bigint`,
        [args.tenantId,args.seed,wave,start,end,runAt,spliceLimit,args.principalId,runId]);
    } else {
      await client.query(`${cte} INSERT INTO fiber.patch(tenant_id,claim_id,endpoint_a_id,endpoint_b_id,patch_identifier,provenance)
        SELECT $1::uuid,${claimId},endpoint_a,endpoint_b,'p02-'||substr($2::text,1,12)||'-'||pair_no::text,
          jsonb_build_object('benchRunId',$9::text) FROM pairs`,
        [args.tenantId,args.seed,wave,start,end,runAt,spliceLimit,args.principalId,runId]);
    }
      await client.query(`${cte} SELECT fiber.bump_topology_revisions($1::uuid,array_agg(endpoint_id))
      FROM (SELECT endpoint_a endpoint_id FROM pairs UNION ALL SELECT endpoint_b FROM pairs) refs`,
      [args.tenantId,args.seed,wave,start,end]);
  });
}

async function seedClaims(client,args,plan,runId,runAt) {
  if(!plan.cardinality.claimJointRecordCap) return;
  const n=plan.shape.endpointClaimEdgesPerMainWave;
  const s=plan.cardinality.spliceClaimsByWave;
  const extraWaves=plan.cardinality.extraHistoricalPatchWaveSizes;
  const assemblyId=deterministicUuid(`${args.seed}:splice-assembly`);
  await withRole(client,'fm_d05_command_owner',args.tenantId,args.principalId,async()=>{
    await client.query(`INSERT INTO fiber.splice_assembly(tenant_id,id,assembly_code,assembly_code_key,created_by_ref)
      VALUES($1::uuid,$2::uuid,$3,$4,$5::uuid)`,[args.tenantId,assemblyId,`p02-${runId.slice(0,8)}`,`p02-${runId.slice(0,8)}`,args.principalId]);
  });
  for(const wave of [1,2,3]){
    for(let start=1;start<=n;start+=args.batchSize)
      await insertClaimBatch(client,args,runId,runAt,wave,start,Math.min(n,start+args.batchSize-1),s[wave-1],extraWaves.length);
  }
  let firstPair=plan.shape.writeReservePathStartPair;
  for(let i=0;i<extraWaves.length;i++){
    const size=extraWaves[i];
    await insertClaimBatch(client,args,runId,runAt,4+i,firstPair,firstPair+size-1,0,extraWaves.length,'PATCH');
  }
}

async function queryCounts(client,args,plan,runId){
  const seedTag=args.seed.toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,8);
  const result=await client.query(`SELECT
    (SELECT count(*)::text FROM fiber.cable WHERE tenant_id=$1::uuid AND cable_code LIKE $2||'%') cables,
    (SELECT count(*)::text FROM fiber.tube t JOIN fiber.cable c ON c.tenant_id=t.tenant_id AND c.id=t.cable_id WHERE t.tenant_id=$1::uuid AND c.cable_code LIKE $2||'%') tubes,
    (SELECT count(*)::text FROM fiber.strand s JOIN fiber.cable c ON c.tenant_id=s.tenant_id AND c.id=s.cable_id WHERE s.tenant_id=$1::uuid AND c.cable_code LIKE $2||'%') strands,
    (SELECT count(*)::text FROM fiber.strand_end e JOIN fiber.strand s ON s.tenant_id=e.tenant_id AND s.id=e.strand_id JOIN fiber.cable c ON c.tenant_id=s.tenant_id AND c.id=s.cable_id WHERE e.tenant_id=$1::uuid AND c.cable_code LIKE $2||'%') strand_ends,
    (SELECT count(*)::text FROM physical.support_asset WHERE tenant_id=$1::uuid AND asset_code LIKE $3||'%') geometry_features,
    (SELECT count(*)::text FROM physical.support_asset WHERE tenant_id=$1::uuid AND asset_code LIKE $3||'%' AND ST_GeometryType(geometry::geometry)='ST_Point') geometry_points,
    (SELECT count(*)::text FROM physical.support_asset WHERE tenant_id=$1::uuid AND asset_code LIKE $3||'%' AND ST_GeometryType(geometry::geometry)='ST_LineString') geometry_lines,
    (SELECT count(*)::text FROM physical.support_asset WHERE tenant_id=$1::uuid AND asset_code LIKE $3||'%' AND ST_GeometryType(geometry::geometry)='ST_Polygon') geometry_polygons,
    (SELECT count(*)::text FROM fiber.connection_endpoint WHERE tenant_id=$1::uuid AND kind='STRAND_END') endpoints,
    (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid AND metadata->>'benchRunId'=$4) claims,
    (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid AND metadata->>'benchRunId'=$4 AND status='ACTIVE') active_claims,
    (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid AND metadata->>'benchRunId'=$4 AND status='CLOSED') closed_claims,
    (SELECT count(*)::text FROM fiber.splice_joint j JOIN fiber.connection_claim c ON c.tenant_id=j.tenant_id AND c.id=j.claim_id WHERE j.tenant_id=$1::uuid AND c.metadata->>'benchRunId'=$4) splice_joints,
    (SELECT count(*)::text FROM fiber.patch p JOIN fiber.connection_claim c ON c.tenant_id=p.tenant_id AND c.id=p.claim_id WHERE p.tenant_id=$1::uuid AND c.metadata->>'benchRunId'=$4) patches,
    (SELECT count(*)::text FROM fiber.connection_claim_endpoint e JOIN fiber.connection_claim c ON c.tenant_id=e.tenant_id AND c.id=e.claim_id WHERE e.tenant_id=$1::uuid AND c.metadata->>'benchRunId'=$4) claim_endpoints,
    ((SELECT count(*) FROM fiber.connection_claim WHERE tenant_id=$1::uuid AND metadata->>'benchRunId'=$4)+
     (SELECT count(*) FROM fiber.splice_joint j JOIN fiber.connection_claim c ON c.tenant_id=j.tenant_id AND c.id=j.claim_id WHERE j.tenant_id=$1::uuid AND c.metadata->>'benchRunId'=$4))::text claim_joint_records`,
    [args.tenantId,`p02-${seedTag}`,`p02-${seedTag}-${runId.slice(0,6)}`,runId]);
  return result.rows[0];
}

async function databaseSnapshot(client) {
  const database=await client.query(`SELECT pg_database_size(current_database())::text databaseBytes,
    (SELECT xact_commit FROM pg_stat_database WHERE datname=current_database())::text committedTransactions,
    (SELECT tup_inserted FROM pg_stat_database WHERE datname=current_database())::text insertedTuples,
    (SELECT temp_bytes FROM pg_stat_database WHERE datname=current_database())::text tempBytes,
    (SELECT deadlocks FROM pg_stat_database WHERE datname=current_database())::text deadlocks,
    (SELECT wal_bytes FROM pg_stat_wal)::text walBytes`);
  const relations=await client.query(`SELECT n.nspname||'.'||c.relname relation,
      pg_table_size(c.oid)::text dataBytes,pg_indexes_size(c.oid)::text indexBytes,
      pg_total_relation_size(c.oid)::text totalBytes
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE c.relkind IN ('r','i','m') AND
      ((n.nspname='fiber' AND c.relname IN ('cable','tube','strand','strand_end','connection_endpoint',
        'endpoint_strand_end_ref','connection_claim','connection_claim_endpoint','splice_joint','patch',
        'topology_revision_shard','cable_lifecycle_guard')) OR
       (n.nspname='physical' AND c.relname IN ('site','support_asset')))
    ORDER BY n.nspname,c.relname`);
  return { ...database.rows[0], relationSizes: Object.fromEntries(relations.rows.map((r)=>[r.relation,
    {dataBytes:r.dataBytes,indexBytes:r.indexBytes,totalBytes:r.totalBytes}])) };
}

async function generate(args){
  validateGenerateArgs(args);
  const {database,url}=validateGenerateArgs(args);
  const host=await checkHost(args,database);
  const profile=buildPlan(args.tier,args.seed); const runId=args.runId; profile.runId=runId; const startedAt=new Date().toISOString();
  const out=path.resolve(ROOT,args.manifest); const allowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!out.startsWith(allowed)) throw new Error('manifest path escapes artifacts/p02-benchmarks');
  if(existsSync(out)||existsSync(`${out}.sha256`)) throw new Error('manifest or checksum already exists; choose a new run path');
  await mkdir(path.dirname(out),{recursive:true});
  const initial={...profile,runId,startedAt,database,tenantId:args.tenantId,status:'INITIALIZING',hostEvidence:host,
    generator:'scripts/p02-scale-generate.mjs',seedHash:createHash('sha256').update(args.seed).digest('hex')};
  await writeFile(out,`${JSON.stringify(initial,null,2)}\n`,{flag:'wx',mode:0o600});
  const pool=new Pool({connectionString:url.toString(),max:1,application_name:'p02-scale-fixture-loader'});
  const client=await pool.connect(); let siteId=null; let endpointFixture=null;
  const stageMetrics=[];
  const runStage=async(name,rows,operation)=>{
    const serverBefore=await databaseSnapshot(client);
    const before=performance.now(); await operation(); const elapsedMs=performance.now()-before;
    const serverAfter=await databaseSnapshot(client);
    stageMetrics.push({name,logicalRows:rows,elapsedMs:Number(elapsedMs.toFixed(3)),
      logicalRowsPerSecond:elapsedMs>0?Number((rows*1000/elapsedMs).toFixed(2)):null,
      serverBefore,serverAfter,
      walBytesDelta:Number(serverAfter.walBytes)-Number(serverBefore.walBytes),
      tempBytesDelta:Number(serverAfter.tempBytes)-Number(serverBefore.tempBytes)});
  };
  try{
    await assertTarget(client,args);
    const statsBefore=await databaseSnapshot(client);
    if(profile.cardinality.geometryFeatures>0){
      await runStage('benchmark-site-fixture',1,async()=>{siteId=await seedSite(client,args,profile);});
      await runStage('support-asset-geometry',profile.cardinality.geometryFeatures,
        ()=>insertGeometry(client,args,profile,siteId,profile.cardinality.geometryFeatures));
    }
    if(profile.cardinality.strands>0) await runStage('cable-tube-strand-inventory',
      profile.shape.cableCount+profile.shape.cableCount*10+profile.cardinality.strands,
      ()=>insertFiberInventory(client,args,profile));
    if(profile.cardinality.claimJointRecordCap>0){
      await runStage('typed-strand-end-endpoints',profile.cardinality.strands*4,
        async()=>{endpointFixture=await buildEndpoints(client,args,profile);});
      await runStage('temporal-claims-and-joints',profile.cardinality.claimJointRowsSeeded,
        ()=>seedClaims(client,args,profile,runId,new Date(startedAt)));
    }
    const counts=await queryCounts(client,args,profile,runId);
    const expected={cables:profile.shape.cableCount,tubes:profile.shape.cableCount*10,
      strands:profile.cardinality.strands,strand_ends:profile.cardinality.strands*2,
      endpoints:profile.cardinality.claimJointRecordCap?profile.cardinality.strands*2:0,
      geometry_features:profile.cardinality.geometryFeatures,claims:profile.cardinality.claimRows,
      active_claims:profile.cardinality.claimJointRecordCap?profile.shape.endpointClaimEdgesPerMainWave:0,
      closed_claims:profile.cardinality.claimRows-(profile.cardinality.claimJointRecordCap?profile.shape.endpointClaimEdgesPerMainWave:0),
      splice_joints:profile.cardinality.spliceJointRows,patches:profile.cardinality.patchRows,
      claim_endpoints:profile.cardinality.claimRows*2,
      geometry_points:Math.ceil(profile.cardinality.geometryFeatures*0.7),
      geometry_lines:Math.floor(profile.cardinality.geometryFeatures*0.2),
      geometry_polygons:profile.cardinality.geometryFeatures-Math.ceil(profile.cardinality.geometryFeatures*0.7)-Math.floor(profile.cardinality.geometryFeatures*0.2),
      claim_joint_records:profile.cardinality.claimRows+profile.cardinality.spliceJointRows};
    for(const [key,value] of Object.entries(expected)) if(BigInt(counts[key]??0)!==BigInt(value))
      throw new Error(`generated ${key} count mismatch: expected=${value} actual=${counts[key]}`);
    const statsAfter=await databaseSnapshot(client);
    const complete={...initial,status:'COMPLETE',completedAt:new Date().toISOString(),siteId,
      startStrandEndId:endpointFixture?.startEndpointId??null,
      writeSamplePairs:endpointFixture?.writePairs??[],counts,expected,
      writeSampleCableIds:Array.from({length:profile.cardinality.writeSampleCableUpdates},(_,i)=>deterministicUuid(`${args.seed}:cable:${i+1}`)),
      writeSampleGeometry:siteId?Array.from({length:profile.cardinality.writeSampleGeometryUpdates},(_,i)=>geometryFeatureSample(args.seed,runId,i+1)):[],
      stageMetrics,serverStatsBefore:statsBefore,serverStatsAfter:statsAfter,
      restrictions:{noD11OrOutboxRowsForFixtureSeeding:true,normalConstraintsAndDeferredTriggersEnabled:true,
        generatedOnlyInDisposableDatabase:true,cleanup:'discard whole run-specific database and volume; generator never deletes rows'}};
    const bytes=`${JSON.stringify(complete,null,2)}\n`;
    await writeFile(out,bytes,{flag:'w',mode:0o600});
    const manifestSha256=createHash('sha256').update(bytes).digest('hex');
    await writeFile(`${out}.sha256`,`${manifestSha256}  ${path.basename(out)}\n`,{flag:'wx',mode:0o600});
    process.stdout.write(`${JSON.stringify({status:'COMPLETE',manifest:args.manifest,manifestSha256,counts},null,2)}\n`);
  }catch(error){
    const failed={...initial,status:'FAILED_PARTIAL_DATABASE_MUST_BE_DISCARDED',failedAt:new Date().toISOString(),
      error:error instanceof Error?error.message:String(error),cleanup:'no row deletion attempted; discard only the explicit disposable database/volume'};
    await writeFile(out,`${JSON.stringify(failed,null,2)}\n`,{flag:'w',mode:0o600}).catch(()=>undefined);
    throw error;
  }finally{client.release(); await pool.end();}
}

export { GENERATE_CONFIRMATION, PROFILES };

async function main(){
  const args=parseArgs(process.argv.slice(2));
  const plan=buildPlan(args.tier,args.seed??'PLAN-ONLY-SEED');
  if(args.command==='plan'){
    process.stdout.write(`${JSON.stringify({...plan,safety:{...plan.safety,planModeConnectsToDatabase:false,dataGeneration:'NOT PERFORMED'}},null,2)}\n`);
    return;
  }
  await generate(args);
}

if(import.meta.url===`file://${process.argv[1]}`)
  main().catch(error=>{process.stderr.write(`${error instanceof Error?error.message:String(error)}\n`);process.exitCode=2;});
