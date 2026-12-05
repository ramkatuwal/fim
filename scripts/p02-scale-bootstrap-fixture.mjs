#!/usr/bin/env node

// Creates one authorization fixture only inside a capacity- and I/O-verified
// disposable benchmark database. It never creates/drops databases or tenants in
// a shared environment and never falls back to application URLs.
import { randomUUID, createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { inspectHost } from './p02-scale-host-check.mjs';

const ROOT=path.resolve(path.dirname(new URL(import.meta.url).pathname),'..');
const require=createRequire(path.join(ROOT,'apps/api/package.json'));
const {Pool}=require('pg');
const DISPOSABLE='I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE';
const BOOTSTRAP='I_CONFIRM_CREATE_ONE_TENANT_PRINCIPAL_IN_THIS_NEW_BENCHMARK_DATABASE';

export function parseArgs(argv){
  const args={};
  for(let i=0;i<argv.length;i++){
    const key=argv[i],value=argv[i+1];
    if(key==='--confirm-bootstrap'&&value){args.confirm=value;i++;}
    else if(key==='--tier'&&value){args.tier=value;i++;}
    else if(key==='--output'&&value){args.output=value;i++;}
    else throw new Error(`Unknown or incomplete argument: ${key}`);
  }
  return args;
}

async function main(){
  const args=parseArgs(process.argv.slice(2));
  if(!['calibration','strands-1m','strands-10m','geometry-5m','claims-50m','all'].includes(args.tier))
    throw new Error('--tier must be calibration or an approved P02-T39 profile');
  if(args.confirm!==BOOTSTRAP||process.env.FIM_BENCH_BOOTSTRAP_CONFIRMATION!==BOOTSTRAP)
    throw new Error('explicit CLI and environment bootstrap confirmations are required');
  if(process.env.TEST_ISOLATED_DB!=='true'||process.env.FIM_BENCH_DISPOSABLE_CONFIRMATION!==DISPOSABLE)
    throw new Error('isolated benchmark database confirmation is required');
  if(!process.env.FIM_BENCH_DATABASE_URL||!process.env.FIM_BENCH_CONFIRM_DATABASE||
     !process.env.FIM_BENCH_SCRATCH_PATH||!process.env.FIM_BENCH_IO_EVIDENCE_PATH||!process.env.FIM_BENCH_RUN_ID)
    throw new Error('explicit benchmark URL/name/run ID, scratch path and I/O evidence are required');
  const url=new URL(process.env.FIM_BENCH_DATABASE_URL),database=decodeURIComponent(url.pathname.slice(1));
  const runId=process.env.FIM_BENCH_RUN_ID;
  if(!/^fibermap_p02_bench_[A-Za-z0-9_-]+$/.test(database)||database!==process.env.FIM_BENCH_CONFIRM_DATABASE||!database.endsWith(runId))
    throw new Error('database URL must exactly match a fresh fibermap_p02_bench_* database');
  const host=await inspectHost({command:'verify',path:process.env.FIM_BENCH_SCRATCH_PATH,
    ioReport:process.env.FIM_BENCH_IO_EVIDENCE_PATH,database,runId,
    calibrationEvidence:process.env.FIM_BENCH_CALIBRATION_EVIDENCE_PATH,
    requireCalibrated:args.tier!=='calibration'});
  if(!host.passed||host.filesystem.availableBytes<300*1024**3||host.memory.effectiveAvailableBytes<64*1024**3)
    throw new Error('host/capacity/storage-I/O verification failed; no database connection made');
  const output=args.output??`artifacts/p02-benchmarks/${database}-bootstrap.json`;
  const outputPath=path.resolve(ROOT,output),allowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!outputPath.startsWith(allowed))throw new Error('output must be under artifacts/p02-benchmarks');
  if(existsSync(outputPath)||existsSync(`${outputPath}.sha256`))throw new Error('bootstrap evidence output/checksum already exists');
  const tenantId=randomUUID(),principalId=randomUUID();
  const slug=`p02-bench-${runId.slice(0,8)}`,issuer='https://p02-benchmark.invalid';
  const pool=new Pool({connectionString:url.toString(),max:1,application_name:'p02-bench-fixture-bootstrap'});
  const client=await pool.connect();
  try{
    const identity=await client.query(`SELECT current_database() database,
      (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user) is_superuser,
      to_regclass('access.tenant_access_guard') IS NOT NULL access_schema,
      EXISTS(SELECT 1 FROM access.role_definition WHERE role_key='tenant_owner' AND scope='TENANT') owner_role`);
    if(identity.rows[0].database!==database||!identity.rows[0].is_superuser||!identity.rows[0].access_schema||!identity.rows[0].owner_role)
      throw new Error('database identity, superuser fixture role, or Phase 00/01 access schema check failed');
    const tenantCount=await client.query('SELECT count(*)::text count FROM access.tenant');
    if(BigInt(tenantCount.rows[0].count)!==0n)throw new Error('bootstrap requires a new benchmark database with no existing tenant fixtures');
    let permissions;
    await client.query('BEGIN');
    try{
      await client.query("SELECT set_config('app.tenant_id',$1,true)",[tenantId]);
      await client.query(`INSERT INTO identity.principal(id,issuer,subject,status,display_name)
        VALUES($1::uuid,$2,$3,'ACTIVE','P02 T39 benchmark owner')`,[principalId,issuer,runId]);
      await client.query(`INSERT INTO access.tenant(id,slug,slug_key,display_name)
        VALUES($1::uuid,$2,$2,$3)`,[tenantId,slug,`P02 T39 ${runId.slice(0,8)}`]);
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)',[tenantId]);
      const membership=await client.query(`INSERT INTO access.membership(tenant_id,principal_id)
        VALUES($1::uuid,$2::uuid) RETURNING id`,[tenantId,principalId]);
      await client.query(`INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
        VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`,[tenantId,membership.rows[0].id,principalId]);
      const authorization=await client.query(`SELECT
        access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.read') read_ok,
        access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.cable.create') inventory_ok,
        access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.patch') patch_ok,
        access.authorize_tenant_permission($1::uuid,$2::uuid,'support_asset.create') geometry_ok`,[tenantId,principalId]);
      if(!Object.values(authorization.rows[0]).every(Boolean))throw new Error('created benchmark owner lacks required D05/D04 permissions');
      permissions=authorization.rows[0];
      await client.query('COMMIT');
    }catch(error){await client.query('ROLLBACK').catch(()=>undefined);throw error;}
    const report={schemaVersion:1,status:'COMPLETE',createdAt:new Date().toISOString(),database,runId,tenantId,principalId,
      tenantSlug:slug,principalIssuer:issuer,permissions,hostEvidence:host,
      safety:'one isolated benchmark tenant/principal inserted; no D05/D04 scale data, no schema changes, no cleanup'};
    const bytes=`${JSON.stringify(report,null,2)}\n`;await mkdir(path.dirname(outputPath),{recursive:true});
    await writeFile(outputPath,bytes,{flag:'wx',mode:0o600});
    const digest=createHash('sha256').update(bytes).digest('hex');
    await writeFile(`${outputPath}.sha256`,`${digest}  ${path.basename(outputPath)}\n`,{flag:'wx',mode:0o600});
    process.stdout.write(`${JSON.stringify({status:report.status,output,sha256:digest,database,tenantId,principalId},null,2)}\n`);
  }finally{client.release();await pool.end();}
}

if(import.meta.url===`file://${process.argv[1]}`)
  main().catch(error=>{process.stderr.write(`${error instanceof Error?error.message:String(error)}\n`);process.exitCode=2;});
