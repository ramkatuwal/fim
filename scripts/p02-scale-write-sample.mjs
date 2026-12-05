#!/usr/bin/env node

// Measures committed D05 owner-command writes on explicitly reserved endpoints.
// This command is database-writing and is impossible without capacity/I/O evidence,
// a fresh disposable database name, and two explicit confirmation tokens.
import { createHash, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { inspectHost } from './p02-scale-host-check.mjs';

const ROOT=path.resolve(path.dirname(new URL(import.meta.url).pathname),'..');
const require=createRequire(path.join(ROOT,'apps/api/package.json'));
const {Pool}=require('pg');
const DB_CONFIRMATION='I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE';
const WRITE_CONFIRMATION='I_CONFIRM_COMMITTED_P02_T39_WRITE_SAMPLE';

function percentile(values,q){const sorted=[...values].sort((a,b)=>a-b);return sorted[Math.max(0,Math.ceil(sorted.length*q)-1)]??null;}

export function parseArgs(argv){
  const args={command:argv[0]??'plan',concurrency:16};
  for(let i=1;i<argv.length;i++){
    const key=argv[i],value=argv[i+1];
    if(['--manifest','--output','--iterations','--cable-iterations','--geometry-iterations','--concurrency','--confirm-write'].includes(key)&&value){
      args[{ '--manifest':'manifest','--output':'output','--iterations':'iterations','--cable-iterations':'cableIterations',
        '--geometry-iterations':'geometryIterations','--concurrency':'concurrency','--confirm-write':'confirmWrite' }[key]]=value;i++;
    }else throw new Error(`Unknown or incomplete argument: ${key}`);
  }
  if(!['plan','run'].includes(args.command)) throw new Error('usage: p02-scale-write-sample.mjs plan|run --manifest <complete-generator-manifest>');
  if(args.command==='run'&&args.confirmWrite!==WRITE_CONFIRMATION) throw new Error('explicit --confirm-write token is required');
  for(const key of ['iterations','cableIterations','geometryIterations','concurrency']) if(args[key]!==undefined){
    args[key]=Number(args[key]);if(!Number.isInteger(args[key])||args[key]<1)throw new Error(`--${key} must be a positive integer`);
  }
  if(args.concurrency>64)throw new Error('--concurrency must be <=64');
  return args;
}

function validateTarget(){
  if(process.env.TEST_ISOLATED_DB!=='true') throw new Error('write sample requires TEST_ISOLATED_DB=true');
  if(process.env.FIM_BENCH_DISPOSABLE_CONFIRMATION!==DB_CONFIRMATION) throw new Error('disposable database confirmation is missing');
  if(process.env.FIM_BENCH_WRITE_CONFIRMATION!==WRITE_CONFIRMATION) throw new Error('committed-write confirmation is missing');
  if(!process.env.FIM_BENCH_DATABASE_URL||!process.env.FIM_BENCH_CONFIRM_DATABASE||
     !process.env.FIM_BENCH_SCRATCH_PATH||!process.env.FIM_BENCH_IO_EVIDENCE_PATH)
    throw new Error('explicit benchmark DB, confirmed name, scratch path and I/O evidence are required');
  const url=new URL(process.env.FIM_BENCH_DATABASE_URL); const database=decodeURIComponent(url.pathname.slice(1));
  if(!/^fibermap_p02_bench_[a-zA-Z0-9_-]+$/.test(database)||database!==process.env.FIM_BENCH_CONFIRM_DATABASE)
    throw new Error('database URL must exactly match a fibermap_p02_bench_* confirmation');
  if(!process.env.FIM_BENCH_RUN_ID||!database.endsWith(process.env.FIM_BENCH_RUN_ID))
    throw new Error('FIM_BENCH_RUN_ID must exactly match the generator and database suffix');
  return {url,database};
}

async function main(){
  const args=parseArgs(process.argv.slice(2));
  if(args.command==='plan'){
    process.stdout.write(`${JSON.stringify({mode:'plan-only',databaseConnections:0,writes:0,
      procedure:'Measure committed D05 PATCH connection, cable update, and D04 geometry update owner commands on the generator-reserved rows; one transaction commits per operation.',
      defaultConcurrency:16,maximumConcurrency:64,lockInstrumentation:'Samples pg_stat_activity lock waiters/blocker PIDs and PostgreSQL deadlock counters during owner-command concurrency.',
      safetyGates:['300 GiB free scratch','64 GiB available memory','current >=500 MiB/s sequential and >=12000 4 KiB IOPS evidence',
        'fresh fibermap_p02_bench_* database','explicit disposable and committed-write confirmations'],
      noDataGeneration:'plan mode only; no database connection'},null,2)}\n`);
    return;
  }
  if(!args.manifest) throw new Error('--manifest is required');
  const manifestPath=path.resolve(ROOT,args.manifest);
  const allowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!manifestPath.startsWith(allowed)) throw new Error('--manifest must be under artifacts/p02-benchmarks');
  const manifestBytes=await readFile(manifestPath);
  const manifestSha256=createHash('sha256').update(manifestBytes).digest('hex');
  if((await readFile(`${manifestPath}.sha256`,'utf8')).trim().split(/\s+/)[0]!==manifestSha256)
    throw new Error('generator manifest checksum mismatch');
  const manifest=JSON.parse(manifestBytes.toString('utf8'));
  if(manifest.status!=='COMPLETE') throw new Error('generator manifest is not COMPLETE; discard that isolated database');
  if(process.env.FIM_BENCH_RUN_ID!==manifest.runId) throw new Error('FIM_BENCH_RUN_ID must match the generator manifest');
  const pairs=manifest.writeSamplePairs??[];
  const cableIds=manifest.writeSampleCableIds??[];
  const geometryRows=manifest.writeSampleGeometry??[];
  if(!Array.isArray(pairs)||!Array.isArray(cableIds)||!Array.isArray(geometryRows)) throw new Error('generator manifest write fixtures are invalid');
  const target=validateTarget();
  if(target.database!==manifest.database) throw new Error('manifest database does not match confirmed target database');
  const calibrationEvidence=process.env.FIM_BENCH_CALIBRATION_EVIDENCE_PATH;
  const requireCalibration=manifest.profile!=='calibration';
  if(requireCalibration&&!calibrationEvidence) throw new Error('mandatory-profile write measurement requires calibrated coefficients');
  const host=await inspectHost({command:'verify',path:process.env.FIM_BENCH_SCRATCH_PATH,
    ioReport:process.env.FIM_BENCH_IO_EVIDENCE_PATH,database:target.database,runId:manifest.runId,calibrationEvidence,
    requireCalibrated:requireCalibration});
  if(!host.passed||host.filesystem.availableBytes<300*1024**3||host.memory.effectiveAvailableBytes<64*1024**3)
    throw new Error('capacity or storage I/O verification failed; no benchmark database connection made');
  const iterations=args.iterations??pairs.length;
  const cableIterations=args.cableIterations??cableIds.length;
  const geometryIterations=args.geometryIterations??geometryRows.length;
  if(iterations>pairs.length||cableIterations>cableIds.length||geometryIterations>geometryRows.length)
    throw new Error('requested iterations exceed the manifest-reserved write fixture count');
  if(iterations+cableIterations+geometryIterations===0) throw new Error('manifest has no measured owner-command write fixtures');
  const outputRel=args.output??`artifacts/p02-benchmarks/${manifest.runId}-write-sample.json`;
  const outputPath=path.resolve(ROOT,outputRel);
  if(!outputPath.startsWith(allowed)) throw new Error('--output must be a new path under artifacts/p02-benchmarks');
  if(existsSync(outputPath)||existsSync(`${outputPath}.sha256`)) throw new Error('write-sample output/checksum already exists; choose a new run path');
  const prefix=`t39w-${manifest.runId.slice(0,12)}`;
  const results=[];
  const report={schemaVersion:1,runId:manifest.runId,database:target.database,tenantId:manifest.tenantId,
    profile:manifest.profile,sourceManifest:args.manifest,sourceManifestSha256:manifestSha256,
    startedAt:new Date().toISOString(),expectedIterations:{connections:iterations,cableUpdates:cableIterations,geometryUpdates:geometryIterations},
    status:'RUNNING',hostEvidence:host,results};
  await mkdir(path.dirname(outputPath),{recursive:true});
  await writeFile(outputPath,`${JSON.stringify(report,null,2)}\n`,{flag:'wx',mode:0o600});
  const pool=new Pool({connectionString:target.url.toString(),max:args.concurrency+2,application_name:'p02-t39-committed-write-sample'});
  const client=await pool.connect();
  try{
    const identity=await client.query(`SELECT current_database() database, current_user role,
      (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user) is_superuser`);
    if(identity.rows[0].database!==target.database||!identity.rows[0].is_superuser) throw new Error('connected DB identity/loader role mismatch');
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id',$1,true),set_config('app.principal_id',$2,true)",[manifest.tenantId,manifest.principalId]);
    const authorization=await client.query(`SELECT
      access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.patch') patch_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'fiber.cable.update') cable_ok,
      access.authorize_tenant_permission($1::uuid,$2::uuid,'support_asset.update') geometry_ok`,[manifest.tenantId,manifest.principalId]);
    await client.query('ROLLBACK');
    if((iterations>0&&!authorization.rows[0].patch_ok)||(cableIterations>0&&!authorization.rows[0].cable_ok)||
       (geometryIterations>0&&!authorization.rows[0].geometry_ok)) throw new Error('benchmark principal lacks write permissions for requested owner commands');
    const endpointIds=pairs.slice(0,iterations).flatMap((p)=>[p.endpoint_a,p.endpoint_b]);
    const state=await client.query(`SELECT
      (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid) claims,
      (SELECT count(*)::text FROM fiber.splice_joint WHERE tenant_id=$1::uuid) splice_joints,
      (SELECT count(*)::text FROM fiber.connection_claim_endpoint e
        WHERE e.tenant_id=$1::uuid AND e.endpoint_id=ANY($2::uuid[]) AND e.claim_valid_to IS NULL) occupied_reserved_endpoints`,
      [manifest.tenantId,endpointIds]);
    const before=state.rows[0];
    if(BigInt(before.claims)!==BigInt(manifest.expected.claims)||
       BigInt(before.splice_joints)!==BigInt(manifest.expected.splice_joints)||
       Number(before.occupied_reserved_endpoints)!==0)
      throw new Error('pre-write dataset cardinality or free endpoint reservation does not match the generator manifest');
    const statsBefore=await client.query(`SELECT xact_commit::text,blks_read::text,blks_hit::text,
      tup_inserted::text,tup_updated::text,temp_files::text,temp_bytes::text,deadlocks::text,
      (SELECT wal_bytes::text FROM pg_stat_wal) wal_bytes FROM pg_stat_database WHERE datname=current_database()`);
    const auditBefore=await client.query('SELECT COALESCE(last_sequence,0)::text sequence FROM audit.chain_head WHERE scope_kind=\'TENANT\' AND scope_id=$1::uuid',[manifest.tenantId]);
    const outboxBefore=await client.query("SELECT count(*)::text count FROM infra.outbox_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain IN ('D04','D05')",[manifest.tenantId]);
    const timeTransaction=async(role,operation,run)=>{
      const operationClient=await pool.connect();const started=performance.now();
      try{
        await operationClient.query('BEGIN');await operationClient.query(`SET LOCAL ROLE ${role}`);
        const operationId=randomUUID();
        await operationClient.query(`SELECT set_config('app.tenant_id',$1,true),set_config('app.principal_id',$2,true),set_config('app.operation_id',$3,true)`,
          [manifest.tenantId,manifest.principalId,operationId]);
        const summary=await run(operationClient,operationId);await operationClient.query('COMMIT');
        results.push({kind:operation.kind,iteration:operation.iteration,resourceId:operation.resourceId,
          operationId,...summary,latencyMs:Number((performance.now()-started).toFixed(3))});
      }catch(error){await operationClient.query('ROLLBACK').catch(()=>undefined);throw error;}
      finally{operationClient.release();}
    };
    const runConcurrent=async(count,kind,role,makeWork)=>{
      let next=0;let failure=null;
      const workers=Array.from({length:Math.min(args.concurrency,count)},async()=>{
        while(failure===null){const i=next++;if(i>=count)return;
          try{const work=makeWork(i);await timeTransaction(role,{kind,iteration:i+1,resourceId:work.resourceId},work.run);}
          catch(error){failure=error;return;}
        }
      });
      await Promise.all(workers);if(failure)throw failure;
    };
    const workloadStarted=performance.now();let sampling=true;const lockWaitSamples=[];
    const sampler=(async()=>{while(sampling){
      const sample=await client.query(`SELECT count(*) FILTER(WHERE wait_event_type='Lock')::integer lock_waiters,
        COALESCE(jsonb_agg(jsonb_build_object('pid',pid,'event',wait_event,'blockers',pg_blocking_pids(pid))
          ORDER BY pid) FILTER(WHERE wait_event_type='Lock'),'[]'::jsonb) waits
        FROM pg_catalog.pg_stat_activity WHERE datname=current_database()
          AND application_name='p02-t39-committed-write-sample' AND pid<>pg_backend_pid()`);
      lockWaitSamples.push({sampledAt:new Date().toISOString(),...sample.rows[0]});
      await new Promise(resolve=>setTimeout(resolve,100));
    }})();
    try{
      await runConcurrent(iterations,'D05_PATCH_CREATE','fm_d05_runtime',i=>{
        const pair=pairs[i];const requestId=`${prefix}:${i}`,key=`${prefix}-${i}`;
        const bodyHash=createHash('sha256').update(JSON.stringify({claimKind:'PATCH',endA:pair.end_a,endB:pair.end_b,patchIdentifier:key})).digest();
        return {resourceId:pair.pair_no,run:async(operationClient)=>{
          const result=await operationClient.query(`SELECT fiber.create_connection(
            $1::uuid,$2::uuid,$3,$4,$5::bytea,'PATCH','STRAND_END',$6::uuid,NULL::bigint,
            'STRAND_END',$7::uuid,NULL::bigint,$8::jsonb,NULL::uuid,NULL::text,ARRAY[]::uuid[]) AS resource`,
            [manifest.tenantId,manifest.principalId,`${requestId}:${randomUUID()}`,key,bodyHash,pair.end_a,pair.end_b,
              JSON.stringify({patchIdentifier:key,provenance:{benchmarkRunId:manifest.runId}})]);
          return {claimId:result.rows[0].resource.claimId,pairOrdinal:pair.pair_no};
        }};
      });
      await runConcurrent(cableIterations,'D05_CABLE_UPDATE','fm_d05_runtime',i=>({resourceId:cableIds[i],run:async(operationClient)=>{
        const got=await operationClient.query('SELECT fiber.get_cable($1::uuid,$2::uuid,$3::uuid) resource',[manifest.tenantId,manifest.principalId,cableIds[i]]);
        const cable=got.rows[0]?.resource;if(!cable)throw new Error(`write-reserve cable not found: ${cableIds[i]}`);
        const updated=await operationClient.query(`SELECT fiber.update_cable($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,
          $6,$7,$8,$9::jsonb,$10::uuid,$11::uuid,$12::jsonb,$13::jsonb) resource`,[
          manifest.tenantId,manifest.principalId,`${prefix}:cable:${i}`,cableIds[i],cable.rowVersion,cable.cableCode,
          `T39 ${manifest.runId.slice(0,8)} cable ${i}`,cable.cableType,cable.route?JSON.stringify(cable.route):null,
          cable.placeId??null,cable.supportAssetId??null,JSON.stringify(cable.specifications??{}),JSON.stringify(cable.provenance??{})]);
        return {rowVersion:updated.rows[0]?.resource?.rowVersion};
      }}));
      await runConcurrent(geometryIterations,'D04_SUPPORT_ASSET_UPDATE','fm_d04_runtime',i=>({resourceId:geometryRows[i].id,run:async(operationClient)=>{
        const asset=geometryRows[i];const updated=await operationClient.query(`SELECT physical.update_support_asset($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,
          NULL::uuid,$6,$7,$8,$9::jsonb) resource`,[
          manifest.tenantId,manifest.principalId,`${prefix}:geometry:${i}`,asset.id,1,asset.supportType,
          `${asset.name} updated ${manifest.runId.slice(0,6)}`,`${asset.code}-u${manifest.runId.slice(0,6)}`,
          JSON.stringify(asset.geometry)]);
        return {rowVersion:updated.rows[0]?.resource?.rowVersion};
      }}));
    }finally{sampling=false;await sampler;}
    const workloadElapsedMs=performance.now()-workloadStarted;
    const final=await client.query(`SELECT
      (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid) claims,
      (SELECT count(*)::text FROM fiber.splice_joint WHERE tenant_id=$1::uuid) splice_joints,
      (SELECT count(*)::text FROM fiber.patch p JOIN fiber.connection_claim c ON c.tenant_id=p.tenant_id AND c.id=p.claim_id
        WHERE c.tenant_id=$1::uuid AND p.patch_identifier LIKE $2||'%') write_patch_rows,
      (SELECT count(*)::text FROM fiber.connection_claim_endpoint e
        JOIN fiber.connection_claim c ON c.tenant_id=e.tenant_id AND c.id=e.claim_id
        JOIN fiber.patch p ON p.tenant_id=c.tenant_id AND p.claim_id=c.id
        WHERE c.tenant_id=$1::uuid AND p.patch_identifier LIKE $2||'%') write_endpoint_rows`,[manifest.tenantId,prefix]);
    const statsAfter=await client.query(`SELECT xact_commit::text,blks_read::text,blks_hit::text,
      tup_inserted::text,tup_updated::text,temp_files::text,temp_bytes::text,deadlocks::text,
      (SELECT wal_bytes::text FROM pg_stat_wal) wal_bytes FROM pg_stat_database WHERE datname=current_database()`);
    const auditAfter=await client.query('SELECT COALESCE(last_sequence,0)::text sequence FROM audit.chain_head WHERE scope_kind=\'TENANT\' AND scope_id=$1::uuid',[manifest.tenantId]);
    const outboxAfter=await client.query("SELECT count(*)::text count FROM infra.outbox_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain IN ('D04','D05')",[manifest.tenantId]);
    report.completedAt=new Date().toISOString();
    report.completedIterations={connections:iterations,cableUpdates:cableIterations,geometryUpdates:geometryIterations};
    report.workloadElapsedMs=Number(workloadElapsedMs.toFixed(3));
    report.committedOperationsPerSecond=workloadElapsedMs>0?results.length*1000/workloadElapsedMs:null;
    report.status=iterations===pairs.length&&cableIterations===cableIds.length&&geometryIterations===geometryRows.length
      ?'COMPLETE':'PARTIAL_NOT_ACCEPTANCE_COMPLETE'; report.results=results;
    report.concurrency=args.concurrency;
    report.lockContention={sampleIntervalMs:100,samples:lockWaitSamples.length,
      samplesWithWaiters:lockWaitSamples.filter(s=>Number(s.lock_waiters)>0).length,
      maxObservedWaiters:Math.max(0,...lockWaitSamples.map(s=>Number(s.lock_waiters)||0)),
      waiterSamples:lockWaitSamples.filter(s=>Number(s.lock_waiters)>0),
      deadlockCounterBefore:statsBefore.rows[0]?.deadlocks,deadlockCounterAfter:statsAfter.rows[0]?.deadlocks,
      deadlockCounterDelta:Number(statsAfter.rows[0]?.deadlocks??0)-Number(statsBefore.rows[0]?.deadlocks??0)};
    report.performanceByKind=Object.fromEntries([...new Set(results.map(r=>r.kind))].map(kind=>{
      const values=results.filter(r=>r.kind===kind).map(r=>r.latencyMs);const total=values.reduce((a,b)=>a+b,0);
      return [kind,{count:values.length,p50Ms:percentile(values,.5),p95Ms:percentile(values,.95),p99Ms:percentile(values,.99),
        meanMs:values.length?total/values.length:null,serialServiceRatePerSecond:total?values.length*1000/total:null}];
    }));
    report.finalCounts=final.rows[0];report.databaseStatsBefore=statsBefore.rows[0];report.databaseStatsAfter=statsAfter.rows[0];
    report.auditSequenceBefore=auditBefore.rows[0]?.sequence??'0';report.auditSequenceAfter=auditAfter.rows[0]?.sequence??'0';
    report.outboxCountBefore=outboxBefore.rows[0]?.count??'0';report.outboxCountAfter=outboxAfter.rows[0]?.count??'0';
    report.acceptanceEligible=report.status==='COMPLETE'&&
      BigInt(final.rows[0].claims)===BigInt(manifest.expected.claims+iterations)&&
      BigInt(final.rows[0].splice_joints)===BigInt(manifest.expected.splice_joints)&&
      BigInt(final.rows[0].claims)+BigInt(final.rows[0].splice_joints)===BigInt(manifest.cardinality.claimJointRecordCap)&&
      BigInt(final.rows[0].write_patch_rows)===BigInt(iterations)&&BigInt(final.rows[0].write_endpoint_rows)===BigInt(iterations*2);
    const reportBytes=`${JSON.stringify(report,null,2)}\n`;
    await writeFile(outputPath,reportBytes,{mode:0o600});
    const reportSha256=createHash('sha256').update(reportBytes).digest('hex');
    await writeFile(`${outputPath}.sha256`,`${reportSha256}  ${path.basename(outputPath)}\n`,{flag:'wx',mode:0o600});
    process.stdout.write(`${JSON.stringify({status:report.status,output:outputRel,iterations,acceptanceEligible:report.acceptanceEligible},null,2)}\n`);
  }catch(error){
    report.status='FAILED_PARTIAL_DATABASE_MUST_BE_DISCARDED'; report.failedAt=new Date().toISOString();
    report.error=error instanceof Error?error.message:String(error);
    report.completedIterations={connections:results.filter((r)=>r.kind==='D05_PATCH_CREATE').length,
      cableUpdates:results.filter((r)=>r.kind==='D05_CABLE_UPDATE').length,
      geometryUpdates:results.filter((r)=>r.kind==='D04_SUPPORT_ASSET_UPDATE').length};
    report.results=results;
    const reportBytes=`${JSON.stringify(report,null,2)}\n`;
    await writeFile(outputPath,reportBytes,{mode:0o600}).catch(()=>undefined);
    await writeFile(`${outputPath}.sha256`,`${createHash('sha256').update(reportBytes).digest('hex')}  ${path.basename(outputPath)}\n`,{flag:'wx',mode:0o600}).catch(()=>undefined);
    throw error;
  }finally{client.release();await pool.end();}
}

if(import.meta.url===`file://${process.argv[1]}`)
  main().catch(error=>{process.stderr.write(`${error instanceof Error?error.message:String(error)}\n`);process.exitCode=2;});
