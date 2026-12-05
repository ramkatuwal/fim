#!/usr/bin/env node

// Read-only comparison of a promoted PITR restore against the generator and
// committed-write manifests. It never performs restore or cleanup operations.
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile, realpath, statfs } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';

const ROOT=path.resolve(path.dirname(new URL(import.meta.url).pathname),'..');
const require=createRequire(path.join(ROOT,'apps/api/package.json'));
const {Pool}=require('pg');
const DB_CONFIRMATION='I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE';
const RESTORE_CONFIRMATION='I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_RESTORE_DATABASE';

async function readChecked(pathname){
  const bytes=await readFile(pathname);const digest=createHash('sha256').update(bytes).digest('hex');
  const sidecar=(await readFile(`${pathname}.sha256`,'utf8')).trim().split(/\s+/)[0];
  if(sidecar!==digest)throw new Error(`evidence checksum mismatch: ${pathname}`);
  return {bytes,digest,json:JSON.parse(bytes.toString('utf8'))};
}

export function parseArgs(argv){
  const args={};
  for(let i=0;i<argv.length;i++){
    const key=argv[i],value=argv[i+1];
    if(['--source-manifest','--write-report','--output','--restore-point','--target-lsn','--restore-started-at','--restore-root','--restore-data-path'].includes(key)&&value){
      args[{ '--source-manifest':'sourceManifest','--write-report':'writeReport','--output':'output',
        '--restore-point':'restorePoint','--target-lsn':'targetLsn','--restore-started-at':'restoreStartedAt',
        '--restore-root':'restoreRoot','--restore-data-path':'restoreDataPath' }[key]]=value;i++;
    }else throw new Error(`Unknown or incomplete argument: ${key}`);
  }
  return args;
}

function validateTarget(){
  if(process.env.TEST_ISOLATED_DB!=='true') throw new Error('restore verification requires TEST_ISOLATED_DB=true');
  if(process.env.FIM_BENCH_DISPOSABLE_CONFIRMATION!==DB_CONFIRMATION) throw new Error('disposable source-run confirmation is missing');
  if(process.env.FIM_BENCH_RESTORE_CONFIRMATION!==RESTORE_CONFIRMATION) throw new Error('disposable restore confirmation is missing');
  if(!process.env.FIM_BENCH_RESTORE_DATABASE_URL||!process.env.FIM_BENCH_CONFIRM_RESTORE_DATABASE)
    throw new Error('explicit FIM_BENCH_RESTORE_DATABASE_URL/name are required');
  const url=new URL(process.env.FIM_BENCH_RESTORE_DATABASE_URL); const database=decodeURIComponent(url.pathname.slice(1));
  if(!/^fibermap_p02_bench_restore_[A-Za-z0-9_-]+$/.test(database)||database!==process.env.FIM_BENCH_CONFIRM_RESTORE_DATABASE)
    throw new Error('restore target must exactly match a fresh fibermap_p02_bench_restore_* database');
  return {url,database};
}

async function main(){
  const args=parseArgs(process.argv.slice(2));
  if(!args.sourceManifest||!args.restorePoint||!args.targetLsn||!args.restoreStartedAt||!args.restoreRoot||!args.restoreDataPath)
    throw new Error('--source-manifest, --restore-point, --target-lsn, --restore-started-at, --restore-root and --restore-data-path are required');
  if(!Number.isFinite(Date.parse(args.restoreStartedAt))) throw new Error('--restore-started-at must be an ISO timestamp');
  const manifestPath=path.resolve(ROOT,args.sourceManifest);
  const allowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!manifestPath.startsWith(allowed)) throw new Error('source manifest must be under artifacts/p02-benchmarks');
  const sourceInput=await readChecked(manifestPath);const source=sourceInput.json;
  if(source.status!=='COMPLETE') throw new Error('source generator manifest is not COMPLETE');
  let writes=null;
  if(source.cardinality.writeSampleConnections>0||source.writeSampleCableIds?.length>0||source.writeSampleGeometry?.length>0){
    if(!args.writeReport) throw new Error('committed-write report is required for this profile');
    const writePath=path.resolve(ROOT,args.writeReport);
    if(!writePath.startsWith(allowed)) throw new Error('write report must be under artifacts/p02-benchmarks');
    writes=(await readChecked(writePath)).json;
    if(writes.status!=='COMPLETE'||writes.acceptanceEligible!==true) throw new Error('write sample is incomplete or not cardinality-eligible');
    if(writes.runId!==source.runId||writes.database!==source.database) throw new Error('write sample/source manifest identity mismatch');
  }
  const target=validateTarget();
  if(target.database===source.database) throw new Error('restore database must differ from the source run database');
  const restoreRoot=await realpath(args.restoreRoot),restoreData=await realpath(args.restoreDataPath);
  if(restoreData===restoreRoot||!restoreData.startsWith(restoreRoot+path.sep)) throw new Error('restore data path must be inside the explicit disposable restore root');
  const physicalRestoreDataBytes=Number(execFileSync('du',['--bytes','--summarize',restoreData],{encoding:'utf8'}).trim().split(/\s+/)[0]);
  const outputRel=args.output??`artifacts/p02-benchmarks/${source.runId}-restore-verification.json`;
  const output=path.resolve(ROOT,outputRel);
  if(!output.startsWith(allowed)) throw new Error('output must be under artifacts/p02-benchmarks');
  if(existsSync(output)||existsSync(`${output}.sha256`))throw new Error('restore verification output/checksum already exists');
  const pool=new Pool({connectionString:target.url.toString(),max:1,application_name:'p02-t39-restore-verify'});
  const report={schemaVersion:1,runId:source.runId,sourceDatabase:source.database,restoreDatabase:target.database,
    restorePoint:args.restorePoint,targetLsn:args.targetLsn,restoreStartedAt:args.restoreStartedAt,
    verifiedAt:new Date().toISOString(),status:'VERIFYING',sourceManifestSha256:sourceInput.digest};
  let client;
  try{
    client=await pool.connect();
    const identity=await client.query(`SELECT current_database() database,current_user role,
      (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user) is_superuser,
      pg_is_in_recovery() in_recovery,pg_last_wal_replay_lsn()::text replay_lsn,
      pg_catalog.pg_database_size(current_database())::text database_bytes`);
    const id=identity.rows[0];
    if(id.database!==target.database||!id.is_superuser||id.in_recovery) throw new Error('restore target identity/role/recovery state mismatch');
    const manifestCounts=source.expected;
    const tenant=source.tenantId;
    await client.query('BEGIN READ ONLY');
    await client.query("SELECT set_config('app.tenant_id',$1,true),set_config('app.principal_id',$2,true)",[tenant,source.principalId]);
    await client.query('SET LOCAL ROLE fm_d05_command_owner');
    const counts=await client.query(`SELECT
      (SELECT count(*)::text FROM fiber.cable WHERE tenant_id=$1::uuid) cables,
      (SELECT count(*)::text FROM fiber.tube WHERE tenant_id=$1::uuid) tubes,
      (SELECT count(*)::text FROM fiber.strand WHERE tenant_id=$1::uuid) strands,
      (SELECT count(*)::text FROM fiber.strand_end WHERE tenant_id=$1::uuid) strand_ends,
      (SELECT count(*)::text FROM fiber.connection_endpoint WHERE tenant_id=$1::uuid) endpoints,
      (SELECT count(*)::text FROM physical.support_asset WHERE tenant_id=$1::uuid) geometry_features,
      (SELECT count(*)::text FROM fiber.connection_claim WHERE tenant_id=$1::uuid) claims,
      (SELECT count(*)::text FROM fiber.splice_joint WHERE tenant_id=$1::uuid) splice_joints,
      ((SELECT count(*) FROM fiber.connection_claim WHERE tenant_id=$1::uuid)+
       (SELECT count(*) FROM fiber.splice_joint WHERE tenant_id=$1::uuid))::text claim_joint_records,
      (SELECT count(*)::text FROM fiber.patch WHERE tenant_id=$1::uuid) patches,
      (SELECT count(*)::text FROM fiber.connection_claim_endpoint WHERE tenant_id=$1::uuid) claim_endpoints,
      (SELECT count(*)::text FROM fiber.d04_reference_snapshot WHERE tenant_id=$1::uuid) d04_snapshots`,[tenant]);
    const outbox=await client.query("SELECT count(*)::text count FROM infra.outbox_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain IN ('D04','D05')",[tenant]);
    const integrity=await client.query(`SELECT
      (SELECT count(*)::text FROM fiber.strand s WHERE s.tenant_id=$1::uuid AND
        (SELECT count(*) FROM fiber.strand_end e WHERE e.tenant_id=s.tenant_id AND e.strand_id=s.id)<>2) malformed_strands,
      (SELECT count(*)::text FROM fiber.connection_claim c WHERE c.tenant_id=$1::uuid AND
        ((SELECT count(*) FROM fiber.connection_claim_endpoint e WHERE e.tenant_id=c.tenant_id AND e.claim_id=c.id)<>2 OR
         (c.status='ACTIVE' AND (c.valid_to IS NOT NULL OR c.closed_at IS NOT NULL)) OR
         (c.status='CLOSED' AND (c.valid_to IS NULL OR c.closed_at IS NULL)) OR
         (c.claim_kind='SPLICE' AND NOT EXISTS(SELECT 1 FROM fiber.splice_joint j WHERE j.tenant_id=c.tenant_id AND j.claim_id=c.id)) OR
         (c.claim_kind='PATCH' AND NOT EXISTS(SELECT 1 FROM fiber.patch p WHERE p.tenant_id=c.tenant_id AND p.claim_id=c.id))) malformed_claims,
      (SELECT count(*)::text FROM fiber.connection_endpoint e WHERE e.tenant_id=$1::uuid AND
        ((e.kind='STRAND_END' AND (SELECT count(*) FROM fiber.endpoint_strand_end_ref r WHERE r.tenant_id=e.tenant_id AND r.endpoint_id=e.id)<>1) OR
         (e.kind='D04_PORT' AND (SELECT count(*) FROM fiber.endpoint_port_ref r WHERE r.tenant_id=e.tenant_id AND r.endpoint_id=e.id)<>1))) malformed_endpoint_refs,
      (SELECT count(*)::text FROM physical.support_asset a WHERE a.tenant_id=$1::uuid AND
        a.geometry IS NOT NULL AND NOT public.ST_IsValid(a.geometry::public.geometry)) invalid_geometries,
      (SELECT count(*)::text FROM fiber.d04_reference_snapshot s WHERE s.tenant_id=$1::uuid AND
        s.snapshot_hash IS DISTINCT FROM extensions.digest(convert_to(s.snapshot_payload::text,'UTF8'),'sha256')) invalid_snapshot_hashes`,[tenant]);
    await client.query('COMMIT');
    await client.query('BEGIN READ ONLY');
    await client.query('SET LOCAL ROLE fm_d11_read_owner');
    await client.query("SELECT set_config('app.tenant_id',$1,true),set_config('app.principal_id',$2,true)",[tenant,source.principalId]);
    const audit=await client.query(`SELECT verified,last_verified_sequence,failure_sequence,failure_reason,head_sequence
      FROM audit.verify_scope('TENANT',$1::uuid)`,[tenant]);
    await client.query('COMMIT');
    const observed=counts.rows[0]; const bad=integrity.rows[0];
    const completedConnections=writes?Number(writes.completedIterations.connections):0;
    const expected={...manifestCounts,claims:Number(manifestCounts.claims)+completedConnections,
      patches:Number(manifestCounts.patches)+completedConnections,
      claim_endpoints:Number(manifestCounts.claim_endpoints)+2*completedConnections,
      claim_joint_records:Number(manifestCounts.claim_joint_records)+completedConnections};
    const mismatches=[];
    for(const [key,value] of Object.entries(expected)) if(observed[key]!==undefined&&BigInt(observed[key])!==BigInt(value)) mismatches.push({key,expected:String(value),actual:observed[key]});
    if(writes&&outbox.rows[0]?.count!==writes.outboxCountAfter) mismatches.push({outboxCountExpected:writes.outboxCountAfter,outboxCountActual:outbox.rows[0]?.count});
    if(writes&&audit.rows[0]?.head_sequence!==writes.auditSequenceAfter) mismatches.push({auditHeadExpected:writes.auditSequenceAfter,auditHeadActual:audit.rows[0]?.head_sequence});
    if(BigInt(bad.malformed_strands)!==0n||BigInt(bad.malformed_claims)!==0n||BigInt(bad.malformed_endpoint_refs)!==0n||
       BigInt(bad.invalid_geometries)!==0n||BigInt(bad.invalid_snapshot_hashes)!==0n) mismatches.push({integrity:bad});
    if(!audit.rows[0]?.verified) mismatches.push({audit:audit.rows[0]??null});
    // PostgreSQL LSN lexical/numeric comparison is done by the server to avoid
    // interpreting the two hexadecimal halves in JavaScript.
    const lsnCheck=await client.query('SELECT $1::pg_lsn >= $2::pg_lsn AS reached_target',[id.replay_lsn,args.targetLsn]);
    const restoreFs=await statfs(restoreData,{bigint:true});
    report.recovery={identity:id,targetLsnReached:lsnCheck.rows[0]?.reached_target===true,
      restoreDataPath:restoreData,physicalRestoreDataBytes,restoreFreeBytes:Number(restoreFs.bavail*restoreFs.bsize),
      verifiedAt:new Date().toISOString(),restoreElapsedSeconds:(Date.now()-Date.parse(args.restoreStartedAt))/1000};
    report.counts=observed; report.expected=expected; report.integrity=bad; report.audit=audit.rows[0];report.outbox=outbox.rows[0];
    report.mismatches=mismatches; report.status=mismatches.length===0&&report.recovery.targetLsnReached?'PASS':'FAIL';
    const bytes=`${JSON.stringify(report,null,2)}\n`;
    await mkdir(path.dirname(output),{recursive:true}); await writeFile(output,bytes,{flag:'wx',mode:0o600});
    const digest=createHash('sha256').update(bytes).digest('hex'); await writeFile(`${output}.sha256`,`${digest}  ${path.basename(output)}\n`,{flag:'wx',mode:0o600});
    process.stdout.write(`${JSON.stringify({status:report.status,output:outputRel,sha256:digest,mismatches},null,2)}\n`);
    if(report.status!=='PASS') process.exitCode=1;
  }catch(error){
    await client?.query('ROLLBACK').catch(()=>undefined);
    throw error;
  }finally{client?.release();await pool.end();}
}

if(import.meta.url===`file://${process.argv[1]}`)
  main().catch(error=>{process.stderr.write(`${error instanceof Error?error.message:String(error)}\n`);process.exitCode=2;});
