#!/usr/bin/env node

// Offline evidence reducer. It never opens a database or changes the source reports.
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const ROOT=path.resolve(path.dirname(new URL(import.meta.url).pathname),'..');
const GIB=1024**3;
const BASE={
  strands:{row_bytes:800,index_factor:.50,wal_factor:.50,temp_factor:.25,restore_factor:1.50,ram_gib:24},
  geometry:{row_bytes:1200,index_factor:.75,wal_factor:.50,temp_factor:.25,restore_factor:1.50,ram_gib:24},
  claim_joint:{row_bytes:700,index_factor:.75,wal_factor:.50,temp_factor:.25,restore_factor:1.50,ram_gib:48},
};

export function parseArgs(argv){
  const args={};
  for(let i=0;i<argv.length;i++){
    const key=argv[i],value=argv[i+1];
    if(['--generator-manifest','--write-report','--recovery-report','--host-samples','--output'].includes(key)&&value){
      args[{'--generator-manifest':'generator','--write-report':'writes','--recovery-report':'recovery',
        '--host-samples':'hostSamples','--output':'output'}[key]]=value;i++;
    }else throw new Error(`Unknown or incomplete argument: ${key}`);
  }
  return args;
}

async function inputFile(rel){
  const file=path.resolve(ROOT,rel);const allowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!file.startsWith(allowed))throw new Error(`evidence input must be under artifacts/p02-benchmarks/: ${rel}`);
  const bytes=await readFile(file);const digest=createHash('sha256').update(bytes).digest('hex');
  const sidecar=(await readFile(`${file}.sha256`,'utf8')).trim().split(/\s+/)[0];
  if(sidecar!==digest)throw new Error(`evidence checksum mismatch: ${rel}`);
  return {file,bytes,sha256:digest,json:file.endsWith('.jsonl')?null:JSON.parse(bytes)};
}
function n(value,label){const valueN=Number(value);if(!Number.isFinite(valueN)||valueN<0)throw new Error(`invalid ${label}`);return valueN;}
function relationSizes(generator,names,field){
  return names.reduce((sum,name)=>sum+n(generator.serverStatsAfter.relationSizes?.[name]?.[field]??0,`${name}.${field}`),0);
}
function lowerBound(value,base){if(!Number.isFinite(value)||value<0)throw new Error('invalid measured coefficient');return Math.max(base,value);}

async function main(){
  const args=parseArgs(process.argv.slice(2));
  for(const name of ['generator','writes','recovery','hostSamples','output'])if(!args[name])throw new Error(`--${name.replace(/[A-Z]/g,m=>'-'+m.toLowerCase())} is required`);
  const generator=await inputFile(args.generator),writes=await inputFile(args.writes),recovery=await inputFile(args.recovery),host=await inputFile(args.hostSamples);
  const g=generator.json,w=writes.json,r=recovery.json;
  if(g.status!=='COMPLETE'||g.profile!=='calibration'||g.cardinality.strands!==100_000||
     g.cardinality.geometryFeatures!==50_000||g.cardinality.claimJointRecordCap!==500_000||
     g.cardinality.claimJointRowsAfterWriteSample!==500_000)
    throw new Error('calibration source manifest must be the complete representative 100k/50k/500k calibration profile');
  if(w.status!=='COMPLETE'||w.acceptanceEligible!==true||w.runId!==g.runId)
    throw new Error('calibration committed-write report is incomplete or belongs to another run');
  if(r.status!=='PASS'||r.runId!==g.runId||r.recovery?.targetLsnReached!==true)
    throw new Error('calibration PITR/recovery verification must pass for the same run');
  const samples=host.bytes.toString('utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse);
  if(!samples.some(x=>x.record==='start'&&x.runId===g.runId)||!samples.some(x=>x.record==='stop'&&x.runId===g.runId)||
     samples.some(x=>x.runId!==g.runId))
    throw new Error('host monitor run ID must match the calibration generator manifest');
  const observations=samples.filter(x=>x.record==='sample');
  if(observations.length<2)throw new Error('host monitor must contain at least two samples');
  const minAvailable=Math.min(...observations.map(x=>Number(x.memory_available_bytes)).filter(Number.isFinite));
  const minScratch=Math.min(...observations.map(x=>Number(x.scratch_free_bytes)).filter(Number.isFinite));
  const peakRss=Math.max(...observations.map(x=>x.processes.reduce((sum,p)=>sum+(Number(p.rss_bytes)||0),0)));
  const peakCpuPercent=Math.max(...observations.map(x=>x.processes.reduce((sum,p)=>sum+(Number(p.cpu_percent_since_previous)||0),0)));
  if(minAvailable<64*GIB||minScratch<300*GIB||peakRss<1)throw new Error('host monitor crossed the existing RAM/disk floor or omitted process resource samples');
  if(!g.hostEvidence?.passed||!g.hostEvidence?.ioEvidence?.passed)throw new Error('generator manifest lacks passing capacity/storage-I/O evidence');
  const strandNames=['fiber.cable','fiber.tube','fiber.strand','fiber.strand_end','fiber.connection_endpoint',
    'fiber.endpoint_strand_end_ref','fiber.cable_lifecycle_guard','fiber.topology_revision_shard'];
  const geometryNames=['physical.site','physical.support_asset'];
  const claimNames=['fiber.connection_claim','fiber.connection_claim_endpoint','fiber.splice_joint','fiber.patch'];
  const groups=[
    ['strands',Number(g.cardinality.strands),strandNames],
    ['geometry',Number(g.cardinality.geometryFeatures),geometryNames],
    ['claim_joint',Number(g.cardinality.claimJointRowsSeeded),claimNames],
  ];
  const measured={};
  for(const [family,logicalCount,names] of groups){
    if(logicalCount<1)throw new Error(`calibration has zero ${family} logical records`);
    const dataBytes=relationSizes(g,names,'dataBytes');
    const indexBytes=relationSizes(g,names,'indexBytes');
    const stages=g.stageMetrics.filter(s=>family==='strands'?['cable-tube-strand-inventory','typed-strand-end-endpoints'].includes(s.name):
      family==='geometry'?s.name==='support-asset-geometry':s.name==='temporal-claims-and-joints');
    const walBytes=stages.reduce((sum,s)=>sum+n(s.walBytesDelta,`${family} stage WAL`),0);
    const tempBytes=stages.reduce((sum,s)=>sum+n(s.tempBytesDelta,`${family} stage temp`),0);
    if(dataBytes<1)throw new Error(`calibration reported no persisted ${family} relation bytes`);
    measured[family]={dataBytes,indexBytes,logicalCount,row_bytes:Math.ceil(dataBytes/logicalCount),
      index_factor:indexBytes/dataBytes,wal_factor:walBytes/dataBytes,temp_factor:tempBytes/dataBytes,
      stageNames:stages.map(s=>s.name),walBytes,tempBytes};
  }
  const allData=Object.values(measured).reduce((sum,x)=>sum+x.dataBytes,0);
  const allIndex=Object.values(measured).reduce((sum,x)=>sum+x.indexBytes,0);
  const observedRestoreFactor=Number(r.recovery.physicalRestoreDataBytes)/(allData+allIndex);
  if(!Number.isFinite(observedRestoreFactor)||observedRestoreFactor<=0)throw new Error('PITR evidence lacks physical restore data-directory bytes');
  const coefficients={};
  for(const family of Object.keys(BASE)){
    const m=measured[family],base=BASE[family];
    coefficients[family]={
      row_bytes:Math.max(base.row_bytes,m.row_bytes),
      index_factor:lowerBound(m.index_factor,base.index_factor),
      wal_factor:lowerBound(m.wal_factor,base.wal_factor),
      temp_factor:lowerBound(m.temp_factor,base.temp_factor),
      restore_factor:lowerBound(observedRestoreFactor,base.restore_factor),
      ram_gib:base.ram_gib,
      measured:m,
    };
  }
  const hostEvidence=JSON.parse(host.bytes.toString('utf8'));
  const ioPath=g.hostEvidence?.ioEvidence?.reportPath;
  if(!ioPath)throw new Error('calibration generator manifest lacks the storage-I/O report path');
  const ioFile=path.isAbsolute(ioPath)?ioPath:path.resolve(ROOT,ioPath);
  const ioAllowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!ioFile.startsWith(ioAllowed))throw new Error('storage-I/O evidence must be retained under artifacts/p02-benchmarks/');
  const ioEvidenceBytes=await readFile(ioFile);
  const ioEvidenceSha256=createHash('sha256').update(ioEvidenceBytes).digest('hex');
  if((await readFile(`${ioFile}.sha256`,'utf8')).trim().split(/\s+/)[0]!==ioEvidenceSha256)
    throw new Error('storage I/O evidence checksum mismatch');
  const evidence={
    schemaVersion:1,status:'CALIBRATED',calibrationKind:'storage-row-width/index/WAL/temp/restore; RAM gates retained from the approved conservative plan',
    runId:g.runId,calibratedAt:new Date().toISOString(),coverage:['strands','geometry','claim_joint'],
    cardinality:{strands:g.cardinality.strands,geometryFeatures:g.cardinality.geometryFeatures,
      claimJointRowsAfterWriteSample:g.cardinality.claimJointRowsAfterWriteSample},
    coefficients,baseCoefficients:BASE,
    host:{database:g.database,hostEvidencePassed:g.hostEvidence.passed,ioEvidence:g.hostEvidence.ioEvidence,
      minAvailableRamBytes:minAvailable,minScratchFreeBytes:minScratch,peakObservedProcessRssBytes:peakRss,
      peakObservedProcessCpuPercent:peakCpuPercent,
      hostSamples:observations.length,restoreDataBytes:r.recovery.physicalRestoreDataBytes,
      restoreFreeBytes:r.recovery.restoreFreeBytes,restoreElapsedSeconds:r.recovery.restoreElapsedSeconds},
    uncertainty:{method:'each calibrated storage coefficient is floored at the prior conservative planning coefficient',
      storage:'index/WAL/temp/restore measured on the bounded representative sample; no confidence interval or SLA is inferred',
      RAM:'existing 8/24/48 GiB profile gates and 64 GiB available-host floor are retained; high-tier runtime memory remains monitored'},
    evidence:{generatorManifestSha256:generator.sha256,writeSampleSha256:writes.sha256,
      recoveryReportSha256:recovery.sha256,hostMonitorSha256:host.sha256,
      ioEvidenceSha256},
    limitations:['This certificate calibrates model coefficients only; it is not a T39 tier result or acceptance.'],
  };
  const out=path.resolve(ROOT,args.output),allowed=path.resolve(ROOT,'artifacts/p02-benchmarks')+path.sep;
  if(!out.startsWith(allowed))throw new Error('calibration output must be under artifacts/p02-benchmarks/');
  await mkdir(path.dirname(out),{recursive:true});
  const bytes=`${JSON.stringify(evidence,null,2)}\n`;
  await writeFile(out,bytes,{flag:'wx',mode:0o600});
  const digest=createHash('sha256').update(bytes).digest('hex');
  await writeFile(`${out}.sha256`,`${digest}  ${path.basename(out)}\n`,{flag:'wx',mode:0o600});
  process.stdout.write(`${JSON.stringify({status:evidence.status,output:path.relative(ROOT,out),sha256:digest},null,2)}\n`);
}

if(import.meta.url===`file://${process.argv[1]}`)
  main().catch(error=>{process.stderr.write(`${error instanceof Error?error.message:String(error)}\n`);process.exitCode=2;});
