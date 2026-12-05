import assert from 'node:assert/strict';
import test from 'node:test';

import { buildPlan, parseArgs, validateGenerateArgs, GENERATE_CONFIRMATION } from '../scripts/p02-scale-generate.mjs';

test('combined profile shares one 10M strand base and writes up to the 50M claim/joint cap', () => {
  const plan = buildPlan('all', 'seed-20261107');
  assert.equal(plan.cardinality.strands, 10_000_000);
  assert.equal(plan.cardinality.geometryFeatures, 5_000_000);
  assert.equal(plan.cardinality.claimRows + plan.cardinality.spliceJointRows, 49_999_000);
  assert.equal(plan.cardinality.claimJointRowsAfterWriteSample, 50_000_000);
  assert.equal(plan.cardinality.supportStrandPopulationCountedOnce, true);
  assert.equal(plan.cardinality.writeSampleConnections, 1_000);
  assert.equal(plan.cardinality.spliceJointRows, 20_000_000);
  assert.equal(plan.cardinality.claimRows, 29_999_000);
  assert.equal(plan.cardinality.patchRows, 9_999_000);
  assert.equal(plan.cardinality.extraHistoricalPatchWaveSizes.reduce((sum, n) => sum + n, 0), 2_006);
});

test('bounded calibration profile has representative 1% data and fills its record count through write sample', () => {
  const plan = buildPlan('calibration', 'seed-calibration-01');
  assert.deepEqual(plan.cardinality, {
    strands: 100_000,
    geometryFeatures: 50_000,
    claimRows: 299_900,
    spliceJointRows: 200_000,
    patchRows: 99_900,
    claimJointRecordCap: 500_000,
    claimJointRowsSeeded: 499_900,
    claimJointRowsAfterWriteSample: 500_000,
    supportStrandPopulationCountedOnce: true,
    writeReserveStrands: 101,
    writeSampleConnections: 100,
    writeSampleCableUpdates: 10,
    writeSampleGeometryUpdates: 1_000,
    extraHistoricalPatchWaveSizes: [100, 100, 6],
  });
  assert.deepEqual(plan.shape.spliceClaimsPerMainWave, [66_666, 66_666, 66_668]);
});

test('individual mandatory profiles retain their exact cardinalities and do not invent claim rows', () => {
  assert.equal(buildPlan('strands-1m', 'seed-1m').cardinality.strands, 1_000_000);
  assert.equal(buildPlan('strands-10m', 'seed-10m').cardinality.strands, 10_000_000);
  assert.equal(buildPlan('geometry-5m', 'seed-geometry').cardinality.geometryFeatures, 5_000_000);
  for (const profile of ['strands-1m', 'strands-10m', 'geometry-5m']) {
    const plan = buildPlan(profile, 'seed-profile-01');
    assert.equal(plan.cardinality.claimRows, 0);
    assert.equal(plan.cardinality.spliceJointRows, 0);
    assert.equal(plan.cardinality.writeSampleConnections, 0);
  }
});

test('CLI plan defaults to non-connecting mode and parses a profile/seed', () => {
  assert.deepEqual(parseArgs(['plan', '--tier', 'claims-50m', '--seed', 'deterministic-01']), {
    command: 'plan', tier: 'claims-50m', batchSize: 5_000, seed: 'deterministic-01',
  });
  assert.throws(() => parseArgs(['generate', '--batch-size', '99']), /100 through 20000/);
  assert.throws(() => parseArgs(['plan', '--tier', 'smaller-substitute']), /unsupported profile/);
});

test('generation refuses before connection unless disposable database and capacity/I/O attestations are explicit', () => {
  const original={...process.env};
  try{
    for(const key of ['TEST_ISOLATED_DB','FIM_BENCH_DISPOSABLE_CONFIRMATION','FIM_BENCH_DATABASE_URL',
      'FIM_BENCH_CONFIRM_DATABASE','FIM_BENCH_SCRATCH_PATH','FIM_BENCH_IO_EVIDENCE_PATH']) delete process.env[key];
    const args={tier:'strands-1m',seed:'safe-seed-01',tenantId:'00000000-0000-4000-8000-000000000001',
      principalId:'00000000-0000-4000-8000-000000000002',confirmGenerate:GENERATE_CONFIRMATION,
      runId:'00000000-0000-4000-8000-000000000003',
      manifest:'artifacts/p02-benchmarks/not-created.json'};
    process.env.FIM_BENCH_RUN_ID=args.runId;
    assert.throws(()=>validateGenerateArgs(args),/TEST_ISOLATED_DB=true/);
    process.env.TEST_ISOLATED_DB='true';
    assert.throws(()=>validateGenerateArgs(args),/disposable database confirmation/);
    process.env.FIM_BENCH_DISPOSABLE_CONFIRMATION='I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE';
    assert.throws(()=>validateGenerateArgs(args),/FIM_BENCH_DATABASE_URL/);
  }finally{
    for(const key of Object.keys(process.env)) if(!(key in original)) delete process.env[key];
    Object.assign(process.env,original);
  }
});
