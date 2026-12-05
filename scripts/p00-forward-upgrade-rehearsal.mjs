#!/usr/bin/env node
import { randomUUID, createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const ROOT = resolve(dirname(new URL(import.meta.url).pathname), '..');
const require = createRequire(join(ROOT, 'apps/api/package.json'));
const { Pool } = require('pg');
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const runtimeUrl = process.env.FIM_DATABASE_URL;
const runId = process.env.PITR_RUN_ID;
const outputDir = process.env.P00_UPGRADE_EVIDENCE_DIR;
if (!migrationUrl || !runtimeUrl || !runId || !outputDir || process.env.TEST_ISOLATED_DB !== 'true' ||
    process.env.TEST_EXPECTED_DB !== 'fibermap_it' || new URL(runtimeUrl).pathname !== '/fibermap_it') {
  throw new Error('P00 forward-upgrade rehearsal requires the explicitly isolated fibermap_it database');
}

const migrationCli = (args) => execFileSync('pnpm', ['exec', 'node-pg-migrate', ...args], {
  cwd: join(ROOT, 'apps/api'),
  env: { ...process.env, DATABASE_URL: migrationUrl },
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'pipe'],
});

const migrationPool = new Pool({ connectionString: migrationUrl, max: 1, connectionTimeoutMillis: 5000 });
const runtimePool = new Pool({ connectionString: runtimeUrl, max: 1, connectionTimeoutMillis: 5000 });
const tenantId = randomUUID();
const principalId = randomUUID();
const organizationId = randomUUID();
const workspaceId = randomUUID();
const slug = `upgrade-${runId.slice(0, 8)}`;
const migrationsDir = join(ROOT, 'db/migrations');

async function captureRows() {
  const client = await migrationPool.connect();
  try {
    await client.query('BEGIN READ ONLY');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    const result = await client.query(
      `SELECT
         (SELECT count(*)::integer FROM identity.principal WHERE id=$1::uuid) AS principal,
         (SELECT count(*)::integer FROM access.tenant WHERE id=$2::uuid AND slug=$3) AS tenant,
         (SELECT count(*)::integer FROM access.organization WHERE tenant_id=$2::uuid AND id=$4::uuid) AS organization,
         (SELECT count(*)::integer FROM access.workspace WHERE tenant_id=$2::uuid AND id=$5::uuid AND organization_id=$4::uuid) AS workspace,
         (SELECT count(*)::integer FROM access.membership WHERE tenant_id=$2::uuid AND principal_id=$1::uuid) AS membership,
         (SELECT count(*)::integer FROM access.membership_role WHERE tenant_id=$2::uuid AND role_key='tenant_owner' AND revoked_at IS NULL) AS owner_role`,
      [principalId, tenantId, slug, organizationId, workspaceId],
    );
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

try {
  let initial;
  for (let attempt = 0; attempt < 15; attempt++) {
    try {
      initial = await migrationPool.query(`SELECT to_regclass('infra.schema_migrations') AS journal`);
      break;
    } catch (error) {
      if (attempt === 14) throw error;
      await delay(2000);
    }
  }
  if (initial.rows[0].journal) throw new Error('Forward-upgrade rehearsal requires the untouched empty fibermap_it schema');

  const migrationOptions = [
    '--migrations-dir', migrationsDir, '--schema', 'infra',
    '--migrations-schema', 'infra', '--migrations-table', 'schema_migrations',
  ];
  const baselineMigrations = [
    '001-initial-foundation',
    '002-audit-and-bff-session',
    '003-runtime-extension-usage',
    '004-protect-tenant-root-writes',
    '005-access-list-idempotency-outbox',
    '006-revoke-public-definer-execution',
  ];
  const firstSixOutput = baselineMigrations
    .map((migrationName) => migrationCli(['up', migrationName, ...migrationOptions]))
    .join('\n');
  const beforeSeed = await migrationPool.query(`SELECT count(*)::integer AS count FROM infra.schema_migrations`);
  if (beforeSeed.rows[0].count !== 6) throw new Error(`Expected six baseline migrations, got ${beforeSeed.rows[0].count}`);

  const seed = await migrationPool.connect();
  try {
    await seed.query('BEGIN');
    await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    await seed.query(
      `INSERT INTO identity.principal(id,issuer,subject,status,display_name)
       VALUES($1::uuid,'https://p00-upgrade.invalid',$1::text,'ACTIVE','Synthetic upgrade owner')`, [principalId],
    );
    await seed.query(
      `INSERT INTO access.tenant(id,slug,slug_key,display_name)
       VALUES($1::uuid,$2,$2,'Synthetic upgrade tenant')`, [tenantId, slug],
    );
    await seed.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [tenantId]);
    const membership = await seed.query(
      `INSERT INTO access.membership(tenant_id,principal_id) VALUES($1::uuid,$2::uuid) RETURNING id`, [tenantId, principalId],
    );
    await seed.query(
      `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
       VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`, [tenantId, membership.rows[0].id, principalId],
    );
    await seed.query(
      `INSERT INTO access.organization(tenant_id,id,name,name_key)
       VALUES($1::uuid,$2::uuid,'Upgrade organization','upgrade organization')`, [tenantId, organizationId],
    );
    await seed.query(
      `INSERT INTO access.workspace(tenant_id,id,organization_id,name,name_key)
       VALUES($1::uuid,$2::uuid,$3::uuid,'Upgrade workspace','upgrade workspace')`, [tenantId, workspaceId, organizationId],
    );
    await seed.query('COMMIT');
  } catch (error) {
    await seed.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    seed.release();
  }

  const beforeUpgrade = await captureRows();
  if (!Object.values(beforeUpgrade.rows[0]).every((value) => value === 1)) {
    throw new Error(`Baseline fixture incomplete: ${JSON.stringify(beforeUpgrade.rows[0])}`);
  }

  const remainingMigrationsOutput = migrationCli([
    'up', ...migrationOptions,
  ]);
  const afterUpgrade = await captureRows();
  if (JSON.stringify(afterUpgrade.rows[0]) !== JSON.stringify(beforeUpgrade.rows[0])) {
    throw new Error(`Forward upgrade changed preserved records: before=${JSON.stringify(beforeUpgrade.rows[0])} after=${JSON.stringify(afterUpgrade.rows[0])}`);
  }
  const migrationCount = await migrationPool.query(`SELECT count(*)::integer AS count FROM infra.schema_migrations`);
  if (migrationCount.rows[0].count !== 15) throw new Error(`Expected migrations 001-015, got ${migrationCount.rows[0].count}`);
  const contract = await migrationPool.query(
    `SELECT to_regclass('access.tenant_provisioning_record') IS NOT NULL AS tenant_provisioning,
            to_regprocedure('audit.verify_scope(text,uuid)') IS NOT NULL AS audit_verify,
            to_regprocedure('infra.record_consumer_event(text,uuid,text,bytea)') IS NOT NULL AS inbox_dedupe`,
  );
  if (!Object.values(contract.rows[0]).every(Boolean)) throw new Error(`Post-upgrade contracts missing: ${JSON.stringify(contract.rows[0])}`);

  const runtime = await runtimePool.connect();
  try {
    await runtime.query('BEGIN READ ONLY');
    await runtime.query('SET LOCAL ROLE fm_d02_runtime');
    await runtime.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    await runtime.query("SELECT set_config('app.principal_id',$1,true)", [principalId]);
    const visible = await runtime.query('SELECT id::text FROM access.workspace WHERE tenant_id=$1::uuid AND id=$2::uuid', [tenantId, workspaceId]);
    if (visible.rowCount !== 1) throw new Error('Upgraded tenant owner cannot read preserved workspace under effective runtime role');
    await runtime.query('ROLLBACK');
  } catch (error) {
    await runtime.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    runtime.release();
  }
  const replayOutput = migrationCli([
    'up', ...migrationOptions,
  ]);
  const replayCount = await migrationPool.query(`SELECT count(*)::integer AS count FROM infra.schema_migrations`);
  if (replayCount.rows[0].count !== 15) throw new Error('Migration replay was not a no-op');

  const report = {
    schema: 'fibermap-p00-forward-upgrade-rehearsal-v1',
    result: 'PASS',
    classification: 'retrospective synthetic P00 migration rehearsal; not a qualification-006 run replacement',
    runId,
    sourceCommit: '341ffbe5eb9de4a38227a3dc8e6b06610109c43b',
    database: process.env.TEST_EXPECTED_DB,
    baselineAppliedMigrations: beforeSeed.rows[0].count,
    upgradedAppliedMigrations: migrationCount.rows[0].count,
    replayAppliedMigrations: replayCount.rows[0].count,
    preservedSyntheticRows: afterUpgrade.rows[0],
    runtimeRoleRlsRead: 'PASS',
    upgradedContracts: contract.rows[0],
    downgradeTest: 'NOT RUN — P00 migrations are forward-only; restore is the approved recovery path',
    commandEvidence: { migrateToBaseline6: firstSixOutput, migrateFrom6To15: remainingMigrationsOutput, replayNoOp: replayOutput },
  };
  const bytes = `${JSON.stringify(report, null, 2)}\n`;
  await mkdir(outputDir, { recursive: true, mode: 0o700 });
  const output = join(outputDir, `p00-forward-upgrade-${runId}.json`);
  await writeFile(output, bytes, { flag: 'wx', mode: 0o600 });
  process.stdout.write(`${JSON.stringify({ result: report.result, output, sha256: createHash('sha256').update(bytes).digest('hex'), runId, migrations: report.upgradedAppliedMigrations, rows: report.preservedSyntheticRows }, null, 2)}\n`);
} finally {
  await Promise.all([migrationPool.end(), runtimePool.end()]);
}
