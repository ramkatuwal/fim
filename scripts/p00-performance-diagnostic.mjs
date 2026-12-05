#!/usr/bin/env node
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto';
import { cpus, freemem, platform, release, totalmem } from 'node:os';
import { readFile, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Pool } from 'pg';
import { chromium } from '@playwright/test';
import canonicalize from 'canonicalize';

const apiUrl = process.env.FIM_DATABASE_URL;
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const oidcIssuer = process.env.OIDC_ISSUER;
const adminUsername = process.env.KC_BOOTSTRAP_ADMIN_USERNAME;
const adminPassword = process.env.KC_BOOTSTRAP_ADMIN_PASSWORD;
const appUrl = process.env.APP_BASE_URL;
const keyTempDir = process.env.P00_CHECKPOINT_KEY_DIR;
const runId = process.env.PITR_RUN_ID;
const outputDir = process.env.PITR_EVIDENCE_DIR;
if (!apiUrl || !migrationUrl || !oidcIssuer || !adminUsername || !adminPassword || !appUrl || !keyTempDir || !runId || !outputDir) {
  throw new Error('P00 performance qualification requires isolated database, Keycloak test-admin and evidence settings');
}

if (process.env.TEST_ISOLATED_DB !== 'true' || process.env.TEST_EXPECTED_DB !== 'fibermap_it' ||
    new URL(apiUrl).pathname !== '/fibermap_it') {
  throw new Error('P00 performance fixture setup requires the isolated fibermap_it database');
}
const admin = new Pool({ connectionString: migrationUrl, max: 1, connectionTimeoutMillis: 5000, statement_timeout: 5000 });
let keycloakOrigin;
let adminToken;
let principalId;
let timedOut = false;
const percentile = (values, p) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil(p * sorted.length) - 1)];
};

async function createSignedCheckpoint(scopeKind, scopeId) {
  const keyId = `p00-g3-${runId}-${scopeKind.toLowerCase()}`;
  const keyPath = join(keyTempDir, `${scopeKind.toLowerCase()}-checkpoint-private.pem`);
  const outputBase = join(outputDir, `p00-checkpoint-${runId}-${scopeKind.toLowerCase()}`);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privateBytes = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const publicBytes = publicKey.export({ type: 'spki', format: 'pem' });
  await writeFile(keyPath, privateBytes, { mode: 0o600, flag: 'wx' });
  try {
    const client = await admin.connect();
    let body;
    let checkpointId;
    try {
      await client.query('BEGIN');
      await client.query('SET LOCAL ROLE fm_d11_read_owner');
      await client.query("SELECT set_config('app.principal_id',$1,true)", [randomUUID()]);
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [scopeKind === 'TENANT' ? scopeId : '']);
      const verification = await client.query('SELECT verified FROM audit.verify_scope($1,$2::uuid)', [scopeKind, scopeId]);
      if (!verification.rows[0]?.verified) throw new Error(`D11 ${scopeKind} chain failed before checkpoint`);
      await client.query('RESET ROLE');
      const head = await client.query(
        `SELECT last_sequence,last_hash FROM audit.chain_head WHERE scope_kind=$1 AND scope_id=$2::uuid`,
        [scopeKind, scopeId],
      );
      if (!head.rows[0] || Number(head.rows[0].last_sequence) < 1) throw new Error(`D11 ${scopeKind} chain has no events`);
      body = {
        scopeKind,
        scopeId,
        throughSequence: Number(head.rows[0].last_sequence),
        headHash: head.rows[0].last_hash.toString('hex'),
        algorithm: 'Ed25519',
        keyId,
        createdAt: new Date().toISOString(),
        canonicalFormatVersion: 1,
      };
      const canonical = canonicalize(body);
      if (!canonical) throw new Error('D11 checkpoint body cannot be canonicalized');
      const signature = sign(null, Buffer.from(canonical), privateKey);
      if (!verify(null, Buffer.from(canonical), createPublicKey(publicBytes), signature)) {
        throw new Error(`D11 ${scopeKind} checkpoint signature failed local verification`);
      }
      await client.query('SET LOCAL ROLE fm_d11_checkpoint_writer');
      const stored = await client.query(
        `SELECT audit.store_checkpoint($1,$2::uuid,$3,decode($4,'hex'),$5,$6::bytea,$7::timestamptz,$8) AS checkpoint_id`,
        [scopeKind, scopeId, body.throughSequence, body.headHash, keyId, signature, body.createdAt, body.canonicalFormatVersion],
      );
      checkpointId = stored.rows[0]?.checkpoint_id;
      if (!checkpointId) throw new Error(`D11 ${scopeKind} checkpoint was not stored`);
      await client.query('COMMIT');
      await writeFile(`${outputBase}.canonical`, canonical, { mode: 0o600, flag: 'wx' });
      await writeFile(`${outputBase}.signature`, signature, { mode: 0o600, flag: 'wx' });
      await writeFile(`${outputBase}.public.pem`, publicBytes, { mode: 0o600, flag: 'wx' });
      const signatureHex = signature.toString('hex');
      await writeFile(
        `${outputBase}.meta`,
        `${scopeKind}|${scopeId}|${checkpointId}|${body.throughSequence}|${body.headHash}|${keyId}|${signatureHex}|${body.createdAt}\n`,
        { mode: 0o600, flag: 'wx' },
      );
      return { ...body, checkpointId, signatureSha256: createHash('sha256').update(signature).digest('hex') };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  } finally {
    await unlink(keyPath).catch(() => undefined);
  }
}

try {
  const server = await admin.query('SELECT version() AS version');
  const tenantId = randomUUID();
  keycloakOrigin = new URL(oidcIssuer).origin;
  const adminTokenResponse = await fetch(`${keycloakOrigin}/realms/master/protocol/openid-connect/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: adminUsername, password: adminPassword }),
  });
  if (!adminTokenResponse.ok) throw new Error(`Synthetic Keycloak admin authentication failed (${adminTokenResponse.status})`);
  adminToken = (await adminTokenResponse.json()).access_token;
  const syntheticUsername = `p00-performance-${runId}`;
  const syntheticPassword = randomUUID() + randomUUID();
  const createdUser = await fetch(`${keycloakOrigin}/admin/realms/fibermap/users`, {
    method: 'POST', headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ username: syntheticUsername, enabled: true, email: `${syntheticUsername}@example.test`, emailVerified: true, firstName: 'P00', lastName: 'Performance', requiredActions: [] }),
  });
  if (createdUser.status !== 201) throw new Error(`Synthetic Keycloak user creation failed (${createdUser.status})`);
  const userLocation = createdUser.headers.get('location');
  principalId = userLocation?.split('/').at(-1);
  if (!principalId) throw new Error('Synthetic Keycloak subject was not returned');
  const passwordSet = await fetch(`${keycloakOrigin}/admin/realms/fibermap/users/${principalId}/reset-password`, {
    method: 'PUT', headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ type: 'password', value: syntheticPassword, temporary: false }),
  });
  if (passwordSet.status !== 204) throw new Error('Synthetic Keycloak password setup failed');
  const organizationId = randomUUID();
  let measuredWorkspaceId;
  const seed = await admin.connect();
  try {
    await seed.query('BEGIN');
    await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    await seed.query(
      `INSERT INTO identity.principal(id,issuer,subject,status,display_name)
       VALUES($1::uuid,$2,$1::text,'ACTIVE','Synthetic P00 performance owner')`,
      [principalId, oidcIssuer],
    );
    await seed.query(
      `INSERT INTO access.tenant(id,slug,slug_key,display_name)
       VALUES($1::uuid,$2,$2,'Synthetic P00 diagnostic tenant')`,
      [tenantId, `p00-perf-${runId}`],
    );
    await seed.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [tenantId]);
    const membership = await seed.query(
      `INSERT INTO access.membership(tenant_id,principal_id)
       VALUES($1::uuid,$2::uuid) RETURNING id`, [tenantId, principalId],
    );
    await seed.query(
      `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
       VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`,
      [tenantId, membership.rows[0].id, principalId],
    );
    await seed.query(
      `INSERT INTO access.organization(tenant_id,id,name,name_key)
       VALUES($1::uuid,$2::uuid,'P00 diagnostic organization','p00 diagnostic organization')`,
      [tenantId, organizationId],
    );
    await seed.query(
      `INSERT INTO access.workspace(tenant_id,id,organization_id,name,name_key)
       SELECT $1::uuid,extensions.gen_random_uuid(),$2::uuid,
              'Synthetic P00 workspace '||n,'p00-diagnostic-workspace-'||lpad(n::text,4,'0')
         FROM generate_series(1,1000) AS n`, [tenantId, organizationId],
    );
    const measuredWorkspace = await seed.query(
      `SELECT id::text AS id,row_version::integer AS row_version FROM access.workspace
        WHERE tenant_id=$1::uuid AND organization_id=$2::uuid
        ORDER BY name_key LIMIT 1`, [tenantId, organizationId],
    );
    measuredWorkspaceId = measuredWorkspace.rows[0]?.id;
    if (!measuredWorkspaceId) throw new Error('Synthetic workspace seed did not create its measurement target');
    await seed.query('COMMIT');
  } catch (error) {
    await seed.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    seed.release();
  }
  const countsClient = await admin.connect();
  let counts;
  let measuredTarget;
  try {
    await countsClient.query('BEGIN READ ONLY');
    await countsClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    measuredTarget = await countsClient.query(
      `SELECT id::text AS id,row_version::integer AS row_version FROM access.workspace
        WHERE tenant_id=$1::uuid AND organization_id=$2::uuid
        ORDER BY name_key LIMIT 1`, [tenantId, organizationId],
    );
    counts = await countsClient.query(
      `SELECT (SELECT count(*)::integer FROM identity.principal) AS principals,
              (SELECT count(*)::integer FROM access.tenant) AS tenants,
              (SELECT count(*)::integer FROM access.organization) AS organizations,
              (SELECT count(*)::integer FROM access.workspace WHERE tenant_id=$1::uuid) AS tenant_workspaces`,
      [tenantId],
    );
    await countsClient.query('COMMIT');
  } catch (error) {
    await countsClient.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    countsClient.release();
  }
  const browser = await chromium.launch({ headless: true });
  const page = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  const requestErrors = { reads: 0, writes: 0, timeouts: 0 };
  const readSamplesMs = [];
  const writeSamplesMs = [];
  let rowsReturned = 0;
  let rowVersion = measuredTarget.rows[0].row_version;
  const listPath = `/api/v1/tenants/${tenantId}/organizations/${organizationId}/workspaces`;
  const workspacePath = `/api/v1/tenants/${tenantId}/workspaces/${measuredWorkspaceId}`;
  try {
    await page.goto(appUrl, { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.getByRole('link', { name: 'Sign in' }).click();
    await page.locator('#username').waitFor({ timeout: 15000 });
    await page.locator('#username').fill(syntheticUsername);
    await page.locator('#password').fill(syntheticPassword);
    await page.locator('#kc-login').click();
    try {
      await page.getByRole('heading', { name: 'Engineering workspace' }).waitFor({ timeout: 30000 });
    } catch {
      const visibleText = await page.locator('body').innerText().catch(() => 'unavailable');
      throw new Error(`Synthetic authenticated performance session did not reach the application: url=${page.url()} title=${await page.title()} text=${visibleText.slice(0, 500)}`);
    }
    const csrf = await page.evaluate(async () => (await (await fetch('/api/v1/session/csrf')).json()).token);
    const readOnce = async () => page.evaluate(async (path) => {
      const start = performance.now();
      try {
        const response = await fetch(path, { signal: AbortSignal.timeout(10000) });
        const body = await response.json();
        return { elapsedMs: performance.now() - start, status: response.status, rows: body.items?.length ?? 0, timedOut: false };
      } catch (error) {
        return { elapsedMs: performance.now() - start, status: 0, rows: 0, timedOut: error?.name === 'TimeoutError' };
      }
    }, listPath);
    const writeOnce = async (iteration) => page.evaluate(async ({ path, csrfToken, version, iteration }) => {
      const start = performance.now();
      try {
        const response = await fetch(path, {
          method: 'PATCH', headers: { 'content-type': 'application/json', 'x-csrf-token': csrfToken, 'if-match': `"${version}"` },
          body: JSON.stringify({ name: `P00 performance update ${iteration}` }),
          signal: AbortSignal.timeout(10000),
        });
        const body = await response.json();
        return { elapsedMs: performance.now() - start, status: response.status, rowVersion: body.rowVersion, timedOut: false };
      } catch (error) {
        return { elapsedMs: performance.now() - start, status: 0, rowVersion: version, timedOut: error?.name === 'TimeoutError' };
      }
    }, { path: workspacePath, csrfToken: csrf, version: rowVersion, iteration });
    for (let i = 0; i < 20; i++) {
      const sample = await readOnce();
      if (sample.status !== 200) requestErrors.reads++;
      if (sample.timedOut) { requestErrors.timeouts++; timedOut = true; }
      rowsReturned = sample.rows;
    }
    for (let i = 0; i < 200; i++) {
      const sample = await readOnce();
      if (sample.status !== 200) requestErrors.reads++;
      else readSamplesMs.push(sample.elapsedMs);
      if (sample.timedOut) { requestErrors.timeouts++; timedOut = true; }
      rowsReturned = sample.rows;
    }
    for (let i = 0; i < 5; i++) {
      const sample = await writeOnce(i);
      if (sample.status !== 200) requestErrors.writes++;
      else rowVersion = sample.rowVersion;
      if (sample.timedOut) { requestErrors.timeouts++; timedOut = true; }
    }
    for (let i = 0; i < 50; i++) {
      const sample = await writeOnce(i + 5);
      if (sample.status !== 200) requestErrors.writes++;
      else {
        writeSamplesMs.push(sample.elapsedMs);
        rowVersion = sample.rowVersion;
      }
      if (sample.timedOut) { requestErrors.timeouts++; timedOut = true; }
    }
  } finally {
    await page.context().close();
    await browser.close();
  }
  const checkpoints = await Promise.all([
    createSignedCheckpoint('TENANT', tenantId),
    createSignedCheckpoint('PLATFORM', process.env.FIM_PLATFORM_AUDIT_SCOPE_ID),
  ]);

  let cgroupMemoryMax = null;
  try { cgroupMemoryMax = (await readFile('/sys/fs/cgroup/memory.max', 'utf8')).trim(); }
  catch { /* cgroup v1 or unavailable; the result records null */ }
  const result = {
    schema: 'fibermap-p00-diagnostic-performance-v1',
    result: 'MEASURED_DIAGNOSTIC_ONLY',
    phase: 'P00 historical-source verification build; local synthetic test database',
    runId,
    measuredAt: new Date().toISOString(),
    retrospectiveD11Checkpoints: checkpoints,
    measurement: {
      workload: 'Authenticated browser fetch through the P00 API; list all D02 workspaces in the synthetic tenant and patch one workspace under CSRF/ETag enforcement.',
      concurrency: 1,
      client: 'Chromium headless, same-origin application session; includes browser-to-API request, response transfer and JSON parse.',
      dataset: { ...counts.rows[0], readRowsReturned: rowsReturned },
      reads: {
        endpoint: 'GET /api/v1/tenants/:tenantId/organizations/:organizationId/workspaces',
        warmupRequests: 20,
        measuredRequests: 200,
        successfulRequests: readSamplesMs.length,
        p50Milliseconds: percentile(readSamplesMs, 0.50),
        p95Milliseconds: percentile(readSamplesMs, 0.95),
        p99Milliseconds: percentile(readSamplesMs, 0.99),
        minMilliseconds: Math.min(...readSamplesMs),
        maxMilliseconds: Math.max(...readSamplesMs),
        errors: requestErrors.reads,
      },
      writes: {
        endpoint: 'PATCH /api/v1/tenants/:tenantId/workspaces/:workspaceId',
        warmupRequests: 5,
        measuredRequests: 50,
        successfulRequests: writeSamplesMs.length,
        p50Milliseconds: percentile(writeSamplesMs, 0.50),
        p95Milliseconds: percentile(writeSamplesMs, 0.95),
        p99Milliseconds: percentile(writeSamplesMs, 0.99),
        minMilliseconds: Math.min(...writeSamplesMs),
        maxMilliseconds: Math.max(...writeSamplesMs),
        errors: requestErrors.writes,
      },
      errors: requestErrors,
      timedOut,
      datasetCounts: counts.rows[0],
      tenantIdRecorded: false,
    },
    environment: {
      platform: platform(),
      kernel: release(),
      architecture: process.arch,
      visibleCpuCount: cpus().length,
      totalMemoryBytes: totalmem(),
      freeMemoryBytes: freemem(),
      cgroupMemoryMaxBytes: cgroupMemoryMax,
      nodeRuntime: process.version,
      cgroupCpuMax: await readFile('/sys/fs/cgroup/cpu.max', 'utf8').then((value) => value.trim()).catch(() => null),
      hardwareAllocation: 'local Docker host; no CPU or memory cgroup limit applied to the performance container',
      postgresVersion: server.rows[0].version,
      dockerEngine: process.env.P00_DOCKER_ENGINE_VERSION ?? 'see captured environment/docker.txt',
    },
    limitations: [
      'Single local host, one synthetic tenant with 1000 workspaces, one browser session and sequential requests; no concurrent load or production data.',
      'Diagnostic only; no capacity, SLA, supported scale or historical P00 performance acceptance is claimed.',
      'P00 G2 v1.0 does not specify an approved numeric latency threshold; earlier v0.9 draft targets are not asserted as approved acceptance criteria.',
    ],
  };
  const bytes = `${JSON.stringify(result, null, 2)}\n`;
  const path = join(outputDir, `p00-performance-${runId}.json`);
  await writeFile(path, bytes, { mode: 0o600, flag: 'wx' });
  process.stdout.write(`${JSON.stringify({ result: result.result, path, sha256: createHash('sha256').update(bytes).digest('hex'), ...result.measurement }, null, 2)}\n`);
} finally {
  if (principalId && keycloakOrigin && adminToken) {
    await fetch(`${keycloakOrigin}/admin/realms/fibermap/users/${principalId}`, {
      method: 'DELETE', headers: { authorization: `Bearer ${adminToken}` },
    }).catch(() => undefined);
  }
  await admin.end();
}
