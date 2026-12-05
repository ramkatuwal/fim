#!/usr/bin/env node
import { createHmac, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { writeFile } from 'node:fs/promises';
import { chromium } from '@playwright/test';

const require = createRequire(new URL('../apps/api/package.json', import.meta.url));
const { Pool } = require('pg');
const canonicalizeModule = require('canonicalize');
const canonicalize = canonicalizeModule.default ?? canonicalizeModule;
const webRequire = createRequire(new URL('../apps/web/package.json', import.meta.url));
const AxeModule = webRequire('@axe-core/playwright');
const AxeBuilder = AxeModule.default ?? AxeModule;
const apiDatabaseUrl = process.env.FIM_DATABASE_URL;
const issuer = process.env.OIDC_ISSUER;
const appUrl = process.env.APP_BASE_URL;
const adminUsername = process.env.KC_BOOTSTRAP_ADMIN_USERNAME;
const adminPassword = process.env.KC_BOOTSTRAP_ADMIN_PASSWORD;
const postgresAdminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
const sessionHmacKey = process.env.SESSION_HMAC_KEY;
const runId = process.env.PITR_RUN_ID;
const evidenceDir = process.env.P00_GAP_EVIDENCE_DIR;
const sourceCommit = process.env.P00_SOURCE_COMMIT;
const candidateManifestDigest = process.env.P00_CANDIDATE_MANIFEST_DIGEST;
const candidateConfigDigest = process.env.P00_CANDIDATE_CONFIG_DIGEST;
const sourceManifestSha256 = process.env.P00_SOURCE_MANIFEST_SHA256;
if (!apiDatabaseUrl || !issuer || !appUrl || !adminUsername || !adminPassword ||
    !postgresAdminPassword || !sessionHmacKey || !runId || !evidenceDir ||
    !sourceCommit || !candidateManifestDigest || !candidateConfigDigest || !sourceManifestSha256 ||
    process.env.TEST_ISOLATED_DB !== 'true' || process.env.TEST_EXPECTED_DB !== 'fibermap_it' ||
    new URL(apiDatabaseUrl).pathname !== '/fibermap_it') {
  throw new Error('P00 focused gap tests require the unique synthetic fibermap_it environment');
}

const adminUrl = new URL(apiDatabaseUrl);
adminUrl.username = 'postgres';
adminUrl.password = postgresAdminPassword;
adminUrl.search = '';
const admin = new Pool({ connectionString: adminUrl.toString(), max: 1, connectionTimeoutMillis: 5000 });
const keycloakOrigin = new URL(issuer).origin;
const checks = [];
let userId;
let userToken;
let browser;
let context;
let page;
let adminToken;

function record(id, passed, details = {}) {
  checks.push({ id, result: passed ? 'PASS' : 'GAP', ...details });
}

async function response(path, { method = 'GET', body, headers = {} } = {}, targetPage = page) {
  return targetPage.evaluate(async ({ path, method, body, headers }) => {
    const response = await fetch(path, {
      method,
      headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch { parsed = text; }
    return {
      status: response.status,
      headers: {
        contentType: response.headers.get('content-type'),
        retryAfter: response.headers.get('retry-after'),
        correlationId: response.headers.get('x-correlation-id'),
        contentSecurityPolicy: response.headers.get('content-security-policy'),
        contentTypeOptions: response.headers.get('x-content-type-options'),
        referrerPolicy: response.headers.get('referrer-policy'),
        strictTransportSecurity: response.headers.get('strict-transport-security'),
        location: response.headers.get('location'),
        etag: response.headers.get('etag'),
      },
      body: parsed,
    };
  }, { path, method, body, headers });
}

function assertErrorEnvelope(id, result) {
  if (result.status < 400) return;
  const body = result.body;
  record(`${id} error-envelope`, Boolean(body && typeof body === 'object' &&
    typeof body.code === 'string' && typeof body.message === 'string' && typeof body.correlationId === 'string'),
  { status: result.status, code: body?.code, hasCorrelationId: Boolean(body?.correlationId) });
}

async function expectStatus(id, expected, actual) {
  record(id, actual.status === expected, { expected, actual: actual.status, body: actual.body });
  assertErrorEnvelope(id, actual);
}

async function createKeycloakUser() {
  const tokenResponse = await fetch(`${keycloakOrigin}/realms/master/protocol/openid-connect/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: adminUsername, password: adminPassword }),
  });
  if (!tokenResponse.ok) throw new Error(`Focused-test Keycloak admin auth failed (${tokenResponse.status})`);
  adminToken = (await tokenResponse.json()).access_token;
  const username = `p00-gap-${runId}`;
  userToken = `${randomUUID()}${randomUUID()}`;
  const created = await fetch(`${keycloakOrigin}/admin/realms/fibermap/users`, {
    method: 'POST', headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ username, enabled: true, email: `${username}@example.test`, emailVerified: true, firstName: 'P00', lastName: 'GapReview', requiredActions: [] }),
  });
  if (created.status !== 201) throw new Error(`Focused-test Keycloak user creation failed (${created.status})`);
  userId = created.headers.get('location')?.split('/').at(-1);
  if (!userId) throw new Error('Focused-test Keycloak user ID was not returned');
  const setPassword = await fetch(`${keycloakOrigin}/admin/realms/fibermap/users/${userId}/reset-password`, {
    method: 'PUT', headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ type: 'password', value: userToken, temporary: false }),
  });
  if (setPassword.status !== 204) throw new Error('Focused-test Keycloak password setup failed');
}

async function seedD02Fixtures() {
  const tenantA = randomUUID();
  const tenantB = randomUUID();
  const orgA = randomUUID();
  const orgB = randomUUID();
  const workspaceA = randomUUID();
  const workspaceB = randomUUID();
  const client = await admin.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantA]);
    await client.query(
      `INSERT INTO identity.principal(id,issuer,subject,status,display_name)
       VALUES($1::uuid,$2,$1::text,'ACTIVE','P00 focused D02 owner')`, [userId, issuer],
    );
    await client.query(
      `INSERT INTO access.tenant(id,slug,slug_key,display_name)
       VALUES($1::uuid,$2,$2,'P00 focused tenant A')`, [tenantA, `gap-a-${runId}`],
    );
    await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [tenantA]);
    const membership = await client.query(
      'INSERT INTO access.membership(tenant_id,principal_id) VALUES($1::uuid,$2::uuid) RETURNING id', [tenantA, userId],
    );
    await client.query(
      `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
       VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`, [tenantA, membership.rows[0].id, userId],
    );
    await client.query(
      `INSERT INTO access.organization(tenant_id,id,name,name_key)
       VALUES($1::uuid,$2::uuid,'Gap organization A','gap organization a')`, [tenantA, orgA],
    );
    await client.query(
      `INSERT INTO access.workspace(tenant_id,id,organization_id,name,name_key)
       VALUES($1::uuid,$2::uuid,$3::uuid,'Gap workspace A','gap workspace a')`, [tenantA, workspaceA, orgA],
    );
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantB]);
    await client.query(
      `INSERT INTO access.tenant(id,slug,slug_key,display_name)
       VALUES($1::uuid,$2,$2,'P00 focused tenant B')`, [tenantB, `gap-b-${runId}`],
    );
    await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [tenantB]);
    await client.query(
      `INSERT INTO access.organization(tenant_id,id,name,name_key)
       VALUES($1::uuid,$2::uuid,'Gap organization B','gap organization b')`, [tenantB, orgB],
    );
    await client.query(
      `INSERT INTO access.workspace(tenant_id,id,organization_id,name,name_key)
       VALUES($1::uuid,$2::uuid,$3::uuid,'Gap workspace B','gap workspace b')`, [tenantB, workspaceB, orgB],
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
  return { tenantA, tenantB, orgA, orgB, workspaceA };
}

function d10Fixture(decision, tenantId) {
  const payload = { schema: 'synthetic-untrusted-p00-license-fixture-v1', subject: userId,
    tenantRef: tenantId, feature: 'workspace.write', decision };
  const pair = generateKeyPairSync('ed25519');
  const signature = sign(null, Buffer.from(canonicalize(payload)), pair.privateKey).toString('base64url');
  const envelope = { payload, signature, publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
  return Buffer.from(JSON.stringify(envelope)).toString('base64url');
}

async function login() {
  browser = await chromium.launch({ headless: true });
  context = await browser.newContext({ ignoreHTTPSErrors: true });
  page = await context.newPage();
  await page.goto(appUrl, { waitUntil: 'domcontentloaded', timeout: 30000 });
  await page.getByRole('link', { name: 'Sign in' }).click();
  await page.locator('#username').waitFor({ timeout: 15000 });
  await page.locator('#username').fill(`p00-gap-${runId}`);
  await page.locator('#password').fill(userToken);
  await page.locator('#kc-login').click();
  await page.getByRole('heading', { name: 'Engineering workspace' }).waitFor({ timeout: 30000 });
}

async function main() {
  await createKeycloakUser();
  const ids = await seedD02Fixtures();
  await login();
  const csrfToken = await page.evaluate(async () => (await (await fetch('/api/v1/session/csrf')).json()).token);
  const hmacKey = Buffer.from(sessionHmacKey, 'hex');

  const readiness = await response('/health/ready');
  record('P00-18 required security headers and readiness response', readiness.status === 200 &&
    /script-src 'self' 'nonce-/.test(readiness.headers.contentSecurityPolicy ?? '') &&
    readiness.headers.contentTypeOptions === 'nosniff' &&
    Boolean(readiness.headers.referrerPolicy) &&
    (new URL(appUrl).protocol !== 'https:' || Boolean(readiness.headers.strictTransportSecurity)), {
      status: readiness.status,
      hasNonceCsp: /script-src 'self' 'nonce-/.test(readiness.headers.contentSecurityPolicy ?? ''),
      xContentTypeOptions: readiness.headers.contentTypeOptions,
      referrerPolicy: readiness.headers.referrerPolicy,
      hsts: readiness.headers.strictTransportSecurity,
    });

  const unauthContext = await browser.newContext({ ignoreHTTPSErrors: true });
  const unauthPage = await unauthContext.newPage();
  await unauthPage.goto(appUrl, { waitUntil: 'domcontentloaded' });
  const unauth = await response('/api/v1/me', {}, unauthPage);
  await expectStatus('unauthenticated request', 401, unauth);
  await unauthContext.close();

  const allowFixture = d10Fixture('ALLOW', ids.tenantB);
  const denyFixture = d10Fixture('DENY', ids.tenantA);
  const tenantBRead = await response(`/api/v1/tenants/${ids.tenantB}/organizations/${ids.orgB}/workspaces`, {
    headers: { 'x-fim-d10-test-fixture': allowFixture },
  });
  await expectStatus('P00-21 signed synthetic D10 grant cannot create D02 access', 404, tenantBRead);
  record('P00-21 unauthorized tenant response conceals existence', !JSON.stringify(tenantBRead.body).includes(ids.tenantB));

  const tenantARead = await response(`/api/v1/tenants/${ids.tenantA}/organizations/${ids.orgA}/workspaces`, {
    headers: { 'x-fim-d10-test-fixture': denyFixture },
  });
  await expectStatus('P00-21 synthetic D10 deny cannot revoke D02 owner read', 200, tenantARead);

  await page.goto(`${appUrl}/?tenant=${ids.tenantA}`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: 'Organizations' }).waitFor({ timeout: 15000 });
  const membershipInputCount = await page.getByLabel('Existing principal UUID').count();
  record('P00-20 membership screen exposed for automated scan', membershipInputCount > 0, { matchingInputs: membershipInputCount });
  const AxeBuilder = (webRequire('@axe-core/playwright').default ?? webRequire('@axe-core/playwright'));
  const axe = await new AxeBuilder({ page }).withTags(['wcag2a','wcag2aa','wcag21aa','wcag22aa']).analyze();
  record('P00-20 focused membership-view axe scan', axe.violations.length === 0,
    { violations: axe.violations.map((violation) => ({ id: violation.id, impact: violation.impact, nodes: violation.nodes.length })) });

  const listPath = `/api/v1/tenants/${ids.tenantA}/organizations/${ids.orgA}/workspaces`;
  const unknownField = await response(listPath, {
    method: 'POST', headers: { 'x-csrf-token': csrfToken, 'idempotency-key': `gap-schema-${runId}` },
    body: { name: 'Unknown property test', unexpected: true },
  });
  await expectStatus('P00-18 unknown JSON property (approved invalid-data contract: 422)', 422, unknownField);
  const invalidName = await response(listPath, {
    method: 'POST', headers: { 'x-csrf-token': csrfToken, 'idempotency-key': `gap-empty-${runId}` },
    body: { name: '' },
  });
  await expectStatus('P00-18 invalid workspace name (approved invalid-data contract: 422)', 422, invalidName);

  const missingCsrf = await response(listPath, {
    method: 'POST', headers: { 'idempotency-key': `gap-csrf-${runId}` }, body: { name: 'No CSRF' },
  });
  await expectStatus('P00-18 mutation CSRF enforcement', 401, missingCsrf);
  const workspacePath = `/api/v1/tenants/${ids.tenantA}/workspaces/${ids.workspaceA}`;
  const missingEtag = await response(workspacePath, {
    method: 'PATCH', headers: { 'x-csrf-token': csrfToken }, body: { name: 'Missing ETag' },
  });
  await expectStatus('P00-18 missing If-Match', 428, missingEtag);
  const staleEtag = await response(workspacePath, {
    method: 'PATCH', headers: { 'x-csrf-token': csrfToken, 'if-match': '"999"' }, body: { name: 'Stale ETag' },
  });
  await expectStatus('P00-18 stale If-Match', 412, staleEtag);

  const idempotencyKey = `gap-replay-${runId}`;
  const firstCreate = await response(listPath, {
    method: 'POST', headers: { 'x-csrf-token': csrfToken, 'idempotency-key': idempotencyKey }, body: { name: 'Idempotency first body' },
  });
  record('P00-18 valid workspace create contract', firstCreate.status === 201,
    { actual: firstCreate.status, hasLocation: Boolean(firstCreate.headers.location), hasEtag: Boolean(firstCreate.headers.etag) });
  const conflict = await response(listPath, {
    method: 'POST', headers: { 'x-csrf-token': csrfToken, 'idempotency-key': idempotencyKey }, body: { name: 'Changed body' },
  });
  await expectStatus('P00-18 idempotency body mismatch', 409, conflict);

  const openapi = await response('/api-json');
  const workspaceContract = openapi.body?.paths?.[
    '/api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces'
  ]?.post;
  const workspaceRequestRef = workspaceContract?.requestBody?.content?.['application/json']?.schema?.$ref;
  const workspaceResponseRef = workspaceContract?.responses?.['201']?.content?.['application/json']?.schema?.$ref;
  const workspaceRequestSchema = workspaceRequestRef
    ? openapi.body?.components?.schemas?.[workspaceRequestRef.split('/').at(-1)]
    : null;
  record('P00-18 generated OpenAPI 3.0.3 workspace contract/drift fields',
    openapi.status === 200 && openapi.body?.openapi === '3.0.3' &&
      workspaceRequestSchema?.required?.includes('name') &&
      workspaceRequestSchema?.additionalProperties === false &&
      workspaceResponseRef === '#/components/schemas/WorkspaceSchema' &&
      Boolean(workspaceContract?.responses?.['422']) &&
      Boolean(workspaceContract?.responses?.['429']?.headers?.['Retry-After']),
    { actualStatus: openapi.status, detectedVersion: openapi.body?.openapi ?? null,
      requestSchema: workspaceRequestRef, responseSchema: workspaceResponseRef,
      requestRequired: workspaceRequestSchema?.required ?? null,
      has422: Boolean(workspaceContract?.responses?.['422']),
      has429RetryAfter: Boolean(workspaceContract?.responses?.['429']?.headers?.['Retry-After']) });

  const licensingSchema = await admin.query("SELECT to_regnamespace('licensing') IS NOT NULL AS present");
  record('P00-21 no D10 business schema/gate in G2 v1.0 implementation', licensingSchema.rows[0].present === false,
    { licensingSchemaPresent: licensingSchema.rows[0].present });

  await admin.query('REVOKE SELECT ON access.tenant FROM fm_d02_runtime');
  let redactedFailure;
  try {
    redactedFailure = await response('/api/v1/tenants');
  } finally {
    await admin.query('GRANT SELECT ON access.tenant TO fm_d02_runtime');
  }
  const safe500 = redactedFailure.status === 500 && redactedFailure.body?.message === 'The request could not be completed.' &&
    !JSON.stringify(redactedFailure.body).toLowerCase().includes('permission denied');
  record('P00-18 injected internal error redaction', safe500, { status: redactedFailure.status, body: redactedFailure.body });

  const rateStatuses = [];
  let currentVersion = 1;
  for (let i = 0; i < 35; i++) {
    const result = await response(`/api/v1/tenants/${ids.tenantA}/workspaces/${ids.workspaceA}`, {
      method: 'PATCH', headers: { 'x-csrf-token': csrfToken, 'if-match': `\"${currentVersion}\"` },
      body: { name: `P00 focused rate probe ${i}` },
    });
    rateStatuses.push({ status: result.status, retryAfter: result.headers.retryAfter });
    if (result.status !== 200) break;
    currentVersion = result.body.rowVersion;
  }
  const rateResponse = rateStatuses.find((item) => item.status === 429);
  record('P00-18 write rate limit and Retry-After (test policy: 30/min/principal)', Boolean(rateResponse?.retryAfter), {
    requestsSent: rateStatuses.length,
    statusCounts: rateStatuses.reduce((counts, item) => ({ ...counts, [item.status]: (counts[item.status] ?? 0) + 1 }), {}),
    retryAfter: rateResponse?.retryAfter ?? null,
  });

  const loginStart = await context.request.get(`${appUrl}/auth/login`, { maxRedirects: 0 });
  const authorizationUrl = loginStart.headers()['location'];
  const loginState = authorizationUrl ? new URL(authorizationUrl).searchParams.get('state') : null;
  const stateCookie = (await context.cookies(appUrl)).find((item) => item.name === '__Host-fm_oidc_state');
  if (!loginState || !stateCookie) {
    record('P00-04 expired OIDC login state rejected before code exchange', false,
      { blockedAt: 'test harness could not retain the start-login state cookie', startStatus: loginStart.status() });
  } else {
    const stateDigest = createHmac('sha256', hmacKey).update(`oidc-state\0${loginState}`).digest();
    await admin.query("UPDATE infra.oidc_login_state SET expires_at=now()-interval '1 second' WHERE state_digest=$1", [stateDigest]);
    const callbackUrl = new URL('/auth/callback', appUrl);
    callbackUrl.searchParams.set('code', 'expired-synthetic-code');
    callbackUrl.searchParams.set('state', loginState);
    const expiredStateResponse = await context.request.get(callbackUrl.toString(), {
      maxRedirects: 0,
      headers: { cookie: `__Host-fm_oidc_state=${stateCookie.value}` },
    });
    const expiredStateBody = await expiredStateResponse.text();
    record('P00-04 expired OIDC login state rejected before code exchange', expiredStateResponse.status() === 401,
      { status: expiredStateResponse.status(), bodyContainsNoCode: !expiredStateBody.includes('expired-synthetic-code') });
  }

  const loginRateResults = [];
  for (let attempt = 0; attempt < 11; attempt += 1) {
    const limited = await context.request.get(`${appUrl}/auth/login`, {
      maxRedirects: 0,
      headers: { 'x-forwarded-for': `198.51.100.${attempt + 1}` },
    });
    loginRateResults.push({ status: limited.status(), retryAfter: limited.headers()['retry-after'] ?? null });
  }
  const firstLimitedLogin = loginRateResults.findIndex((result) => result.status === 429);
  const loginRatePass = firstLimitedLogin >= 0 && loginRateResults.slice(firstLimitedLogin).every(
    (result) => result.status === 429 && Boolean(result.retryAfter),
  );
  record('P00-18 auth start limit resists untrusted X-Forwarded-For and returns Retry-After', loginRatePass,
    { requestsSent: loginRateResults.length, firstLimitedRequest: firstLimitedLogin + 1, results: loginRateResults });

  const cookie = (await context.cookies(appUrl)).find((item) => item.name === '__Host-fm_session');
  if (!cookie || hmacKey.length !== 32) throw new Error('Synthetic session/SESSION_HMAC_KEY unavailable for expiry test');
  const digest = createHmac('sha256', hmacKey).update(`session-id\0${cookie.value}`).digest();
  await admin.query(`UPDATE infra.web_session SET idle_expires_at=now()-interval '1 second' WHERE session_digest=$1`, [digest]);
  const expiredSession = await response('/api/v1/me');
  await expectStatus('P00-05 idle session expiry boundary', 401, expiredSession);

  const report = {
    schema: 'fibermap-p00-focused-gap-results-v1',
    runId,
    candidate: {
      sourceCommit,
      sourceManifestSha256,
      manifestDigest: candidateManifestDigest,
      configDigest: candidateConfigDigest,
    },
    classification:
      'focused synthetic API/auth/accessibility probes against the named unsigned engineering candidate; does not replace historical Qualification-006 evidence',
    d10Scope: 'synthetic signed fixture is an adversarial untrusted request input only; P00 G2 v1.0 has no D10-to-D02 dependency or accepted production licensing contract',
    result: checks.some((item) => item.result === 'GAP') ? 'GAPS_CONFIRMED' : 'FOCUSED_CHECKS_PASS',
    checks,
  };
  const output = join(evidenceDir, `p00-focused-gap-${runId}.json`);
  await writeFile(output, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  process.stdout.write(`${JSON.stringify({ output, ...report }, null, 2)}\n`);
  if (report.result === 'GAPS_CONFIRMED') process.exitCode = 3;
}

try {
  await main();
} finally {
  if (context) await context.close().catch(() => undefined);
  if (browser) await browser.close().catch(() => undefined);
  if (userId && adminToken) {
    await fetch(`${keycloakOrigin}/admin/realms/fibermap/users/${userId}`, {
      method: 'DELETE', headers: { authorization: `Bearer ${adminToken}` },
    }).catch(() => undefined);
  }
  await admin.end();
}
