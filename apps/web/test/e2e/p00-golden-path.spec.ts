import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { type BrowserContext, expect, type Page, test } from '@playwright/test';
import {
  assertOpenApiResponseConforms,
  matchOpenApiOperation,
  type OpenApiDocumentForBrowserAssertion,
} from './openapi-response-assertion.js';

const issuer = process.env.OIDC_ISSUER ?? 'http://keycloak:18080/realms/fibermap';
const keycloak = new URL(issuer).origin;
const adminUsername = required('KC_BOOTSTRAP_ADMIN_USERNAME');
const adminPassword = required('KC_BOOTSTRAP_ADMIN_PASSWORD');

interface TestUser {
  id: string;
  username: string;
  password: string;
}

interface CheckpointEvidence {
  checkpointId: string;
  scopeKind: 'TENANT' | 'PLATFORM';
  scopeId: string;
  throughSequence: number;
  headHash: string;
  algorithm: 'Ed25519';
  keyId: string;
  createdAt: string;
  canonicalFormatVersion: 1;
  signature: string;
}

let owner: TestUser;
let viewer: TestUser;
let temporaryDirectory: string;

async function keycloakAdminToken(): Promise<string> {
  const response = await fetch(`${keycloak}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: adminUsername,
      password: adminPassword,
    }),
  });
  if (!response.ok) throw new Error(`Keycloak admin authentication failed (${response.status})`);
  return ((await response.json()) as { access_token: string }).access_token;
}

async function createTestUser(token: string, display: string): Promise<TestUser> {
  const username = `p00-${display}-${randomBytes(8).toString('hex')}`;
  const password = randomBytes(24).toString('base64url');
  const created = await fetch(`${keycloak}/admin/realms/fibermap/users`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      username,
      enabled: true,
      email: `${username}@example.test`,
      emailVerified: true,
      firstName: 'Phase Zero',
      lastName: display,
      requiredActions: [],
    }),
  });
  if (created.status !== 201)
    throw new Error(`Could not create browser principal (${created.status})`);
  const location = created.headers.get('location');
  if (!location) throw new Error('Keycloak did not return the synthetic user location');
  const id = location.split('/').at(-1);
  if (!id) throw new Error('Keycloak synthetic user identifier is missing');
  const passwordSet = await fetch(`${keycloak}/admin/realms/fibermap/users/${id}/reset-password`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ type: 'password', value: password, temporary: false }),
  });
  if (passwordSet.status !== 204) throw new Error('Could not set the synthetic principal password');
  return { id, username, password };
}

async function signIn(page: Page, user: TestUser, alreadyAtRoot = false): Promise<void> {
  const browserErrors: string[] = [];
  page.on('console', (message) => {
    if (message.type() === 'error') browserErrors.push(message.text());
  });
  page.on('pageerror', (cause) => browserErrors.push(cause.message));
  page.on('requestfailed', (request) => {
    browserErrors.push(`${request.url()} :: ${request.failure()?.errorText ?? 'request failed'}`);
  });
  if (!alreadyAtRoot) await page.goto('/');
  await checkAccessibility(page);
  await page.getByRole('link', { name: 'Sign in' }).click();
  try {
    await expect(page.locator('#username')).toBeVisible({ timeout: 15000 });
    await page.locator('#password').fill(user.password);
    await page.locator('#username').fill(user.username);
    await page.locator('#kc-login').click();
  } catch {
    const body = await page
      .locator('body')
      .textContent()
      .then((text) => text ?? '')
      .catch(() => '');
    throw new Error(
      `Keycloak login form unavailable: url=${page.url()} title=${await page.title()} body=${body.slice(0, 500)} console=${browserErrors.join(' | ')}`,
    );
  }
  try {
    await expect(page.getByRole('heading', { name: 'Engineering workspace' })).toBeVisible();
  } catch {
    const body = await page
      .locator('body')
      .textContent()
      .then((text) => text ?? '')
      .catch(() => '');
    throw new Error(
      `OIDC sign-in did not return to the application: url=${page.url()} title=${await page.title()} body=${body.slice(0, 500)} console=${browserErrors.join(' | ')}`,
    );
  }
}

function captureP00JsonResponses(
  page: Page,
  document: OpenApiDocumentForBrowserAssertion,
  apiOrigin: string,
) {
  const pending: Promise<void>[] = [];
  const failures: string[] = [];
  const operations = new Map<string, number>();
  const p00Tags = new Set(['Access', 'Authentication', 'Audit', 'Health', 'Platform', 'Session']);
  const p02Only = 'POST /api/v1/platform/outbox-recovery-roles';

  page.on('response', (response) => {
    const contentType = response.headers()['content-type'] ?? '';
    if (!/application\/json/i.test(contentType)) return;
    const url = new URL(response.url());
    if (url.origin !== apiOrigin) return;
    const operation = matchOpenApiOperation(document, url.pathname, response.request().method());
    if (!operation?.tags.some((tag) => p00Tags.has(tag))) return;
    const operationKey = `${operation.method.toUpperCase()} ${operation.path}`;
    if (operationKey === p02Only) return;
    operations.set(operationKey, (operations.get(operationKey) ?? 0) + 1);

    pending.push(
      (async () => {
        const responseSpec = operation.responses?.[String(response.status())];
        const schema = responseSpec?.content?.['application/json']?.schema;
        if (!schema) {
          throw new Error(
            `${operationKey} HTTP ${response.status()} has no documented JSON schema`,
          );
        }
        assertOpenApiResponseConforms(
          await response.json(),
          schema,
          document,
          `${operationKey} HTTP ${response.status()}`,
        );
      })().catch((error: unknown) => {
        failures.push(error instanceof Error ? error.message : String(error));
      }),
    );
  });

  return async () => {
    await Promise.all(pending);
    expect(failures, 'P00 JSON responses conform to their OpenAPI schemas').toEqual([]);
    console.info(
      '[P00 OpenAPI response conformance]',
      JSON.stringify({
        checkedJsonResponses: [...operations.values()].reduce((total, count) => total + count, 0),
        operations: Object.fromEntries(
          [...operations.entries()].sort(([a], [b]) => a.localeCompare(b)),
        ),
        p02OnlyExcluded: p02Only,
      }),
    );
  };
}

async function checkAccessibility(page: Page): Promise<void> {
  const result = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(result.violations, JSON.stringify(result.violations, null, 2)).toEqual([]);
}

async function createOpticalPortInPage({ tenantId }: { tenantId: string }): Promise<{
  portId: string;
  rowVersion: number;
  lifecycle: string;
  portType: string;
  equipmentLifecycle: string;
}> {
  const csrfResponse = await fetch('/api/v1/session/csrf');
  if (!csrfResponse.ok) throw new Error('Could not load the browser CSRF token');
  const csrf = ((await csrfResponse.json()) as { token: string }).token;
  const post = async <T>(path: string, body: unknown, etag?: string): Promise<T> => {
    const response = await fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf,
        'Idempotency-Key': crypto.randomUUID(),
        ...(etag ? { 'If-Match': etag } : {}),
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`D04 optical fixture failed (${response.status})`);
    return (await response.json()) as T;
  };
  const site = await post<{ siteId: string }>(`/api/v1/tenants/${tenantId}/sites`, {
    siteCode: `trace-${crypto.randomUUID().slice(0, 8)}`,
    name: 'Trace browser site',
  });
  const location = await post<{ locationId: string }>(
    `/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
    {
      locationCode: `rack-${crypto.randomUUID().slice(0, 8)}`,
      name: 'Trace browser rack',
      kind: 'RACK',
    },
  );
  const equipment = await post<{ equipmentId: string; rowVersion: number }>(
    `/api/v1/tenants/${tenantId}/equipment`,
    { typeKey: 'OLT', displayName: 'Trace browser OLT' },
  );
  await post(
    `/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
    { locationId: location.locationId },
    `"${equipment.rowVersion}"`,
  );
  const port = await post<{ portId: string; rowVersion: number }>(
    `/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
    {
      portKey: 'trace-optical-1',
      label: 'Trace optical port',
      portType: 'OPTICAL',
      connector: 'SC/APC',
      direction: 'BIDIRECTIONAL',
      fiberMode: 'SINGLE_MODE',
      wavelengthNm: 1550,
      reachM: 10000,
    },
  );
  const activePort = await post<{
    portId: string;
    rowVersion: number;
    lifecycle: string;
    portType: string;
    equipmentId: string;
  }>(
    `/api/v1/tenants/${tenantId}/ports/${port.portId}/lifecycle`,
    { status: 'ACTIVE' },
    `"${port.rowVersion}"`,
  );
  const equipmentResponse = await fetch(
    `/api/v1/tenants/${tenantId}/equipment/${activePort.equipmentId}`,
  );
  if (!equipmentResponse.ok) throw new Error('Could not verify the D04 equipment lifecycle');
  const currentEquipment = (await equipmentResponse.json()) as { lifecycle: string };
  return { ...activePort, equipmentLifecycle: currentEquipment.lifecycle };
}

async function createOpticalPort(
  page: Page,
  tenantId: string,
): Promise<{
  portId: string;
  rowVersion: number;
  lifecycle: string;
  portType: string;
  equipmentLifecycle: string;
}> {
  return page.evaluate(createOpticalPortInPage, { tenantId });
}

async function createSplitterPortsInPage({ tenantId }: { tenantId: string }): Promise<{
  equipmentId: string;
  equipmentVersion: number;
  input: { portId: string; rowVersion: number };
  output: { portId: string; rowVersion: number };
}> {
  const csrf = ((await (await fetch('/api/v1/session/csrf')).json()) as { token: string }).token;
  const post = async <T>(path: string, body: unknown, etag?: string): Promise<T> => {
    const response = await fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf,
        'Idempotency-Key': crypto.randomUUID(),
        ...(etag ? { 'If-Match': etag } : {}),
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`D04 splitter fixture failed (${response.status})`);
    return (await response.json()) as T;
  };
  const site = await post<{ siteId: string }>(`/api/v1/tenants/${tenantId}/sites`, {
    siteCode: `splitter-${crypto.randomUUID().slice(0, 8)}`,
    name: 'Browser splitter site',
  });
  const location = await post<{ locationId: string }>(
    `/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
    {
      locationCode: `splitter-rack-${crypto.randomUUID().slice(0, 8)}`,
      name: 'Browser splitter rack',
      kind: 'RACK',
    },
  );
  const equipment = await post<{ equipmentId: string; rowVersion: number }>(
    `/api/v1/tenants/${tenantId}/equipment`,
    { typeKey: 'SPLITTER', displayName: 'Browser 1:2 splitter' },
  );
  const installed = await post<{ rowVersion: number }>(
    `/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
    { locationId: location.locationId },
    `"${equipment.rowVersion}"`,
  );
  const createActivePort = async (portKey: string, label: string) => {
    const created = await post<{ portId: string; rowVersion: number }>(
      `/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
      {
        portKey,
        label,
        portType: 'OPTICAL',
        connector: 'SC/APC',
        direction: 'BIDIRECTIONAL',
        fiberMode: 'SINGLE_MODE',
        wavelengthNm: 1550,
        reachM: 10000,
      },
    );
    return post<{ portId: string; rowVersion: number }>(
      `/api/v1/tenants/${tenantId}/ports/${created.portId}/lifecycle`,
      { status: 'ACTIVE' },
      `"${created.rowVersion}"`,
    );
  };
  return {
    equipmentId: equipment.equipmentId,
    equipmentVersion: installed.rowVersion,
    input: await createActivePort('splitter-in', 'Browser splitter input'),
    output: await createActivePort('splitter-out-1', 'Browser splitter output 1'),
  };
}

async function createSplitterPorts(page: Page, tenantId: string) {
  return page.evaluate(createSplitterPortsInPage, { tenantId });
}

function runFiberctl(args: string[]): string {
  try {
    return execFileSync(
      process.execPath,
      [resolve(process.cwd(), '../api/dist/fiberctl.js'), ...args],
      {
        cwd: process.cwd(),
        env: process.env,
        encoding: 'utf8',
      },
    );
  } catch (cause) {
    const stderr =
      typeof cause === 'object' && cause !== null && 'stderr' in cause
        ? String((cause as { stderr: unknown }).stderr)
        : '';
    throw new Error(`fiberctl ${args[0] ?? 'command'} failed: ${stderr || 'no diagnostic output'}`);
  }
}

test.beforeAll(async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'fibermap-p00-browser-'));
  const token = await keycloakAdminToken();
  owner = await createTestUser(token, 'owner');
  viewer = await createTestUser(token, 'viewer');
});

test.afterAll(async () => {
  const token = await keycloakAdminToken();
  for (const user of [owner, viewer]) {
    if (user?.id) {
      await fetch(`${keycloak}/admin/realms/fibermap/users/${user.id}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${token}` },
      });
    }
  }
  if (temporaryDirectory) await rm(temporaryDirectory, { recursive: true, force: true });
});

test('operator-to-owner, workspace CRUD, viewer read-only, audit, accessibility and logout golden path', async ({
  page,
  browser,
}) => {
  await page.goto('/');
  const contract = (await page.evaluate(async () =>
    (await fetch('/api-json')).json(),
  )) as OpenApiDocumentForBrowserAssertion;
  const apiOrigin = new URL(required('TEST_API_URL')).origin;
  const finishOwnerSchemaChecks = captureP00JsonResponses(page, contract, apiOrigin);
  await signIn(page, owner, true);
  await checkAccessibility(page);

  const profile = (await page.evaluate(async () => (await fetch('/api/v1/me')).json())) as {
    principalId: string;
  };
  const bootstrapToken = randomBytes(32).toString('hex');
  const bootstrapFile = join(temporaryDirectory, 'platform-bootstrap.token');
  await writeFile(bootstrapFile, bootstrapToken, { mode: 0o600 });
  const bootstrapArgs = [
    'bootstrap-platform-operator',
    profile.principalId,
    '--secret-file',
    bootstrapFile,
  ];
  runFiberctl(bootstrapArgs);
  expect(existsSync(bootstrapFile)).toBe(false);
  await writeFile(bootstrapFile, bootstrapToken, { mode: 0o600 });
  expect(() => runFiberctl(bootstrapArgs)).toThrow();
  await rm(bootstrapFile, { force: true });
  runFiberctl([
    'platform-audit-reader-grant',
    process.env.FIM_PLATFORM_AUDIT_SCOPE_ID ?? '',
    profile.principalId,
    profile.principalId,
  ]);
  const checkpointKeys = generateKeyPairSync('ed25519');
  const privateKeyFile = join(temporaryDirectory, 'audit-private.pem');
  const publicKeyFile = join(temporaryDirectory, 'audit-public.pem');
  const checkpointFile = join(temporaryDirectory, 'platform-checkpoint.json');
  await writeFile(
    privateKeyFile,
    checkpointKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    {
      mode: 0o600,
    },
  );
  await writeFile(publicKeyFile, checkpointKeys.publicKey.export({ type: 'spki', format: 'pem' }), {
    mode: 0o600,
  });
  const checkpoint = JSON.parse(
    runFiberctl([
      'audit-checkpoint',
      'PLATFORM',
      process.env.FIM_PLATFORM_AUDIT_SCOPE_ID ?? '',
      '--private-key-file',
      privateKeyFile,
      '--key-id',
      'browser-golden-path',
    ]),
  ) as CheckpointEvidence;
  await writeFile(checkpointFile, JSON.stringify(checkpoint), { mode: 0o600 });
  const checkpointVerification = execFileSync(
    process.execPath,
    [
      resolve(process.cwd(), '../api/dist/fiberctl.js'),
      'verify-audit-checkpoint',
      '--checkpoint-file',
      checkpointFile,
      '--public-key-file',
      publicKeyFile,
    ],
    { cwd: process.cwd(), encoding: 'utf8' },
  );
  expect(JSON.parse(checkpointVerification)).toMatchObject({ verified: true });
  const tamperedCheckpointFile = join(temporaryDirectory, 'tampered-checkpoint.json');
  const checkpointBody = checkpoint;
  await writeFile(
    tamperedCheckpointFile,
    JSON.stringify({
      ...checkpointBody,
      signature: `${checkpointBody.signature.slice(0, -4)}AAAA`,
    }),
    { mode: 0o600 },
  );
  expect(() =>
    execFileSync(
      process.execPath,
      [
        resolve(process.cwd(), '../api/dist/fiberctl.js'),
        'verify-audit-checkpoint',
        '--checkpoint-file',
        tamperedCheckpointFile,
        '--public-key-file',
        publicKeyFile,
      ],
      { cwd: process.cwd(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    ),
  ).toThrow();

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Provision a tenant' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Platform status' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Platform audit' })).toBeVisible();
  await expect(page.getByText('platform.operator.bootstrapped')).toBeVisible();
  const platformVerification = (await page.evaluate(async () =>
    (await fetch('/api/v1/platform/audit/verify')).json(),
  )) as { verified: boolean };
  expect(platformVerification.verified).toBe(true);
  await checkAccessibility(page);

  const tenantSlug = `golden-${randomUUID().slice(0, 8)}`;
  await page.getByLabel('Tenant slug').fill(tenantSlug);
  await page.getByLabel('Tenant display name').fill('Browser Golden Tenant');
  await page.getByRole('button', { name: 'Create tenant for my account' }).click();
  await expect(page.getByRole('heading', { name: 'Organizations' })).toBeVisible();
  const tenantId = new URL(page.url()).searchParams.get('tenant');
  expect(tenantId).toBeTruthy();
  await checkAccessibility(page);

  await page.getByLabel('New organization').fill('Browser Golden Organization');
  await page.getByRole('button', { name: 'Create organization' }).click();
  await expect(page.getByLabel('OrganizationSelect')).toHaveValue(/.+/);
  await expect(page.getByLabel('Organization name')).toHaveValue('Browser Golden Organization');
  await page.getByLabel('Organization name').fill('Browser Golden Organization Updated');
  await page.getByRole('button', { name: 'Save organization' }).click();
  await expect(page.getByText('Organization updated and audit recorded.')).toBeVisible();
  await page
    .locator('.card')
    .filter({ has: page.getByRole('heading', { name: 'Create workspace' }) })
    .getByLabel('Name', { exact: true })
    .fill('Browser Golden Workspace');
  await page.getByLabel('Description (optional)').fill('Golden path initial description');
  await page.getByRole('button', { name: 'Create workspace' }).click();
  await expect(page.getByText('Workspace created and audit recorded.')).toBeVisible();
  await page.reload();
  const workspaceCard = page.locator('.workspace-list li').first();
  await expect(workspaceCard.getByLabel('Workspace name')).toHaveValue('Browser Golden Workspace');
  await workspaceCard.getByLabel('Workspace name').fill('Browser Golden Workspace Updated');
  await workspaceCard.locator('textarea[name="description"]').fill('Golden path updated');
  await workspaceCard.getByRole('button', { name: 'Save workspace' }).click();
  await expect(page.getByText('Workspace updated and audited.')).toBeVisible();

  if (process.env.TEST_PHASE === 'p02') {
    const cableCode = `browser-fiber-${randomUUID().slice(0, 8)}`;
    await page.getByLabel('Cable code', { exact: true }).fill(cableCode);
    await page.getByLabel('Name', { exact: true }).last().fill('Browser feeder cable');
    await page.getByLabel('Tube number').fill('T01');
    await page.getByLabel('Initial strands in tube').fill('2');
    await page
      .getByLabel('Optional WGS84 GeoJSON MultiLineString route')
      .fill('{"type":"MultiLineString","coordinates":[[[-122.33,47.61],[-122.32,47.62]]]}');
    await page.getByRole('button', { name: 'Create cable and inventory' }).click();
    await expect(
      page.getByText('Cable and requested strand inventory recorded and audited.'),
    ).toBeVisible();
    const cableRow = page.locator('.fiber-cable-row').filter({ hasText: cableCode });
    await expect(cableRow).toBeVisible();
    await cableRow.getByRole('button', { name: 'Inspect inventory' }).click();
    await expect(page.getByRole('heading', { name: 'Browser feeder cable' })).toBeVisible();
    const visibleStrands = await page.evaluate(
      async ({ tenantId, cableCode }) => {
        const cableResponse = await fetch(
          `/api/v1/tenants/${tenantId}/fiber/cables?q=${encodeURIComponent(cableCode)}`,
        );
        const cables = (await cableResponse.json()) as {
          items?: Array<{ cableId: string; cableCode: string }>;
        };
        const cable = cables.items?.find((item) => item.cableCode === cableCode);
        if (!cable) return { status: cableResponse.status, items: [] };
        const strandResponse = await fetch(
          `/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/strands?limit=200`,
        );
        const strands = (await strandResponse.json()) as {
          items?: Array<{ ends: Array<{ strandEndId: string }> }>;
        };
        return { status: strandResponse.status, items: strands.items ?? [] };
      },
      { tenantId: tenantId ?? '', cableCode },
    );
    expect(visibleStrands.status).toBe(200);
    expect(visibleStrands.items).toHaveLength(2);
    const strandEndId = visibleStrands.items[0]?.ends[0]?.strandEndId;
    if (!strandEndId || !tenantId) throw new Error('Browser inventory omitted its strand end');
    const opticalPort = await createOpticalPort(page, tenantId);
    expect(opticalPort).toMatchObject({
      lifecycle: 'ACTIVE',
      portType: 'OPTICAL',
      equipmentLifecycle: 'INSTALLED',
    });
    const fiberDetails = page.locator('.fiber-detail');
    await fiberDetails.getByLabel('D04 optical port UUID').fill(opticalPort.portId);
    const terminationApiResponse = page.waitForResponse(
      (response) =>
        response.request().method() === 'POST' &&
        response.url().includes(`/tenants/${tenantId}/fiber/connections`),
    );
    await fiberDetails.getByRole('button', { name: 'Record termination' }).click();
    const terminationResponse = await terminationApiResponse;
    if (!terminationResponse.ok()) {
      throw new Error(
        `Browser termination request failed (${terminationResponse.status()}): ${await terminationResponse.text()}`,
      );
    }
    await expect(
      page.getByText('Physical termination recorded; port occupancy updated.'),
    ).toBeVisible();
    const fiberTools = page.locator('.fiber-trace');
    await fiberTools.getByLabel('D04 optical port UUID').fill(opticalPort.portId);
    await fiberTools.getByRole('button', { name: 'Inspect occupancy' }).click();
    await expect(page.getByText(/1 physical connection\(s\)/)).toBeVisible();
    await fiberTools.getByLabel('Start endpoint UUID').fill(strandEndId);
    await fiberTools.getByLabel('Destination endpoint UUID').fill(opticalPort.portId);
    await fiberTools.getByRole('button', { name: 'Trace route' }).click();
    await expect(fiberTools.locator('.fiber-trace-result').getByText('COMPLETE')).toBeVisible();
    await checkAccessibility(page);

    const splitter = await createSplitterPorts(page, tenantId);
    const mapping = page.locator('.fiber-connectivity-workflows');
    await mapping.getByLabel('Mapping code').fill(`browser-map-${randomUUID().slice(0, 8)}`);
    await mapping.getByLabel('D04 splitter equipment UUID').fill(splitter.equipmentId);
    await mapping.getByLabel('D04 equipment version').fill(String(splitter.equipmentVersion));
    await mapping.getByLabel('Input port UUID').fill(splitter.input.portId);
    await mapping.getByLabel('Input port version').fill(String(splitter.input.rowVersion));
    await mapping
      .getByLabel('Output ports JSON (portId, portVersion, position)')
      .fill(
        JSON.stringify([
          { portId: splitter.output.portId, portVersion: splitter.output.rowVersion, position: 1 },
        ]),
      );
    await mapping.getByRole('button', { name: 'Publish splitter mapping' }).click();
    await expect(page.getByText('Splitter mapping version created and audited.')).toBeVisible();
    await checkAccessibility(page);
    await fiberTools.getByLabel('D04 optical port UUID').fill(splitter.output.portId);
    await fiberTools.getByRole('button', { name: 'Inspect occupancy' }).click();
    await expect(page.getByText(/1 splitter assignment\(s\)/)).toBeVisible();
    await fiberTools.getByLabel('Start endpoint type').selectOption('D04_PORT');
    await fiberTools.getByLabel('Start endpoint UUID').fill(splitter.input.portId);
    await fiberTools.getByLabel('Destination endpoint UUID').fill(splitter.output.portId);
    await fiberTools.getByRole('button', { name: 'Trace route' }).click();
    const splitterTrace = fiberTools.locator('.fiber-trace-result').last();
    await expect(
      splitterTrace.getByText('COMPLETE'),
      `Splitter trace result: ${await splitterTrace.textContent()}`,
    ).toBeVisible();
    await expect(splitterTrace).toContainText('splitter');
    await checkAccessibility(page);

    const relationshipForm = page
      .locator('.fiber-trace-form')
      .filter({ hasText: 'Create patch or splice joint' });
    await relationshipForm.getByLabel('Relationship type').selectOption('PATCH');
    const firstStrandEndB = visibleStrands.items[0]?.ends[1]?.strandEndId;
    const secondStrandEndB = visibleStrands.items[1]?.ends[1]?.strandEndId;
    if (!firstStrandEndB || !secondStrandEndB)
      throw new Error('Browser inventory omitted patch endpoints for lifecycle preview');
    await relationshipForm.getByLabel('First strand end').selectOption(firstStrandEndB);
    await relationshipForm.getByLabel('Second strand end').selectOption(secondStrandEndB);
    await relationshipForm.getByLabel('Patch identifier (optional)').fill('reviewed-impact-patch');
    await relationshipForm.getByRole('button', { name: 'Create patch' }).click();
    await expect(page.getByText('Patch claim recorded and audited.')).toBeVisible();
    const replacementPrompts = ['03', 'Reviewed browser lifecycle impact'];
    page.on('dialog', async (dialog) => {
      await dialog.accept(replacementPrompts.shift() ?? 'Reviewed browser lifecycle impact');
    });
    const strandOneRow = page
      .getByRole('table', { name: 'Stable strand identifiers and endpoints' })
      .locator('tbody tr')
      .filter({ hasText: '01' })
      .first();
    await strandOneRow.getByRole('button', { name: 'Replace strand' }).click();
    const impactReview = page.locator('.fiber-impact-review');
    await expect(impactReview).toBeVisible();
    await expect(impactReview).toContainText('termination');
    await expect(impactReview).toContainText('patch');
    await expect(impactReview.getByRole('button', { name: /I reviewed this page/ })).toBeVisible();
    await impactReview.getByRole('button', { name: /I reviewed this page/ }).click();
    const completeImpactConfirmation = impactReview.getByRole('checkbox', {
      name: 'I reviewed all pages and confirm this complete impact set.',
    });
    await expect(completeImpactConfirmation).toBeVisible();
    await completeImpactConfirmation.check();
    await impactReview.getByRole('button', { name: 'Confirm complete impact' }).click();
    await expect(
      impactReview.getByRole('button', { name: /Execute replace strand/ }),
    ).toBeVisible();
    await impactReview.getByRole('button', { name: /Execute replace strand/ }).click();
    await expect(
      page.getByText(
        'Replacement strand received a new identity; predecessor ends remain historical.',
      ),
    ).toBeVisible();
    await checkAccessibility(page);
    await page.setViewportSize({ width: 375, height: 812 });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(0);
    await page.setViewportSize({ width: 1280, height: 900 });
    await expect(
      page.getByRole('table', { name: 'Stable strand identifiers and endpoints' }),
    ).toContainText('01');
    await expect(
      page.getByRole('table', { name: 'Stable strand identifiers and endpoints' }),
    ).toContainText('B:');
    await checkAccessibility(page);
  }

  if (process.env.TEST_PHASE === 'p01') {
    await page.getByLabel('Place name').fill('Browser M2 Place');
    await page.getByRole('button', { name: 'Create place' }).click();
    await expect(page.getByText('Place created and audited.')).toBeVisible();
    await page.getByLabel('Site code').fill(`browser-${randomUUID().slice(0, 8)}`);
    await page.getByLabel('Site name').fill('Browser M2 Site');
    await page.getByLabel('Address place').selectOption({ label: 'Browser M2 Place' });
    await page.getByRole('button', { name: 'Create site' }).click();
    await expect(page.getByText('Site created and audited.')).toBeVisible();
    await expect(page.getByLabel('Site hierarchy')).toHaveValue(/.+/);
    await page.getByLabel('Location code').fill('browser-building');
    await page.getByLabel('Location name').fill('Browser Building');
    await page.getByRole('button', { name: 'Add location' }).click();
    await expect(page.getByText('Location created and audited.')).toBeVisible();
    await page.getByLabel('Asset code').fill('browser-duct');
    await page.getByLabel('Support asset name').fill('Browser Duct');
    await page
      .getByLabel('Geometry (optional GeoJSON)')
      .fill('{"type":"LineString","coordinates":[[-122.33,47.61],[-122.32,47.62]]}');
    await page.getByRole('button', { name: 'Register support asset' }).click();
    await expect(page.getByText('Support asset created and audited.')).toBeVisible();
    await expect(
      page.locator('.location-tree li').filter({ hasText: 'Browser Building' }),
    ).toBeVisible();
    await expect(
      page.locator('.workspace-list li').filter({ hasText: 'Browser Duct' }),
    ).toBeVisible();
    await page.getByLabel('Equipment type').selectOption('OLT');
    await page.getByLabel('Display name', { exact: true }).fill('Browser M3 OLT');
    await page.getByRole('button', { name: 'Register equipment' }).click();
    await expect(page.getByText('Equipment registered and audited.')).toBeVisible();
    await page.getByLabel('Equipment record').selectOption({ label: 'Browser M3 OLT · proposed' });
    await page.getByLabel('Installation site').selectOption({ label: 'Browser M2 Site' });
    await page
      .getByLabel('Install or move to location')
      .selectOption({ label: 'Browser Building (browser-building)' });
    await page.getByRole('button', { name: 'Record installation / move' }).click();
    await expect(page.getByText('Equipment installation recorded and audited.')).toBeVisible();
    await page.getByLabel('Port key').fill('pon-1');
    await page.getByLabel('Port label').fill('PON 1');
    await page.getByRole('button', { name: 'Create port' }).click();
    await expect(page.getByText('Physical port created and audited.')).toBeVisible();
    await checkAccessibility(page);
    await page.setViewportSize({ width: 375, height: 812 });
    await expect(page.getByRole('heading', { name: 'Equipment and ports' })).toBeVisible();
    const mobileWidth = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(mobileWidth).toBeLessThanOrEqual(0);
    await page.setViewportSize({ width: 1280, height: 900 });
  }

  let viewerPrincipalId = '';
  const viewerSetupContext: BrowserContext = await browser.newContext();
  const viewerSetupPage = await viewerSetupContext.newPage();
  try {
    await signIn(viewerSetupPage, viewer);
    viewerPrincipalId = (
      (await viewerSetupPage.evaluate(async () => (await fetch('/api/v1/me')).json())) as {
        principalId: string;
      }
    ).principalId;
  } finally {
    await viewerSetupContext.close();
  }

  const recoveryRoleResult = await page.evaluate(async (targetPrincipalId) => {
    const csrf = (await fetch('/api/v1/session/csrf').then((response) => response.json())) as {
      token: string;
    };
    const response = await fetch('/api/v1/platform/outbox-recovery-roles', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-csrf-token': csrf.token,
        origin: window.location.origin,
      },
      body: JSON.stringify({
        targetPrincipalId,
        roleKey: 'platform_outbox_recovery_requester',
        grant: true,
      }),
    });
    return { status: response.status, body: await response.json() };
  }, viewerPrincipalId);
  expect(recoveryRoleResult).toMatchObject({ status: 200, body: { changed: true } });
  const revokedRecoveryRole = await page.evaluate(async (targetPrincipalId) => {
    const csrf = (await fetch('/api/v1/session/csrf').then((response) => response.json())) as {
      token: string;
    };
    const response = await fetch('/api/v1/platform/outbox-recovery-roles', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-csrf-token': csrf.token,
        origin: window.location.origin,
      },
      body: JSON.stringify({
        targetPrincipalId,
        roleKey: 'platform_outbox_recovery_requester',
        grant: false,
      }),
    });
    return { status: response.status, body: await response.json() };
  }, viewerPrincipalId);
  expect(revokedRecoveryRole).toMatchObject({ status: 200, body: { changed: true } });

  await page.getByLabel('Existing principal UUID').fill(viewerPrincipalId);
  await page.getByRole('button', { name: 'Add existing member' }).click();
  await expect(page.getByText('Membership created and audited.')).toBeVisible();

  const viewerContext: BrowserContext = await browser.newContext();
  const viewerPage = await viewerContext.newPage();
  const finishViewerSchemaChecks = captureP00JsonResponses(viewerPage, contract, apiOrigin);
  try {
    await signIn(viewerPage, viewer);
    await viewerPage.goto(`/?tenant=${tenantId}`);
    await expect(viewerPage.getByRole('heading', { name: 'Workspaces' })).toBeVisible();
    await expect(
      viewerPage.getByText('Browser Golden Workspace Updated', { exact: true }),
    ).toBeVisible();
    await expect(viewerPage.getByRole('heading', { name: 'Create workspace' })).toHaveCount(0);
    await checkAccessibility(viewerPage);
    await finishViewerSchemaChecks();
  } finally {
    await viewerContext.close();
  }

  const ownerMembership = page.locator('.member-card').filter({ hasText: profile.principalId });
  await ownerMembership.getByLabel('Audit reader').check();
  await ownerMembership.getByRole('button', { name: 'Save roles' }).click();
  await expect(page.getByText('Membership roles updated and audited.')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Tenant audit' })).toBeVisible();
  await expect(page.getByText('workspace.updated').first()).toBeVisible();
  await checkAccessibility(page);

  runFiberctl([
    'platform-audit-reader-revoke',
    process.env.FIM_PLATFORM_AUDIT_SCOPE_ID ?? '',
    profile.principalId,
    profile.principalId,
  ]);
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Platform audit' })).toHaveCount(0);
  const deniedPlatformAudit = await page.evaluate(
    async () => (await fetch('/api/v1/platform/audit/events')).status,
  );
  expect(deniedPlatformAudit).toBe(404);

  const csrf = (await page.evaluate(async () => (await fetch('/api/v1/session/csrf')).json())) as {
    token: string;
  };
  await page.evaluate(async (token) => {
    await fetch('/auth/logout', {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrfToken: token }),
    }).catch(() => undefined);
  }, csrf.token);
  const afterLogout = await page.evaluate(async () => (await fetch('/api/v1/me')).status);
  expect(afterLogout).toBe(401);
  await finishOwnerSchemaChecks();
});

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required for browser golden-path tests`);
  return value;
}
