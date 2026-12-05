import { execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AccessService } from '../../src/domains/access/access.service.js';
import { IdentityService } from '../../src/domains/identity/identity.service.js';
import { DatabaseService } from '../../src/infrastructure/database.service.js';
import { SessionService } from '../../src/infrastructure/session.service.js';
import {
  assertConformsToOpenApiSchema,
  type OpenApiDocumentForAssertion,
  resolveOpenApiRequestSchema,
  resolveOpenApiResponseSchema,
  resolveOpenApiSchema,
} from '../openapi-schema-assertion.js';

const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const apiUrl = process.env.FIM_DATABASE_URL;
const workerUrl = process.env.FIM_WORKER_DATABASE_URL;
const allowBootstrapTest = process.env.TEST_ALLOW_PLATFORM_BOOTSTRAP === 'true';
const phase02 = process.env.TEST_PHASE === 'p02';
const migrationPool = migrationUrl
  ? new Pool({ connectionString: migrationUrl, max: 1 })
  : undefined;
const inspectPool = migrationUrl ? new Pool({ connectionString: migrationUrl, max: 1 }) : undefined;
const workerPool = workerUrl ? new Pool({ connectionString: workerUrl, max: 1 }) : undefined;
const api = process.env.TEST_API_URL ?? 'http://localhost:3000';
const origin = new URL(process.env.APP_BASE_URL ?? 'http://localhost:3000').origin;
const database = new DatabaseService();
const identity = new IdentityService(database);
const sessions = new SessionService(database, identity);
const access = new AccessService(database, identity);
const tenantId = randomUUID();
const unmemberTenantId = randomUUID();
const principalId = randomUUID();
const secondPrincipalId = randomUUID();
const cursorPrincipalId = randomUUID();
const httpMemberPrincipalId = randomUUID();
const adminPrincipalId = randomUUID();
const roleTestPrincipalId = randomUUID();
const concurrencyTenantId = randomUUID();
const requestId = randomUUID();
const bootstrapScopeId = allowBootstrapTest
  ? (process.env.FIM_PLATFORM_AUDIT_SCOPE_ID ?? randomUUID())
  : randomUUID();
const orgKey = `org-${randomUUID()}`;
const workspaceKey = `workspace-${randomUUID()}`;
let auditAppendRevoked = false;
let outboxEnqueueRevoked = false;
let sessionId = '';
let csrfToken = '';
let provisionedTenantId = '';
let ownerMembershipId = '';

function requiredInspectPool(): Pool {
  if (!inspectPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
  return inspectPool;
}

function requiredWorkerPool(): Pool {
  if (!workerPool) throw new Error('FIM_WORKER_DATABASE_URL is required');
  return workerPool;
}

async function setTenant(
  client: { query: (sql: string, args?: unknown[]) => Promise<unknown> },
  id: string,
) {
  await client.query("SELECT set_config('app.tenant_id', $1, true)", [id]);
}

async function executeAsRole(role: 'fm_d11_append_owner' | 'fm_infra_api_owner', sql: string) {
  if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
  const client = await migrationPool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${role}`);
    await client.query(sql);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

describe('D02 organizations/workspaces, D11 audit, and transactional outbox', () => {
  beforeAll(async () => {
    if (!migrationPool || !apiUrl) {
      throw new Error('FIM_MIGRATION_DATABASE_URL and FIM_DATABASE_URL are required');
    }
    if (allowBootstrapTest && process.env.TEST_ISOLATED_DB !== 'true') {
      throw new Error(
        'Platform bootstrap integration requires a disposable TEST_ISOLATED_DB=true database',
      );
    }
    const client = await migrationPool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'Access Fixture')`,
        [principalId, principalId],
      );
      await client.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'Second Access Fixture')`,
        [secondPrincipalId, secondPrincipalId],
      );
      await client.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'Cursor Access Fixture')`,
        [cursorPrincipalId, cursorPrincipalId],
      );
      await client.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'HTTP Membership Fixture')`,
        [httpMemberPrincipalId, httpMemberPrincipalId],
      );
      await client.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'Tenant Admin Fixture')`,
        [adminPrincipalId, adminPrincipalId],
      );
      await client.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'Role Matrix Fixture')`,
        [roleTestPrincipalId, roleTestPrincipalId],
      );
      await setTenant(client, tenantId);
      await client.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name)
         VALUES ($1, 'access-it', $2, 'Access Integration')`,
        [tenantId, `access-${tenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES ($1)', [
        tenantId,
      ]);
      await client.query(
        `INSERT INTO access.membership(tenant_id, principal_id)
         VALUES ($1, $2)`,
        [tenantId, principalId],
      );
      const membership = await client.query<{ id: string }>(
        'SELECT id FROM access.membership WHERE tenant_id = $1 AND principal_id = $2',
        [tenantId, principalId],
      );
      await client.query(
        `INSERT INTO access.membership_role(tenant_id, membership_id, role_key, granted_by_ref)
         VALUES ($1, $2, 'tenant_owner', $3)`,
        [tenantId, membership.rows[0].id, principalId],
      );
      ownerMembershipId = membership.rows[0].id;
      const adminMembership = await client.query<{ id: string }>(
        `INSERT INTO access.membership(tenant_id, principal_id)
         VALUES ($1, $2) RETURNING id`,
        [tenantId, adminPrincipalId],
      );
      await client.query(
        `INSERT INTO access.membership_role(tenant_id, membership_id, role_key, granted_by_ref)
         VALUES ($1, $2, 'tenant_admin', $3)`,
        [tenantId, adminMembership.rows[0].id, principalId],
      );
      await setTenant(client, unmemberTenantId);
      await client.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name)
         VALUES ($1, 'not-member', $2, 'Not Member')`,
        [unmemberTenantId, `not-member-${unmemberTenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES ($1)', [
        unmemberTenantId,
      ]);
      await setTenant(client, concurrencyTenantId);
      await client.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name)
         VALUES ($1, 'concurrency-it', $2, 'Concurrency Integration')`,
        [concurrencyTenantId, `concurrency-${concurrencyTenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES ($1)', [
        concurrencyTenantId,
      ]);
      for (const id of [principalId, secondPrincipalId]) {
        const owner = await client.query<{ id: string }>(
          `INSERT INTO access.membership(tenant_id, principal_id) VALUES ($1, $2) RETURNING id`,
          [concurrencyTenantId, id],
        );
        await client.query(
          `INSERT INTO access.membership_role(tenant_id, membership_id, role_key, granted_by_ref)
           VALUES ($1, $2, 'tenant_owner', $3)`,
          [concurrencyTenantId, owner.rows[0].id, principalId],
        );
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
    const session = await sessions.create(principalId);
    sessionId = session.sessionId;
    csrfToken = session.csrfToken;
  }, 30000);

  afterAll(async () => {
    if (sessionId) await sessions.revoke(sessionId);
    if (allowBootstrapTest) {
      await migrationPool?.end();
      await inspectPool?.end();
      await workerPool?.end();
      return;
    }
    if (migrationPool) {
      if (auditAppendRevoked) {
        await executeAsRole(
          'fm_d11_append_owner',
          `GRANT EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
           TO fm_d02_runtime`,
        );
      }
      if (outboxEnqueueRevoked) {
        await executeAsRole(
          'fm_infra_api_owner',
          `GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
           TO fm_d02_runtime`,
        );
      }
      const client = await migrationPool.connect();
      try {
        await client.query('BEGIN');
        for (const id of [
          tenantId,
          unmemberTenantId,
          concurrencyTenantId,
          provisionedTenantId,
        ].filter(Boolean)) {
          await setTenant(client, id);
          await client.query('DELETE FROM access.workspace WHERE tenant_id = $1', [id]);
          await client.query('DELETE FROM access.organization WHERE tenant_id = $1', [id]);
          await client.query('DELETE FROM access.tenant_provisioning_record WHERE tenant_id = $1', [
            id,
          ]);
          await client.query('DELETE FROM access.membership_role WHERE tenant_id = $1', [id]);
          await client.query('DELETE FROM access.membership WHERE tenant_id = $1', [id]);
          await client.query('DELETE FROM access.tenant_access_guard WHERE tenant_id = $1', [id]);
          await client.query('DELETE FROM access.tenant WHERE id = $1', [id]);
        }
        await client.query('DELETE FROM access.access_grant WHERE scope_id = $1', [
          bootstrapScopeId,
        ]);
        await client.query('DELETE FROM identity.principal WHERE id = $1', [principalId]);
        await client.query('DELETE FROM identity.principal WHERE id = $1', [secondPrincipalId]);
        await client.query('DELETE FROM identity.principal WHERE id = $1', [cursorPrincipalId]);
        await client.query('DELETE FROM identity.principal WHERE id = $1', [httpMemberPrincipalId]);
        await client.query('DELETE FROM identity.principal WHERE id = $1', [adminPrincipalId]);
        await client.query('DELETE FROM identity.principal WHERE id = $1', [roleTestPrincipalId]);
        await client.query('COMMIT');
        await client.query(
          `DELETE FROM infra.consumer_inbox WHERE event_id IN
             (SELECT event_id FROM infra.outbox_event WHERE scope_id=ANY($1::uuid[]))`,
          [[tenantId, unmemberTenantId, concurrencyTenantId, provisionedTenantId].filter(Boolean)],
        );
        await client.query('DELETE FROM infra.outbox_event WHERE scope_id = ANY($1::uuid[])', [
          [tenantId, unmemberTenantId, concurrencyTenantId, provisionedTenantId].filter(Boolean),
        ]);
        await client.query(
          'DELETE FROM infra.idempotency_record WHERE scope_id = ANY($1::uuid[])',
          [
            [
              tenantId,
              unmemberTenantId,
              concurrencyTenantId,
              provisionedTenantId,
              bootstrapScopeId,
            ].filter(Boolean),
          ],
        );
        await client.query('DELETE FROM audit.audit_event WHERE scope_id = ANY($1::uuid[])', [
          [tenantId, unmemberTenantId, concurrencyTenantId],
        ]);
        await client.query('DELETE FROM audit.chain_head WHERE scope_id = ANY($1::uuid[])', [
          [
            tenantId,
            unmemberTenantId,
            concurrencyTenantId,
            provisionedTenantId,
            bootstrapScopeId,
          ].filter(Boolean),
        ]);
        await client.query('DELETE FROM access.bootstrap_token WHERE platform_scope_id = $1', [
          bootstrapScopeId,
        ]);
        await client.query('DELETE FROM audit.audit_event WHERE scope_id = $1', [bootstrapScopeId]);
        await client.query(
          `DELETE FROM infra.consumer_inbox WHERE event_id IN
             (SELECT event_id FROM infra.outbox_event WHERE scope_id=$1)`,
          [bootstrapScopeId],
        );
        await client.query('DELETE FROM infra.outbox_event WHERE scope_id = $1', [
          bootstrapScopeId,
        ]);
      } finally {
        client.release();
      }
    }
    await migrationPool?.end();
    await inspectPool?.end();
    await workerPool?.end();
  }, 30000);

  it('lists only the authenticated principal memberships across tenants', async () => {
    const tenants = await access.listMyTenants(principalId);
    expect(tenants.map((tenant) => tenant.tenant_id)).toEqual(
      expect.arrayContaining([tenantId, concurrencyTenantId]),
    );
    expect(tenants).toHaveLength(2);
    expect(tenants.find((tenant) => tenant.tenant_id === tenantId)).toMatchObject({
      role_keys: ['tenant_owner'],
    });
    expect(tenants.find((tenant) => tenant.tenant_id === concurrencyTenantId)).toMatchObject({
      role_keys: ['tenant_owner'],
    });
  });

  it.skipIf(!allowBootstrapTest)(
    'bootstraps a platform operator once and provisions a tenant with its initial owner',
    async () => {
      const token = randomBytes(32).toString('hex');
      const secretDirectory = await mkdtemp(join(tmpdir(), 'fibermap-platform-bootstrap-'));
      const secretFile = join(secretDirectory, 'platform-bootstrap.token');
      const command = [
        resolve(process.cwd(), 'dist/fiberctl.js'),
        'bootstrap-platform-operator',
        principalId,
        '--secret-file',
        secretFile,
      ];
      const platformScopeId = bootstrapScopeId;
      const childEnvironment = { ...process.env, FIM_PLATFORM_AUDIT_SCOPE_ID: platformScopeId };
      try {
        await writeFile(secretFile, token, { mode: 0o600 });
        const stdout = execFileSync(process.execPath, command, {
          cwd: process.cwd(),
          env: childEnvironment,
          encoding: 'utf8',
        });
        expect(JSON.parse(stdout)).toMatchObject({ state: 'bootstrapped', principalId });
        expect(existsSync(secretFile)).toBe(false);

        await writeFile(secretFile, token, { mode: 0o600 });
        expect(() =>
          execFileSync(process.execPath, command, {
            cwd: process.cwd(),
            env: childEnvironment,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
          }),
        ).toThrow();
        await rm(secretFile, { force: true });

        const idempotencyKey = `tenant-${randomUUID()}`;
        const slug = `tenant-${randomUUID().slice(0, 8)}`;
        const headers = {
          cookie: `__Host-fm_session=${sessionId}`,
          origin,
          'x-csrf-token': csrfToken,
          'idempotency-key': idempotencyKey,
          'content-type': 'application/json',
        };
        const input = {
          slug,
          displayName: 'Operator provisioned tenant',
          initialOwnerPrincipalId: principalId,
        };
        const created = await fetch(`${api}/api/v1/tenants`, {
          method: 'POST',
          headers,
          body: JSON.stringify(input),
        });
        expect(created.status).toBe(201);
        const createdBody = (await created.json()) as {
          tenantId: string;
          initialOwnerMembershipId: string;
        };
        provisionedTenantId = createdBody.tenantId;
        expect(createdBody.initialOwnerMembershipId).toMatch(/^[0-9a-f-]{36}$/i);
        expect(created.headers.get('etag')).toBe('"1"');

        const replay = await fetch(`${api}/api/v1/tenants`, {
          method: 'POST',
          headers,
          body: JSON.stringify(input),
        });
        expect(replay.status).toBe(201);
        expect(((await replay.json()) as { tenantId: string }).tenantId).toBe(provisionedTenantId);
        const conflict = await fetch(`${api}/api/v1/tenants`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ ...input, displayName: 'Different request body' }),
        });
        expect(conflict.status).toBe(409);

        const profile = await fetch(`${api}/api/v1/me`, {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        });
        const profileBody = (await profile.json()) as {
          platformRoleKeys: string[];
          tenants: Array<{ tenantId: string; roleKeys: string[] }>;
        };
        expect(profileBody.platformRoleKeys).toContain('platform_operator');
        expect(profileBody.tenants).toContainEqual({
          tenantId: provisionedTenantId,
          slug,
          displayName: input.displayName,
          roleKeys: ['tenant_owner'],
        });
        const status = await fetch(`${api}/api/v1/platform/status`, {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        });
        expect(status.status).toBe(200);
        expect(await status.json()).toMatchObject({
          api: 'ready',
          database: 'ready',
          worker: 'ready',
          activeWorkerCount: 1,
          outbox: expect.objectContaining({ deadLetterCount: 0 }),
        });

        const readerGrant = execFileSync(
          process.execPath,
          [
            resolve(process.cwd(), 'dist/fiberctl.js'),
            'platform-audit-reader-grant',
            platformScopeId,
            principalId,
            principalId,
          ],
          { cwd: process.cwd(), env: childEnvironment, encoding: 'utf8' },
        );
        expect(JSON.parse(readerGrant)).toMatchObject({ state: 'granted', principalId });
        const platformEvents = await fetch(`${api}/api/v1/platform/audit/events?limit=100`, {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        });
        expect(platformEvents.status).toBe(200);
        const platformEventTypes = (
          (await platformEvents.json()) as { items: Array<{ eventType: string }> }
        ).items.map((event) => event.eventType);
        expect(platformEventTypes).toEqual(
          expect.arrayContaining([
            'platform.audit_scope.initialized',
            'platform.operator.bootstrapped',
            'platform.tenant.provisioned',
            'platform.audit_reader.granted',
          ]),
        );
        const platformVerify = await fetch(`${api}/api/v1/platform/audit/verify`, {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        });
        expect(await platformVerify.json()).toMatchObject({ verified: true });

        const { privateKey, publicKey } = generateKeyPairSync('ed25519');
        const privateKeyFile = join(secretDirectory, 'audit-ed25519-private.pem');
        const publicKeyFile = join(secretDirectory, 'audit-ed25519-public.pem');
        const checkpointFile = join(secretDirectory, 'checkpoint.json');
        await writeFile(privateKeyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), {
          mode: 0o600,
        });
        await writeFile(publicKeyFile, publicKey.export({ type: 'spki', format: 'pem' }), {
          mode: 0o600,
        });
        const checkpointOutput = execFileSync(
          process.execPath,
          [
            resolve(process.cwd(), 'dist/fiberctl.js'),
            'audit-checkpoint',
            'PLATFORM',
            platformScopeId,
            '--private-key-file',
            privateKeyFile,
            '--key-id',
            `integration-${randomUUID()}`,
          ],
          { cwd: process.cwd(), env: childEnvironment, encoding: 'utf8' },
        );
        const checkpoint = JSON.parse(checkpointOutput) as {
          checkpointId: string;
          signature: string;
          scopeId: string;
        };
        expect(checkpoint.scopeId).toBe(platformScopeId);
        await writeFile(checkpointFile, JSON.stringify(checkpoint), { mode: 0o600 });
        const verifiedCheckpoint = execFileSync(
          process.execPath,
          [
            resolve(process.cwd(), 'dist/fiberctl.js'),
            'verify-audit-checkpoint',
            '--checkpoint-file',
            checkpointFile,
            '--public-key-file',
            publicKeyFile,
          ],
          { cwd: process.cwd(), encoding: 'utf8' },
        );
        expect(JSON.parse(verifiedCheckpoint)).toMatchObject({ verified: true });
        const listedCheckpoints = await fetch(`${api}/api/v1/platform/audit/checkpoints`, {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        });
        expect(listedCheckpoints.status).toBe(200);
        expect(
          ((await listedCheckpoints.json()) as Array<{ checkpointId: string }>).map(
            (item) => item.checkpointId,
          ),
        ).toContain(checkpoint.checkpointId);
        await writeFile(
          checkpointFile,
          JSON.stringify({ ...checkpoint, signature: `${checkpoint.signature.slice(0, -4)}AAAA` }),
          { mode: 0o600 },
        );
        expect(() =>
          execFileSync(
            process.execPath,
            [
              resolve(process.cwd(), 'dist/fiberctl.js'),
              'verify-audit-checkpoint',
              '--checkpoint-file',
              checkpointFile,
              '--public-key-file',
              publicKeyFile,
            ],
            { cwd: process.cwd(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
          ),
        ).toThrow();

        const tenantCheckpoint = execFileSync(
          process.execPath,
          [
            resolve(process.cwd(), 'dist/fiberctl.js'),
            'audit-checkpoint',
            'TENANT',
            provisionedTenantId,
            '--private-key-file',
            privateKeyFile,
            '--key-id',
            'tenant-integration',
          ],
          { cwd: process.cwd(), env: childEnvironment, encoding: 'utf8' },
        );
        expect(JSON.parse(tenantCheckpoint)).toMatchObject({ scopeKind: 'TENANT' });

        const revoked = execFileSync(
          process.execPath,
          [
            resolve(process.cwd(), 'dist/fiberctl.js'),
            'platform-audit-reader-revoke',
            platformScopeId,
            principalId,
            principalId,
          ],
          { cwd: process.cwd(), env: childEnvironment, encoding: 'utf8' },
        );
        expect(JSON.parse(revoked)).toMatchObject({ state: 'revoked', principalId });
        const deniedAfterRevoke = await fetch(`${api}/api/v1/platform/audit/events`, {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        });
        expect(deniedAfterRevoke.status).toBe(404);
      } finally {
        await rm(secretDirectory, { recursive: true, force: true });
      }
    },
    60000,
  );

  it('creates organizations/workspaces idempotently with same-transaction audit and outbox', async () => {
    const firstOrg = await access.createOrganization(
      principalId,
      tenantId,
      '  Network Ops  ',
      orgKey,
      requestId,
    );
    const replayOrg = await access.createOrganization(
      principalId,
      tenantId,
      'Network Ops',
      orgKey,
      requestId,
    );
    expect(firstOrg.resource.organization_id).toBe(replayOrg.resource.organization_id);
    expect(replayOrg.replayed).toBe(true);
    await expect(
      access.createOrganization(principalId, tenantId, 'Other Name', orgKey, requestId),
    ).rejects.toMatchObject({ status: 409 });

    const workspace = await access.createWorkspace(
      principalId,
      tenantId,
      firstOrg.resource.organization_id,
      'Core Workspace',
      ' Initial description ',
      workspaceKey,
      requestId,
    );
    const workspaceReplay = await access.createWorkspace(
      principalId,
      tenantId,
      firstOrg.resource.organization_id,
      'Core Workspace',
      'Initial description',
      workspaceKey,
      requestId,
    );
    expect(workspace.resource.workspace_id).toBe(workspaceReplay.resource.workspace_id);
    expect(workspaceReplay.replayed).toBe(true);

    const updated = await access.updateWorkspace(
      principalId,
      tenantId,
      workspace.resource.workspace_id,
      1,
      'Core Workspace Renamed',
      undefined,
      requestId,
    );
    expect(updated.row_version).toBe('2');
    await expect(
      access.updateWorkspace(
        principalId,
        tenantId,
        workspace.resource.workspace_id,
        1,
        'Stale Write',
        undefined,
        requestId,
      ),
    ).rejects.toMatchObject({ status: 412 });

    const auditCount = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM audit.audit_event
       WHERE scope_kind = 'TENANT' AND scope_id = $1
         AND event_type IN ('organization.created','workspace.created','workspace.updated')`,
      [tenantId],
    );
    const outboxCount = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM infra.outbox_event
       WHERE scope_kind = 'TENANT' AND scope_id = $1
         AND event_type IN ('organization.created','workspace.created','workspace.updated')`,
      [tenantId],
    );
    expect(auditCount.rows[0].count).toBe('3');
    expect(outboxCount.rows[0].count).toBe('3');
  });

  it('serves the authenticated browser workspace contract with CSRF and strict ETags', async () => {
    const cookie = `__Host-fm_session=${sessionId}`;
    const assertionContract = (await (
      await fetch(`${api}/api-json`)
    ).json()) as OpenApiDocumentForAssertion;
    const requestWorkspaceSchema = resolveOpenApiRequestSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces',
      'post',
    );
    const workspaceResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/workspaces/{workspaceId}',
      'get',
      200,
    );
    const organizationResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/organizations',
      'post',
      201,
    );
    const membershipResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/memberships',
      'post',
      201,
    );
    const meResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/me',
      'get',
      200,
    );
    const workspaceListResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces',
      'get',
      200,
    );
    const tenantListResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants',
      'get',
      200,
    );
    const organizationListResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/organizations',
      'get',
      200,
    );
    const membershipListResponseSchema = resolveOpenApiResponseSchema(
      assertionContract,
      '/api/v1/tenants/{tenantId}/memberships',
      'get',
      200,
    );
    const apiErrorSchema = resolveOpenApiSchema(
      { $ref: '#/components/schemas/ApiErrorEnvelopeSchema' },
      assertionContract,
    );
    const profile = await fetch(`${api}/api/v1/me`, { headers: { cookie } });
    expect(profile.status).toBe(200);
    const profileBody = (await profile.json()) as {
      principalId: string;
      displayName?: string;
      platformRoleKeys: string[];
      tenants: Array<{ tenantId: string; slug: string; displayName: string; roleKeys: string[] }>;
    };
    assertConformsToOpenApiSchema(profileBody, meResponseSchema, assertionContract);
    expect(profileBody.tenants.map((tenant) => tenant.tenantId)).toContain(tenantId);

    const csrfResponse = await fetch(`${api}/api/v1/session/csrf`, { headers: { cookie } });
    expect(csrfResponse.status).toBe(200);
    assertConformsToOpenApiSchema(
      await csrfResponse.json(),
      resolveOpenApiResponseSchema(assertionContract, '/api/v1/session/csrf', 'get', 200),
      assertionContract,
    );
    const tenantList = await fetch(`${api}/api/v1/tenants`, { headers: { cookie } });
    expect(tenantList.status).toBe(200);
    assertConformsToOpenApiSchema(
      await tenantList.json(),
      tenantListResponseSchema,
      assertionContract,
    );

    const organizationResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/organizations`, {
      method: 'POST',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'idempotency-key': `api-org-${randomUUID()}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ name: 'HTTP Organization' }),
    });
    expect(organizationResponse.status).toBe(201);
    const organization = (await organizationResponse.json()) as { organizationId: string };
    assertConformsToOpenApiSchema(organization, organizationResponseSchema, assertionContract);

    const organizationList = await fetch(`${api}/api/v1/tenants/${tenantId}/organizations`, {
      headers: { cookie },
    });
    expect(organizationList.status).toBe(200);
    assertConformsToOpenApiSchema(
      await organizationList.json(),
      organizationListResponseSchema,
      assertionContract,
    );

    const organizationUpdateUrl = `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}`;
    const organizationUpdated = await fetch(organizationUpdateUrl, {
      method: 'PATCH',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'if-match': '"1"',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ name: 'HTTP Organization Updated' }),
    });
    expect(organizationUpdated.status).toBe(200);
    expect(organizationUpdated.headers.get('etag')).toBe('"2"');
    assertConformsToOpenApiSchema(
      await organizationUpdated.json(),
      organizationResponseSchema,
      assertionContract,
    );
    const organizationAuditCount = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM audit.audit_event
        WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='organization.updated'
          AND object_ref=$2`,
      [tenantId, organization.organizationId],
    );
    const organizationOutboxCount = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM infra.outbox_event
        WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='organization.updated'
          AND aggregate_ref=$2`,
      [tenantId, organization.organizationId],
    );
    expect(organizationAuditCount.rows[0]?.count).toBe('1');
    expect(organizationOutboxCount.rows[0]?.count).toBe('1');

    const crossTenantOrganizationUpdate = await fetch(
      `${api}/api/v1/tenants/${unmemberTenantId}/organizations/${organization.organizationId}`,
      {
        method: 'PATCH',
        headers: {
          cookie,
          origin,
          'x-csrf-token': csrfToken,
          'if-match': '"2"',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ name: 'Cross-tenant update' }),
      },
    );
    expect(crossTenantOrganizationUpdate.status).toBe(404);
    assertConformsToOpenApiSchema(
      await crossTenantOrganizationUpdate.json(),
      apiErrorSchema,
      assertionContract,
    );
    const organizationStale = await fetch(organizationUpdateUrl, {
      method: 'PATCH',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'if-match': '"1"',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ name: 'Stale Organization Update' }),
    });
    expect(organizationStale.status).toBe(412);
    assertConformsToOpenApiSchema(
      await organizationStale.json(),
      apiErrorSchema,
      assertionContract,
    );

    for (const [key, body] of [
      ['unsupported-field', { name: 'Invalid workspace', unexpected: true }],
      ['invalid-name', { name: '' }],
    ] as const) {
      const invalidWorkspace = await fetch(
        `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}/workspaces`,
        {
          method: 'POST',
          headers: {
            cookie,
            origin,
            'x-csrf-token': csrfToken,
            'idempotency-key': `api-ws-${key}-${randomUUID()}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify(body),
        },
      );
      expect(invalidWorkspace.status).toBe(422);
      assertConformsToOpenApiSchema(
        await invalidWorkspace.json(),
        apiErrorSchema,
        assertionContract,
      );
    }

    const bodyLimitBytes = 1_048_576;
    const payloadBase = JSON.stringify({ name: 'Payload boundary', padding: '' });
    const boundaryBody = JSON.stringify({
      name: 'Payload boundary',
      padding: 'x'.repeat(bodyLimitBytes - Buffer.byteLength(payloadBase)),
    });
    expect(Buffer.byteLength(boundaryBody)).toBe(bodyLimitBytes);
    assertConformsToOpenApiSchema(
      { name: 'Payload boundary' },
      requestWorkspaceSchema,
      assertionContract,
    );
    const exactLimit = await fetch(
      `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}/workspaces`,
      {
        method: 'POST',
        headers: {
          cookie,
          origin,
          'x-csrf-token': csrfToken,
          'idempotency-key': `api-payload-limit-${randomUUID()}`,
          'content-type': 'application/json',
        },
        body: boundaryBody,
      },
    );
    expect(exactLimit.status).toBe(422);
    assertConformsToOpenApiSchema(await exactLimit.json(), apiErrorSchema, assertionContract);
    const overLimit = await fetch(
      `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}/workspaces`,
      {
        method: 'POST',
        headers: {
          cookie,
          origin,
          'x-csrf-token': csrfToken,
          'idempotency-key': `api-payload-over-limit-${randomUUID()}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Payload boundary',
          padding: 'x'.repeat(bodyLimitBytes - Buffer.byteLength(payloadBase) + 1),
        }),
      },
    );
    expect(overLimit.status).toBe(413);
    const tooLargeEnvelope = (await overLimit.json()) as Record<string, unknown>;
    expect(tooLargeEnvelope).toMatchObject({
      code: 'HTTP_413',
      message: 'The request was rejected.',
      correlationId: expect.any(String),
    });
    expect(overLimit.headers.get('x-correlation-id')).toBe(tooLargeEnvelope.correlationId);
    assertConformsToOpenApiSchema(tooLargeEnvelope, apiErrorSchema, assertionContract);

    const malformedJson = await fetch(
      `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}/workspaces`,
      { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"name":' },
    );
    expect(malformedJson.status).toBe(400);
    expect(await malformedJson.json()).toMatchObject({
      code: 'HTTP_400',
      message: 'The request was rejected.',
      correlationId: expect.any(String),
    });
    expect(malformedJson.headers.get('x-correlation-id')).toBeTruthy();

    const workspaceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}/workspaces`,
      {
        method: 'POST',
        headers: {
          cookie,
          origin,
          'x-csrf-token': csrfToken,
          'idempotency-key': `api-ws-${randomUUID()}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ name: 'HTTP Workspace' }),
      },
    );
    expect(workspaceResponse.status).toBe(201);
    const workspace = (await workspaceResponse.json()) as {
      workspaceId: string;
      rowVersion: number;
    };
    assertConformsToOpenApiSchema(workspace, workspaceResponseSchema, assertionContract);
    expect(workspaceResponse.headers.get('etag')).toBe('"1"');

    const workspaceList = await fetch(
      `${api}/api/v1/tenants/${tenantId}/organizations/${organization.organizationId}/workspaces`,
      { headers: { cookie } },
    );
    expect(workspaceList.status).toBe(200);
    assertConformsToOpenApiSchema(
      await workspaceList.json(),
      workspaceListResponseSchema,
      assertionContract,
    );
    const workspaceRead = await fetch(
      `${api}/api/v1/tenants/${tenantId}/workspaces/${workspace.workspaceId}`,
      { headers: { cookie } },
    );
    expect(workspaceRead.status).toBe(200);
    assertConformsToOpenApiSchema(
      await workspaceRead.json(),
      workspaceResponseSchema,
      assertionContract,
    );

    const patchUrl = `${api}/api/v1/tenants/${tenantId}/workspaces/${workspace.workspaceId}`;
    const missingEtag = await fetch(patchUrl, {
      method: 'PATCH',
      headers: { cookie, origin, 'x-csrf-token': csrfToken, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Missing Precondition' }),
    });
    expect(missingEtag.status).toBe(428);

    const staleEtag = await fetch(patchUrl, {
      method: 'PATCH',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'if-match': '"9"',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ name: 'Stale Precondition' }),
    });
    expect(staleEtag.status).toBe(412);

    const updated = await fetch(patchUrl, {
      method: 'PATCH',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'if-match': '"1"',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ name: 'HTTP Workspace Updated' }),
    });
    expect(updated.status).toBe(200);
    expect(updated.headers.get('etag')).toBe('"2"');

    const memberKey = `api-member-${randomUUID()}`;
    const membershipBody = {
      principalId: httpMemberPrincipalId,
      roleKeys: ['tenant_viewer'],
    };
    const missingCsrf = await fetch(`${api}/api/v1/tenants/${tenantId}/memberships`, {
      method: 'POST',
      headers: { cookie, origin, 'idempotency-key': memberKey, 'content-type': 'application/json' },
      body: JSON.stringify(membershipBody),
    });
    expect(missingCsrf.status).toBe(401);

    const membershipResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/memberships`, {
      method: 'POST',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'idempotency-key': memberKey,
        'content-type': 'application/json',
      },
      body: JSON.stringify(membershipBody),
    });
    expect(membershipResponse.status).toBe(201);
    const membership = (await membershipResponse.json()) as {
      membershipId: string;
      rowVersion: number;
    };
    assertConformsToOpenApiSchema(membership, membershipResponseSchema, assertionContract);
    expect(membershipResponse.headers.get('etag')).toBe('"1"');
    expect(membership).toMatchObject({ rowVersion: 1 });

    const memberReplay = await fetch(`${api}/api/v1/tenants/${tenantId}/memberships`, {
      method: 'POST',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'idempotency-key': memberKey,
        'content-type': 'application/json',
      },
      body: JSON.stringify(membershipBody),
    });
    expect(memberReplay.status).toBe(201);
    expect(((await memberReplay.json()) as { membershipId: string }).membershipId).toBe(
      membership.membershipId,
    );
    const memberConflict = await fetch(`${api}/api/v1/tenants/${tenantId}/memberships`, {
      method: 'POST',
      headers: {
        cookie,
        origin,
        'x-csrf-token': csrfToken,
        'idempotency-key': memberKey,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ ...membershipBody, roleKeys: ['tenant_editor'] }),
    });
    expect(memberConflict.status).toBe(409);

    const readMemberships = await fetch(`${api}/api/v1/tenants/${tenantId}/memberships`, {
      headers: { cookie },
    });
    expect(readMemberships.status).toBe(200);
    const membershipsBody = await readMemberships.json();
    assertConformsToOpenApiSchema(membershipsBody, membershipListResponseSchema, assertionContract);
    expect(
      (
        membershipsBody as {
          items: Array<{ membershipId: string; principalId: string; roleKeys: string[] }>;
        }
      ).items,
    ).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          membershipId: membership.membershipId,
          principalId: httpMemberPrincipalId,
          roleKeys: ['tenant_viewer'],
        }),
      ]),
    );

    const roleUpdate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/memberships/${membership.membershipId}/roles`,
      {
        method: 'PUT',
        headers: {
          cookie,
          origin,
          'x-csrf-token': csrfToken,
          'if-match': '"1"',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ roleKeys: ['tenant_editor'] }),
      },
    );
    expect(roleUpdate.status).toBe(200);
    expect(roleUpdate.headers.get('etag')).toBe('"2"');
    expect(((await roleUpdate.json()) as { roleKeys: string[] }).roleKeys).toEqual([
      'tenant_editor',
    ]);

    const revokeMembership = await fetch(
      `${api}/api/v1/tenants/${tenantId}/memberships/${membership.membershipId}`,
      {
        method: 'PATCH',
        headers: {
          cookie,
          origin,
          'x-csrf-token': csrfToken,
          'if-match': '"2"',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ status: 'REVOKED' }),
      },
    );
    expect(revokeMembership.status).toBe(200);
    expect(revokeMembership.headers.get('etag')).toBe('"3"');
    expect(((await revokeMembership.json()) as { status: string }).status).toBe('REVOKED');

    const inaccessible = await fetch(`${api}/api/v1/tenants/${unmemberTenantId}/organizations`, {
      headers: { cookie },
    });
    expect(inaccessible.status).toBe(404);
    const nonOperatorSession = await sessions.create(secondPrincipalId);
    try {
      const platformStatus = await fetch(`${api}/api/v1/platform/status`, {
        headers: { cookie: `__Host-fm_session=${nonOperatorSession.sessionId}` },
      });
      expect(platformStatus.status).toBe(404);
    } finally {
      await sessions.revoke(nonOperatorSession.sessionId);
    }
  });

  it('bounds session idle renewal by the absolute lifetime and rejects expired cookies', async () => {
    const expiryPrincipalId = randomUUID();
    const seed = await requiredInspectPool().connect();
    try {
      await seed.query(
        `INSERT INTO identity.principal(id, issuer, subject, display_name)
         VALUES ($1, 'https://access-integration.invalid', $2, 'Session Expiry Fixture')`,
        [expiryPrincipalId, expiryPrincipalId],
      );
    } finally {
      seed.release();
    }

    const idleExpired = await sessions.create(expiryPrincipalId);
    const idleCookie = `__Host-fm_session=${idleExpired.sessionId}`;
    expect((await fetch(`${api}/api/v1/me`, { headers: { cookie: idleCookie } })).status).toBe(200);
    const lifetime = await requiredInspectPool().query<{
      idle_seconds: number;
      absolute_seconds: number;
    }>(
      `SELECT EXTRACT(EPOCH FROM (idle_expires_at - created_at))::double precision AS idle_seconds,
              EXTRACT(EPOCH FROM (absolute_expires_at - created_at))::double precision AS absolute_seconds
       FROM infra.web_session WHERE principal_id = $1 AND revoked_at IS NULL`,
      [expiryPrincipalId],
    );
    expect(lifetime.rows[0]?.idle_seconds).toBeGreaterThanOrEqual(30 * 60 - 10);
    expect(lifetime.rows[0]?.idle_seconds).toBeLessThanOrEqual(30 * 60 + 10);
    expect(lifetime.rows[0]?.absolute_seconds).toBeGreaterThanOrEqual(12 * 60 * 60 - 10);
    expect(lifetime.rows[0]?.absolute_seconds).toBeLessThanOrEqual(12 * 60 * 60 + 10);
    await requiredInspectPool().query(
      `UPDATE infra.web_session
       SET idle_expires_at = now() - interval '1 second', absolute_expires_at = now() + interval '1 hour'
       WHERE principal_id = $1 AND revoked_at IS NULL`,
      [expiryPrincipalId],
    );
    const idleRejected = await fetch(`${api}/api/v1/me`, { headers: { cookie: idleCookie } });
    expect(idleRejected.status).toBe(401);
    expect(await idleRejected.json()).toMatchObject({ code: 'HTTP_401' });
    await sessions.revoke(idleExpired.sessionId);

    const capped = await sessions.create(expiryPrincipalId);
    const cappedCookie = `__Host-fm_session=${capped.sessionId}`;
    await requiredInspectPool().query(
      `UPDATE infra.web_session
       SET idle_expires_at = now() + interval '1 second', absolute_expires_at = now() + interval '60 seconds'
       WHERE principal_id = $1 AND revoked_at IS NULL`,
      [expiryPrincipalId],
    );
    expect(await sessions.resolve(capped.sessionId)).not.toBeNull();
    const refresh = await requiredInspectPool().query<{ gap_seconds: number }>(
      `SELECT EXTRACT(EPOCH FROM (idle_expires_at - absolute_expires_at))::double precision AS gap_seconds
       FROM infra.web_session WHERE principal_id = $1 AND revoked_at IS NULL`,
      [expiryPrincipalId],
    );
    expect(Math.abs(refresh.rows[0]?.gap_seconds ?? 999)).toBeLessThan(2);
    expect((await fetch(`${api}/api/v1/me`, { headers: { cookie: cappedCookie } })).status).toBe(
      200,
    );
    await sessions.revoke(capped.sessionId);

    const absoluteExpired = await sessions.create(expiryPrincipalId);
    await requiredInspectPool().query(
      `UPDATE infra.web_session
       SET idle_expires_at = now() - interval '2 seconds', absolute_expires_at = now() - interval '1 second'
       WHERE principal_id = $1 AND revoked_at IS NULL`,
      [expiryPrincipalId],
    );
    const absoluteRejected = await fetch(`${api}/api/v1/me`, {
      headers: { cookie: `__Host-fm_session=${absoluteExpired.sessionId}` },
    });
    expect(absoluteRejected.status).toBe(401);
    expect(await absoluteRejected.json()).toMatchObject({ code: 'HTTP_401' });
    await sessions.revoke(absoluteExpired.sessionId);
  });

  it.skipIf(process.env.TEST_PHASE === 'p02')(
    'limits authenticated writes to the configured per-minute cap with Retry-After',
    async () => {
      const limitedSession = await sessions.create(roleTestPrincipalId);
      const configuredWriteLimit = Number(process.env.FIM_RATE_LIMIT_WRITE_PER_MINUTE ?? 30);
      try {
        for (let attempt = 0; attempt <= configuredWriteLimit; attempt += 1) {
          const tenantToAttempt = attempt % 2 === 0 ? unmemberTenantId : tenantId;
          const response = await fetch(`${api}/api/v1/tenants/${tenantToAttempt}/organizations`, {
            method: 'POST',
            headers: {
              cookie: `__Host-fm_session=${limitedSession.sessionId}`,
              origin,
              'x-csrf-token': limitedSession.csrfToken,
              'idempotency-key': `rate-write-${randomUUID()}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ name: `Rate-limit attempt ${attempt}` }),
          });
          if (attempt < configuredWriteLimit) {
            expect(response.status).toBe(404);
            continue;
          }
          expect(response.status).toBe(429);
          expect(Number(response.headers.get('retry-after'))).toBeGreaterThan(0);
          expect(await response.json()).toMatchObject({
            code: 'HTTP_429',
            message: 'The request was rejected.',
            correlationId: expect.any(String),
          });
        }
      } finally {
        await sessions.revoke(limitedSession.sessionId);
      }
    },
  );

  it.skipIf(process.env.TEST_PHASE === 'p02')(
    'limits authenticated API requests per principal and isolates other principals',
    async () => {
      const limitedSession = await sessions.create(adminPrincipalId);
      const configuredApiLimit = Number(process.env.FIM_RATE_LIMIT_API_PER_MINUTE ?? 120);
      try {
        const responses = await Promise.all(
          Array.from({ length: configuredApiLimit + 30 }, () =>
            fetch(`${api}/api/v1/me`, {
              headers: { cookie: `__Host-fm_session=${limitedSession.sessionId}` },
            }),
          ),
        );
        expect(responses.filter((response) => response.status === 200)).toHaveLength(
          configuredApiLimit,
        );
        const throttled = responses.filter((response) => response.status === 429);
        expect(throttled).toHaveLength(30);
        for (const response of throttled) {
          expect(Number(response.headers.get('retry-after'))).toBeGreaterThan(0);
          expect(await response.json()).toMatchObject({
            code: 'HTTP_429',
            message: 'The request was rejected.',
            correlationId: expect.any(String),
          });
        }
      } finally {
        await sessions.revoke(limitedSession.sessionId);
      }

      const independentSession = await sessions.create(secondPrincipalId);
      try {
        const response = await fetch(`${api}/api/v1/me`, {
          headers: { cookie: `__Host-fm_session=${independentSession.sessionId}` },
        });
        expect(response.status).toBe(200);
      } finally {
        await sessions.revoke(independentSession.sessionId);
      }
    },
  );

  it('enforces the fixed membership-role matrix and protects the last active owner', async () => {
    const created = await access.createMembership(
      principalId,
      tenantId,
      secondPrincipalId,
      ['tenant_viewer'],
      `membership-${randomUUID()}`,
      requestId,
    );
    expect(created.resource.role_keys).toEqual(['tenant_viewer']);
    const memberId = created.resource.membership_id;

    const admin = await access.replaceMembershipRoles(
      principalId,
      tenantId,
      memberId,
      1,
      ['tenant_admin'],
      requestId,
    );
    expect(admin.row_version).toBe('2');

    await expect(
      access.replaceMembershipRoles(
        secondPrincipalId,
        tenantId,
        memberId,
        2,
        ['tenant_owner'],
        requestId,
      ),
    ).rejects.toMatchObject({ status: 404 });
    await expect(
      access.replaceMembershipRoles(
        secondPrincipalId,
        tenantId,
        ownerMembershipId,
        1,
        ['tenant_viewer'],
        requestId,
      ),
    ).rejects.toMatchObject({ status: 404 });

    const additionalOwner = await access.replaceMembershipRoles(
      principalId,
      tenantId,
      memberId,
      2,
      ['tenant_owner'],
      requestId,
    );
    expect(additionalOwner.row_version).toBe('3');

    const demotedOwner = await access.replaceMembershipRoles(
      principalId,
      tenantId,
      ownerMembershipId,
      1,
      ['tenant_admin'],
      requestId,
    );
    expect(demotedOwner.row_version).toBe('2');

    await expect(
      access.replaceMembershipRoles(
        secondPrincipalId,
        tenantId,
        memberId,
        3,
        ['tenant_viewer'],
        requestId,
      ),
    ).rejects.toMatchObject({ status: 409 });
    await expect(
      access.updateMembershipStatus(
        secondPrincipalId,
        tenantId,
        memberId,
        3,
        'SUSPENDED',
        requestId,
      ),
    ).rejects.toMatchObject({ status: 409 });
  });

  it('restricts tenant-admin grants, supports audit-reader assignment, and replays membership idempotently', async () => {
    const key = `admin-member-${randomUUID()}`;
    const created = await access.createMembership(
      adminPrincipalId,
      tenantId,
      roleTestPrincipalId,
      ['tenant_editor'],
      key,
      requestId,
    );
    expect(created.resource.role_keys).toEqual(['tenant_editor']);
    const replay = await access.createMembership(
      adminPrincipalId,
      tenantId,
      roleTestPrincipalId,
      ['tenant_editor'],
      key,
      requestId,
    );
    expect(replay.replayed).toBe(true);
    expect(replay.resource.membership_id).toBe(created.resource.membership_id);
    await expect(
      access.createMembership(
        adminPrincipalId,
        tenantId,
        roleTestPrincipalId,
        ['tenant_viewer'],
        key,
        requestId,
      ),
    ).rejects.toMatchObject({ status: 409 });

    for (const role of ['tenant_admin', 'tenant_owner']) {
      await expect(
        access.replaceMembershipRoles(
          adminPrincipalId,
          tenantId,
          created.resource.membership_id,
          1,
          [role],
          requestId,
        ),
      ).rejects.toMatchObject({ status: 404 });
    }

    const auditReader = await access.replaceMembershipRoles(
      principalId,
      tenantId,
      created.resource.membership_id,
      1,
      ['audit_reader'],
      requestId,
    );
    expect(auditReader.role_keys).toEqual(['audit_reader']);

    const readerSession = await sessions.create(roleTestPrincipalId);
    try {
      const openApiDocument = (await fetch(`${api}/api-json`).then((response) =>
        response.json(),
      )) as OpenApiDocumentForAssertion;
      const auditSchema = resolveOpenApiResponseSchema(
        openApiDocument,
        '/api/v1/tenants/{tenantId}/audit/events',
        'get',
        200,
      );
      const auditVerificationSchema = resolveOpenApiResponseSchema(
        openApiDocument,
        '/api/v1/tenants/{tenantId}/audit/verify',
        'get',
        200,
      );
      const auditCheckpointsSchema = resolveOpenApiResponseSchema(
        openApiDocument,
        '/api/v1/tenants/{tenantId}/audit/checkpoints',
        'get',
        200,
      );
      const events = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/events?limit=100`, {
        headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
      });
      expect(events.status).toBe(200);
      const eventsBody = (await events.json()) as {
        items: Array<{ eventType: string }>;
        nextCursor: string | null;
      };
      assertConformsToOpenApiSchema(eventsBody, auditSchema, openApiDocument);
      const eventTypes = eventsBody.items.map((event) => event.eventType);
      expect(eventTypes).toContain('membership.created');
      expect(eventTypes).toContain('membership.role.changed');

      const pageOneResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=1`,
        { headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` } },
      );
      expect(pageOneResponse.status).toBe(200);
      const pageOne = (await pageOneResponse.json()) as {
        items: Array<{ sequence: number }>;
        nextCursor: string | null;
      };
      expect(pageOne.items).toHaveLength(1);
      expect(pageOne.nextCursor).toEqual(expect.any(String));
      const cursor = pageOne.nextCursor ?? '';

      const pageTwoResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=1&cursor=${encodeURIComponent(cursor)}`,
        { headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` } },
      );
      expect(pageTwoResponse.status).toBe(200);
      const pageTwo = (await pageTwoResponse.json()) as {
        items: Array<{ sequence: number }>;
        nextCursor: string | null;
      };
      expect(pageTwo.items).toHaveLength(1);
      expect(pageTwo.items[0]?.sequence).toBeGreaterThan(pageOne.items[0]?.sequence ?? 0);

      for (const invalidUrl of [
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=0`,
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=101`,
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=1&eventType=not%20valid`,
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=2&cursor=${encodeURIComponent(cursor)}`,
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=1&eventType=tenant.created&cursor=${encodeURIComponent(cursor)}`,
        `${api}/api/v1/tenants/${tenantId}/audit/events?limit=1&afterSequence=0`,
      ]) {
        const invalidPage = await fetch(invalidUrl, {
          headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
        });
        expect(invalidPage.status).toBe(422);
        expect(await invalidPage.json()).toMatchObject({
          code: 'HTTP_422',
          message: 'The request was rejected.',
          correlationId: expect.any(String),
        });
      }

      const crossPrincipalMembership = await access.createMembership(
        principalId,
        tenantId,
        cursorPrincipalId,
        ['audit_reader'],
        `cursor-principal-${randomUUID()}`,
        requestId,
      );
      expect(crossPrincipalMembership.resource.role_keys).toEqual(['audit_reader']);
      await access.createMembership(
        principalId,
        concurrencyTenantId,
        roleTestPrincipalId,
        ['audit_reader'],
        `cursor-tenant-${randomUUID()}`,
        requestId,
      );
      const otherSession = await sessions.create(cursorPrincipalId);
      try {
        const principalBound = await fetch(
          `${api}/api/v1/tenants/${tenantId}/audit/events?limit=1&cursor=${encodeURIComponent(cursor)}`,
          { headers: { cookie: `__Host-fm_session=${otherSession.sessionId}` } },
        );
        expect(principalBound.status).toBe(422);
        const tenantBound = await fetch(
          `${api}/api/v1/tenants/${concurrencyTenantId}/audit/events?limit=1&cursor=${encodeURIComponent(cursor)}`,
          { headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` } },
        );
        expect(tenantBound.status).toBe(422);
      } finally {
        await sessions.revoke(otherSession.sessionId);
      }

      const verification = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/verify`, {
        headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
      });
      expect(verification.status).toBe(200);
      const verificationBody = await verification.json();
      assertConformsToOpenApiSchema(verificationBody, auditVerificationSchema, openApiDocument);
      expect(verificationBody).toMatchObject({ verified: true });
      const checkpoints = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/checkpoints`, {
        headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
      });
      expect(checkpoints.status).toBe(200);
      assertConformsToOpenApiSchema(
        await checkpoints.json(),
        auditCheckpointsSchema,
        openApiDocument,
      );

      const latest = await requiredInspectPool().query<{
        sequence: string;
        canonical_event: Buffer;
      }>(
        `SELECT sequence, canonical_event FROM audit.audit_event
         WHERE scope_kind = 'TENANT' AND scope_id = $1
         ORDER BY sequence DESC LIMIT 1`,
        [tenantId],
      );
      const lastEvent = latest.rows[0];
      if (!lastEvent) throw new Error('Audit-chain fixture event is missing');
      const alteredPayload = Buffer.from(lastEvent.canonical_event);
      alteredPayload[0] = alteredPayload[0] ^ 1;
      await requiredInspectPool().query(
        `UPDATE audit.audit_event SET canonical_event = $3::bytea
         WHERE scope_kind = 'TENANT' AND scope_id = $1 AND sequence = $2`,
        [tenantId, lastEvent.sequence, alteredPayload],
      );
      try {
        const tamperResult = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/verify`, {
          headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
        });
        expect(await tamperResult.json()).toMatchObject({
          verified: false,
          failureSequence: Number(lastEvent.sequence),
          failureReason: 'payload digest mismatch',
        });
      } finally {
        await requiredInspectPool().query(
          `UPDATE audit.audit_event SET canonical_event = $3::bytea
           WHERE scope_kind = 'TENANT' AND scope_id = $1 AND sequence = $2`,
          [tenantId, lastEvent.sequence, lastEvent.canonical_event],
        );
      }
    } finally {
      await sessions.revoke(readerSession.sessionId);
    }

    const ownerSession = await sessions.create(principalId);
    try {
      const denied = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/events`, {
        headers: { cookie: `__Host-fm_session=${ownerSession.sessionId}` },
      });
      expect(denied.status).toBe(404);
    } finally {
      await sessions.revoke(ownerSession.sessionId);
    }
  });

  it('delivers outbox events through the isolated worker, deduplicates, retries leases, and dead-letters', async () => {
    const created = await access.createOrganization(
      principalId,
      tenantId,
      'Worker Delivery Smoke',
      `worker-delivery-${randomUUID()}`,
      requestId,
    );
    const eventResult = await requiredInspectPool().query<{
      event_id: string;
      event_type: string;
      canonical_payload: Buffer;
    }>(
      `SELECT event_id, event_type, canonical_payload FROM infra.outbox_event
       WHERE scope_id = $1 AND aggregate_ref = $2 AND event_type = 'organization.created'`,
      [tenantId, created.resource.organization_id],
    );
    const event = eventResult.rows[0];
    if (!event) throw new Error('Organization create did not enqueue its outbox event');

    const child = spawn(process.execPath, ['../worker/dist/main.js'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        FIM_OUTBOX_DELIVERY_ENABLED: 'true',
        WORKER_ID: `e2e-${randomUUID()}`,
        OUTBOX_POLL_INTERVAL_MS: '250',
      },
      stdio: 'ignore',
    });
    try {
      let delivered = false;
      for (let attempt = 0; attempt < 80; attempt += 1) {
        const state = await requiredInspectPool().query<{ status: string; inbox_count: string }>(
          `SELECT o.status, count(i.event_id)::text AS inbox_count
             FROM infra.outbox_event AS o
             LEFT JOIN infra.consumer_inbox AS i ON i.event_id = o.event_id
              AND i.consumer_id = 'phase00-observer'
            WHERE o.event_id = $1 GROUP BY o.status`,
          [event.event_id],
        );
        if (state.rows[0]?.status === 'DELIVERED' && state.rows[0].inbox_count === '1') {
          delivered = true;
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 125));
      }
      expect(delivered).toBe(true);
    } finally {
      child.kill('SIGTERM');
      await Promise.race([
        once(child, 'exit'),
        new Promise((resolve) => setTimeout(resolve, 5000)),
      ]);
    }

    const duplicate = await requiredWorkerPool().query<{ record_consumer_event: boolean }>(
      'SELECT infra.record_consumer_event($1, $2::uuid, $3, $4::bytea)',
      [
        'phase00-observer',
        event.event_id,
        event.event_type,
        createHash('sha256').update(event.canonical_payload).digest(),
      ],
    );
    expect(duplicate.rows[0].record_consumer_event).toBe(false);

    const crashEventId = randomUUID();
    const crashPayload = Buffer.from('{"eventType":"worker.crash.smoke","schemaVersion":1}');
    await requiredInspectPool().query(
      `INSERT INTO infra.outbox_event(
         event_id, producer_domain, aggregate_ref, aggregate_version, event_type,
         schema_version, scope_kind, scope_id, canonical_payload, available_at, created_at
       ) VALUES ($1, 'test', $2, 1, 'worker.crash.smoke', 1, 'TENANT', $3, $4,
         '1998-01-01','1999-01-01')`,
      [crashEventId, randomUUID(), tenantId, crashPayload],
    );
    const firstLease = await requiredWorkerPool().query<{ event_id: string; attempts: number }>(
      'SELECT event_id, attempts FROM infra.claim_outbox_batch($1, 1, 5)',
      ['crash-before-ack'],
    );
    expect(firstLease.rows[0]).toMatchObject({ event_id: crashEventId, attempts: 1 });
    await requiredInspectPool().query(
      `UPDATE infra.outbox_event SET lease_until = now() - interval '1 second'
       WHERE event_id = $1`,
      [crashEventId],
    );
    const recoveredLease = await requiredWorkerPool().query<{
      event_id: string;
      attempts: number;
    }>('SELECT event_id, attempts FROM infra.claim_outbox_batch($1, 1, 5)', ['crash-recovery']);
    expect(recoveredLease.rows[0]).toMatchObject({ event_id: crashEventId, attempts: 2 });
    const crashClient = await requiredWorkerPool().connect();
    try {
      await crashClient.query('BEGIN');
      await crashClient.query('SELECT infra.record_consumer_event($1, $2::uuid, $3, $4::bytea)', [
        'phase00-observer',
        crashEventId,
        'worker.crash.smoke',
        createHash('sha256').update(crashPayload).digest(),
      ]);
      await crashClient.query('SELECT infra.ack_outbox_event($1::uuid, $2)', [
        crashEventId,
        'crash-recovery',
      ]);
      await crashClient.query('COMMIT');
    } catch (cause) {
      await crashClient.query('ROLLBACK').catch(() => undefined);
      throw cause;
    } finally {
      crashClient.release();
    }
    const recovered = await requiredInspectPool().query<{ status: string; inbox_count: string }>(
      `SELECT o.status, count(i.event_id)::text AS inbox_count
         FROM infra.outbox_event AS o
         LEFT JOIN infra.consumer_inbox AS i ON i.event_id = o.event_id
          AND i.consumer_id = 'phase00-observer'
        WHERE o.event_id = $1 GROUP BY o.status`,
      [crashEventId],
    );
    expect(recovered.rows[0]).toMatchObject({ status: 'DELIVERED', inbox_count: '1' });

    const retryEventId = randomUUID();
    const retryAggregateRef = randomUUID();
    const retryOperationId = randomUUID();
    const retryCorrelationId = randomUUID();
    const retryPayload = Buffer.from(
      JSON.stringify({
        eventId: retryEventId,
        eventType: 'connectivity.claim.changed.v1',
        tenantId,
        aggregateId: retryAggregateRef,
        aggregateVersion: 1,
        operationId: retryOperationId,
        requestId: retryCorrelationId,
        correlationId: retryCorrelationId,
        causationId: retryOperationId,
        actorRef: principalId,
        schemaVersion: 1,
        payload: {
          claimId: retryAggregateRef,
          version: 1,
          auditEventType: 'fiber.connection.created',
          changedFields: ['claim'],
          rowVersion: 1,
        },
      }),
    );
    await requiredInspectPool().query(
      `INSERT INTO infra.outbox_event(
         event_id, producer_domain, aggregate_ref, aggregate_version, event_type,
         schema_version, scope_kind, scope_id, canonical_payload, available_at, created_at
       ) VALUES ($1, 'D05', $2, 1, 'connectivity.claim.changed.v1', 1, 'TENANT', $3, $4,
         '2000-01-01','2000-01-01')`,
      [retryEventId, retryAggregateRef, tenantId, retryPayload],
    );
    for (let attempt = 1; attempt <= 8; attempt += 1) {
      const claimed = await requiredWorkerPool().query<{ attempts: number }>(
        'SELECT attempts FROM infra.claim_outbox_batch($1, 1, 5)',
        [`retry-test-${attempt}`],
      );
      expect(claimed.rows[0]?.attempts).toBe(attempt);
      const state = await requiredWorkerPool().query<{ fail_outbox_event: string }>(
        'SELECT infra.fail_outbox_event($1::uuid, $2, $3)',
        [retryEventId, `retry-test-${attempt}`, 'token=do-not-store delivery failed'],
      );
      expect(state.rows[0].fail_outbox_event).toBe(attempt === 8 ? 'DEAD' : 'PENDING');
      await requiredInspectPool().query(
        `UPDATE infra.outbox_event SET available_at = '1900-01-01', created_at = '2000-01-01'
         WHERE event_id = $1`,
        [retryEventId],
      );
    }
    const deadLetter = await requiredInspectPool().query<{ status: string; last_error: string }>(
      'SELECT status, last_error FROM infra.outbox_event WHERE event_id = $1',
      [retryEventId],
    );
    expect(deadLetter.rows[0].status).toBe('DEAD');
    expect(deadLetter.rows[0].last_error).not.toContain('do-not-store');
    expect(deadLetter.rows[0].last_error).toContain('[redacted]');

    if (phase02) {
      const blockedSuccessorId = randomUUID();
      const blockedSuccessorOperationId = randomUUID();
      const blockedSuccessorPayload = Buffer.from(
        JSON.stringify({
          eventId: blockedSuccessorId,
          eventType: 'connectivity.claim.changed.v1',
          tenantId,
          aggregateId: retryAggregateRef,
          aggregateVersion: 2,
          operationId: blockedSuccessorOperationId,
          requestId: retryCorrelationId,
          correlationId: retryCorrelationId,
          causationId: blockedSuccessorOperationId,
          actorRef: principalId,
          schemaVersion: 1,
          payload: { claimId: retryAggregateRef, version: 2, rowVersion: 2 },
        }),
      );
      await requiredInspectPool().query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,created_at
         ) VALUES ($1,'D05',$2,2,'connectivity.claim.changed.v1',1,'TENANT',$3,$4,'2000-01-02')`,
        [blockedSuccessorId, retryAggregateRef, tenantId, blockedSuccessorPayload],
      );
      const claimClient = await requiredWorkerPool().connect();
      try {
        await claimClient.query('BEGIN');
        const claimed = await claimClient.query<{ event_id: string }>(
          'SELECT event_id FROM infra.claim_outbox_batch($1, 100, 60)',
          [`dead-predecessor-${randomUUID()}`],
        );
        expect(claimed.rows.map((row) => row.event_id)).not.toContain(blockedSuccessorId);
      } finally {
        await claimClient.query('ROLLBACK');
        claimClient.release();
      }

      const d05EventTypes = [
        'plant.changed.v1',
        'connectivity.claim.changed.v1',
        'splitter.mapping.changed.v1',
        'active_port.connection.changed.v1',
      ] as const;
      const eventPayload = (
        eventId: string,
        eventType: (typeof d05EventTypes)[number],
        aggregateId: string,
        aggregateVersion: number,
      ) => {
        const operationId = randomUUID();
        const requestId = randomUUID();
        const payload = {
          'plant.changed.v1': {
            plantObjectId: aggregateId,
            action: 'UPDATED',
            rowVersion: aggregateVersion,
          },
          'connectivity.claim.changed.v1': {
            claimId: aggregateId,
            claimKind: 'PATCH',
            status: 'ACTIVE',
            rowVersion: aggregateVersion,
          },
          'splitter.mapping.changed.v1': {
            groupId: aggregateId,
            mappingVersion: aggregateVersion,
            action: 'PUBLISHED',
          },
          'active_port.connection.changed.v1': {
            portId: aggregateId,
            endpointId: randomUUID(),
            claimStatus: 'ACTIVE',
            rowVersion: aggregateVersion,
          },
        }[eventType];
        return Buffer.from(
          JSON.stringify({
            eventId,
            eventType,
            tenantId,
            aggregateId,
            aggregateVersion,
            operationId,
            requestId,
            correlationId: requestId,
            causationId: operationId,
            actorRef: principalId,
            schemaVersion: 1,
            payload,
          }),
        );
      };
      const schemaPairs = d05EventTypes.map((eventType) => {
        const aggregateRef = randomUUID();
        const firstEventId = randomUUID();
        const secondEventId = randomUUID();
        const firstPayload = eventPayload(firstEventId, eventType, aggregateRef, 1);
        const secondPayload = eventPayload(secondEventId, eventType, aggregateRef, 2);
        return {
          eventType,
          aggregateRef,
          firstEventId,
          secondEventId,
          firstPayload,
          secondPayload,
        };
      });
      for (const pair of schemaPairs) {
        await requiredInspectPool().query(
          `INSERT INTO infra.outbox_event(
             event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
             scope_kind,scope_id,canonical_payload,created_at
           ) VALUES
             ($1,'D05',$3,1,$5,1,'TENANT',$4,$6,'2001-01-02'),
             ($2,'D05',$3,2,$5,1,'TENANT',$4,$7,'2001-01-01')`,
          [
            pair.firstEventId,
            pair.secondEventId,
            pair.aggregateRef,
            tenantId,
            pair.eventType,
            pair.firstPayload,
            pair.secondPayload,
          ],
        );
      }
      const d05Worker = spawn(process.execPath, ['../worker/dist/main.js'], {
        cwd: process.cwd(),
        env: {
          ...process.env,
          FIM_OUTBOX_DELIVERY_ENABLED: 'true',
          WORKER_ID: `d05-order-${randomUUID()}`,
          OUTBOX_POLL_INTERVAL_MS: '100',
        },
        stdio: 'ignore',
      });
      try {
        let deliveredEvents: Array<{
          event_id: string;
          aggregate_ref: string;
          aggregate_version: string;
          event_type: string;
          status: string;
          scope_id: string;
          received_at: Date | null;
          canonical_payload: Buffer;
        }> = [];
        for (let attempt = 0; attempt < 100; attempt += 1) {
          const state = await requiredInspectPool().query<{
            event_id: string;
            aggregate_ref: string;
            aggregate_version: string;
            event_type: string;
            status: string;
            scope_id: string;
            received_at: Date | null;
            canonical_payload: Buffer;
          }>(
            `SELECT o.event_id,o.aggregate_ref,o.aggregate_version,o.event_type,o.status,o.scope_id,
                    o.canonical_payload,i.received_at
               FROM infra.outbox_event o
               LEFT JOIN infra.consumer_inbox i ON i.event_id=o.event_id
                 AND i.consumer_id='phase00-observer'
              WHERE o.event_id=ANY($1::uuid[]) ORDER BY o.event_type,o.aggregate_ref,o.aggregate_version`,
            [schemaPairs.flatMap((pair) => [pair.firstEventId, pair.secondEventId])],
          );
          deliveredEvents = state.rows;
          if (
            deliveredEvents.length === schemaPairs.length * 2 &&
            deliveredEvents.every((row) => row.status === 'DELIVERED' && row.received_at !== null)
          ) {
            break;
          }
          await new Promise((resolve) => setTimeout(resolve, 100));
        }
        expect(deliveredEvents).toHaveLength(schemaPairs.length * 2);
        expect(deliveredEvents.every((row) => row.status === 'DELIVERED')).toBe(true);
        expect(deliveredEvents.every((row) => row.scope_id === tenantId)).toBe(true);
        for (const pair of schemaPairs) {
          const versions = deliveredEvents.filter((row) => row.aggregate_ref === pair.aggregateRef);
          expect(versions).toHaveLength(2);
          expect(versions[0]).toMatchObject({
            aggregate_version: '1',
            event_type: pair.eventType,
            status: 'DELIVERED',
            scope_id: tenantId,
          });
          expect(versions[1]).toMatchObject({
            aggregate_version: '2',
            event_type: pair.eventType,
            status: 'DELIVERED',
            scope_id: tenantId,
          });
          for (const row of versions) {
            const envelope = JSON.parse(row.canonical_payload.toString('utf8')) as {
              eventType: string;
              tenantId: string;
              aggregateId: string;
              aggregateVersion: number;
              operationId: string;
              requestId: string;
              correlationId: string;
              causationId: string;
              actorRef: string;
              schemaVersion: number;
            };
            expect(envelope).toMatchObject({
              eventType: pair.eventType,
              tenantId,
              aggregateId: pair.aggregateRef,
              aggregateVersion: Number(row.aggregate_version),
              schemaVersion: 1,
              actorRef: principalId,
            });
            expect(envelope.requestId).toBe(envelope.correlationId);
            expect(envelope.operationId).not.toBe(envelope.correlationId);
            expect(envelope.causationId).toBe(envelope.operationId);
          }
          expect(versions[0]?.received_at?.getTime()).toBeLessThanOrEqual(
            versions[1]?.received_at?.getTime() ?? 0,
          );
        }
      } finally {
        d05Worker.kill('SIGTERM');
        await Promise.race([
          once(d05Worker, 'exit'),
          new Promise((resolve) => setTimeout(resolve, 5000)),
        ]);
      }
      for (const pair of schemaPairs) {
        for (const [eventId, eventType, payload] of [
          [pair.firstEventId, pair.eventType, pair.firstPayload],
          [pair.secondEventId, pair.eventType, pair.secondPayload],
        ] as const) {
          const duplicate = await requiredWorkerPool().query<{
            record_consumer_event: boolean;
          }>('SELECT infra.record_consumer_event($1,$2::uuid,$3,$4::bytea)', [
            'phase00-observer',
            eventId,
            eventType,
            createHash('sha256').update(payload).digest(),
          ]);
          expect(duplicate.rows[0]?.record_consumer_event).toBe(false);
        }
      }

      for (const [schemaIndex, eventType] of d05EventTypes.entries()) {
        const retryId = randomUUID();
        const retryAggregate = randomUUID();
        const retryOperationId = randomUUID();
        const retryCorrelationId = randomUUID();
        const retryPayload = Buffer.from(
          JSON.stringify({
            eventId: retryId,
            eventType,
            tenantId,
            aggregateId: retryAggregate,
            aggregateVersion: 1,
            operationId: retryOperationId,
            requestId: retryCorrelationId,
            correlationId: retryCorrelationId,
            causationId: retryOperationId,
            actorRef: principalId,
            schemaVersion: 1,
            payload: { retryFixture: true, schemaIndex },
          }),
        );
        await requiredInspectPool().query(
          `INSERT INTO infra.outbox_event(
             event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
             scope_kind,scope_id,canonical_payload,available_at
           ) VALUES ($1,'D05',$2,1,$3,1,'TENANT',$4,$5,'2999-01-01')`,
          [retryId, retryAggregate, eventType, tenantId, retryPayload],
        );
        const retryWorkerId = `d05-schema-${schemaIndex}-${randomUUID()}`;
        for (let attempt = 1; attempt <= 8; attempt += 1) {
          await requiredInspectPool().query(
            `UPDATE infra.outbox_event SET status='LEASED',lease_owner=$2,
                lease_until=now()+interval '1 minute',attempts=$3,generation_attempts=$3
              WHERE event_id=$1`,
            [retryId, retryWorkerId, attempt],
          );
          const state = await requiredWorkerPool().query<{ fail_outbox_event: string }>(
            'SELECT infra.fail_outbox_event($1::uuid,$2,$3)',
            [retryId, retryWorkerId, 'authorization=do-not-store retry failed'],
          );
          expect(state.rows[0]?.fail_outbox_event).toBe(attempt === 8 ? 'DEAD' : 'PENDING');
        }
        const dead = await requiredInspectPool().query<{ status: string; last_error: string }>(
          'SELECT status,last_error FROM infra.outbox_event WHERE event_id=$1',
          [retryId],
        );
        expect(dead.rows[0]?.status).toBe('DEAD');
        expect(dead.rows[0]?.last_error).toContain('[redacted]');
        expect(dead.rows[0]?.last_error).not.toContain('do-not-store');

        const blockedSuccessorId = randomUUID();
        const blockedSuccessorPayload = eventPayload(
          blockedSuccessorId,
          eventType,
          retryAggregate,
          2,
        );
        await requiredInspectPool().query(
          `INSERT INTO infra.outbox_event(
             event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
             scope_kind,scope_id,canonical_payload
           ) VALUES ($1,'D05',$2,2,$3,1,'TENANT',$4,$5)`,
          [blockedSuccessorId, retryAggregate, eventType, tenantId, blockedSuccessorPayload],
        );
        const blockedClient = await requiredWorkerPool().connect();
        try {
          await blockedClient.query('BEGIN');
          const claimed = await blockedClient.query<{ event_id: string }>(
            'SELECT event_id FROM infra.claim_outbox_batch($1,100,60)',
            [`dead-schema-predecessor-${schemaIndex}-${randomUUID()}`],
          );
          expect(claimed.rows.map((row) => row.event_id)).not.toContain(blockedSuccessorId);
        } finally {
          await blockedClient.query('ROLLBACK');
          blockedClient.release();
        }
      }
      console.info(
        '[P02 T62 D05 event schema matrix]',
        JSON.stringify(
          d05EventTypes.map((eventType) => ({
            eventType,
            orderedDelivery: true,
            consumerDeduplication: true,
            retryToDeadLetter: true,
            tenantScoped: true,
            causationAndCorrelationPreserved: true,
          })),
        ),
      );
    }
  });

  it('serializes concurrent owner demotions so exactly one owner remains', async () => {
    const owners = await access.listMemberships(principalId, concurrencyTenantId);
    const firstOwner = owners.find((row) => row.principal_id === principalId);
    const secondOwner = owners.find((row) => row.principal_id === secondPrincipalId);
    if (!firstOwner || !secondOwner) throw new Error('Concurrent owner fixtures are missing');

    const attempts = await Promise.allSettled([
      access.replaceMembershipRoles(
        principalId,
        concurrencyTenantId,
        firstOwner.membership_id,
        Number(firstOwner.row_version),
        ['tenant_admin'],
        requestId,
      ),
      access.replaceMembershipRoles(
        secondPrincipalId,
        concurrencyTenantId,
        secondOwner.membership_id,
        Number(secondOwner.row_version),
        ['tenant_viewer'],
        requestId,
      ),
    ]);
    expect(attempts.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    const failure = attempts.find((result) => result.status === 'rejected');
    expect(failure).toMatchObject({ reason: { status: 409 } });
    const finalMemberships = await access.listMemberships(principalId, concurrencyTenantId);
    expect(
      finalMemberships.filter(
        (membership) =>
          membership.status === 'ACTIVE' && membership.role_keys.includes('tenant_owner'),
      ),
    ).toHaveLength(1);
  });

  it('orders concurrent D02 critical audit appends into a verifiable tenant chain', async () => {
    const writes = await Promise.all(
      Array.from({ length: 8 }, (_, index) =>
        access.createOrganization(
          principalId,
          tenantId,
          `Concurrent Audit ${index}-${randomUUID().slice(0, 8)}`,
          `concurrent-audit-${randomUUID()}`,
          requestId,
        ),
      ),
    );
    expect(new Set(writes.map((write) => write.resource.organization_id)).size).toBe(8);
    const readerSession = await sessions.create(roleTestPrincipalId);
    try {
      const verification = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/verify`, {
        headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
      });
      expect(verification.status).toBe(200);
      expect(await verification.json()).toMatchObject({ verified: true });
    } finally {
      await sessions.revoke(readerSession.sessionId);
    }
  });

  it('conceals tenant access without membership and rolls back writes when audit or outbox fails', async () => {
    await expect(
      access.createOrganization(
        principalId,
        unmemberTenantId,
        'Denied Org',
        randomUUID(),
        requestId,
      ),
    ).rejects.toMatchObject({ status: 404 });

    await executeAsRole(
      'fm_d11_append_owner',
      `REVOKE EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
       FROM fm_d02_runtime`,
    );
    auditAppendRevoked = true;
    await expect(
      access.createOrganization(principalId, tenantId, 'Audit Failure', randomUUID(), requestId),
    ).rejects.toThrow();
    const afterAuditFailure = await requiredInspectPool().query(
      `SELECT id FROM access.organization WHERE tenant_id = $1 AND name = 'Audit Failure'`,
      [tenantId],
    );
    expect(afterAuditFailure.rows).toEqual([]);
    await executeAsRole(
      'fm_d11_append_owner',
      `GRANT EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
       TO fm_d02_runtime`,
    );
    auditAppendRevoked = false;

    await executeAsRole(
      'fm_infra_api_owner',
      `REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
       FROM fm_d02_runtime`,
    );
    outboxEnqueueRevoked = true;
    const org = await access.listOrganizations(principalId, tenantId);
    const auditBefore = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM audit.audit_event WHERE scope_id = $1 AND event_type = 'workspace.created'`,
      [tenantId],
    );
    const outboxBefore = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM infra.outbox_event WHERE scope_id = $1 AND event_type = 'workspace.created'`,
      [tenantId],
    );
    await expect(
      access.createWorkspace(
        principalId,
        tenantId,
        org[0].organization_id,
        'Outbox Failure',
        null,
        randomUUID(),
        requestId,
      ),
    ).rejects.toThrow();
    const afterOutboxFailure = await requiredInspectPool().query(
      `SELECT id FROM access.workspace WHERE tenant_id = $1 AND name = 'Outbox Failure'`,
      [tenantId],
    );
    const auditAfter = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM audit.audit_event WHERE scope_id = $1 AND event_type = 'workspace.created'`,
      [tenantId],
    );
    const outboxAfter = await requiredInspectPool().query<{ count: string }>(
      `SELECT count(*) FROM infra.outbox_event WHERE scope_id = $1 AND event_type = 'workspace.created'`,
      [tenantId],
    );
    expect(afterOutboxFailure.rows).toEqual([]);
    expect(auditAfter.rows[0].count).toBe(auditBefore.rows[0].count);
    expect(outboxAfter.rows[0].count).toBe(outboxBefore.rows[0].count);
    await executeAsRole(
      'fm_infra_api_owner',
      `GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
       TO fm_d02_runtime`,
    );
    outboxEnqueueRevoked = false;
  });

  it('serializes concurrent tenant audit appends and verifies the resulting chain', async () => {
    const writes = await Promise.all(
      Array.from({ length: 8 }, (_, index) =>
        access.createOrganization(
          principalId,
          tenantId,
          `Concurrent Audit ${index}-${randomUUID().slice(0, 8)}`,
          `concurrent-audit-${randomUUID()}`,
          requestId,
        ),
      ),
    );
    expect(new Set(writes.map((write) => write.resource.organization_id)).size).toBe(8);

    const readerSession = await sessions.create(roleTestPrincipalId);
    try {
      const verification = await fetch(`${api}/api/v1/tenants/${tenantId}/audit/verify`, {
        headers: { cookie: `__Host-fm_session=${readerSession.sessionId}` },
      });
      expect(verification.status).toBe(200);
      expect(await verification.json()).toMatchObject({ verified: true });
    } finally {
      await sessions.revoke(readerSession.sessionId);
    }
  });
});
