import { randomUUID } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const connectionString = process.env.FIM_DATABASE_URL;
const migrationConnectionString = process.env.FIM_MIGRATION_DATABASE_URL;
const pool = connectionString ? new Pool({ connectionString, max: 1 }) : undefined;
const workerConnectionString = process.env.FIM_WORKER_DATABASE_URL;
const workerPool = workerConnectionString
  ? new Pool({ connectionString: workerConnectionString, max: 1 })
  : undefined;
const migrationPool = migrationConnectionString
  ? new Pool({ connectionString: migrationConnectionString, max: 1 })
  : undefined;

function requiredMigrationPool(): Pool {
  if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required for RLS fixtures');
  return migrationPool;
}
let client: PoolClient;
const tenantA = randomUUID();
const tenantB = randomUUID();

describe('database least privilege and tenant RLS', () => {
  beforeAll(async () => {
    if (!pool) throw new Error('FIM_DATABASE_URL is required for integration tests');
    if (!workerPool)
      throw new Error('FIM_WORKER_DATABASE_URL is required for worker privilege tests');
    if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required for RLS fixtures');
    await seedTenantFixtures();
    client = await pool.connect();
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE fm_d02_runtime');
  });

  afterAll(async () => {
    if (client) {
      await client.query('ROLLBACK');
      client.release();
    }
    await pool?.end();
    await workerPool?.end();
    await removeTenantFixtures();
    await migrationPool?.end();
  });

  it('denies tenant reads with no tenant context', async () => {
    const result = await client.query('SELECT id FROM access.tenant');
    expect(result.rows).toEqual([]);
  });

  it('does not expose rows for an unrecognized tenant context', async () => {
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [
      '00000000-0000-4000-8000-000000000001',
    ]);
    const result = await client.query('SELECT id FROM access.tenant');
    expect(result.rows).toEqual([]);
  });

  it('prevents reads and writes crossing tenant context, then resets context on pool reuse', async () => {
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantA]);
    const visibleA = await client.query<{ id: string }>('SELECT id FROM access.tenant ORDER BY id');
    expect(visibleA.rows.map((row) => row.id)).toEqual([tenantA]);
    const crossRead = await client.query(
      'SELECT id FROM access.organization WHERE tenant_id = $1',
      [tenantB],
    );
    expect(crossRead.rows).toEqual([]);

    await client.query('SAVEPOINT cross_tenant_write');
    await expect(
      client.query(
        `INSERT INTO access.organization(tenant_id, name, name_key)
         VALUES ($1, 'Forbidden', 'forbidden')`,
        [tenantB],
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await client.query('ROLLBACK TO SAVEPOINT cross_tenant_write');

    await client.query('COMMIT');
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE fm_d02_runtime');
    const afterRelease = await client.query('SELECT id FROM access.tenant');
    expect(afterRelease.rows).toEqual([]);

    await client.query('SAVEPOINT row_security_bypass');
    await client.query('SET LOCAL row_security = off');
    await expect(client.query('SELECT id FROM access.tenant')).rejects.toMatchObject({
      code: '42501',
    });
    await client.query('ROLLBACK TO SAVEPOINT row_security_bypass');

    await client.query('SAVEPOINT owner_role_escalation');
    await expect(client.query('SET LOCAL ROLE fm_schema_owner')).rejects.toMatchObject({
      code: '42501',
    });
    await client.query('ROLLBACK TO SAVEPOINT owner_role_escalation');
  });

  it('keeps the API login role from bypassing row-level security', async () => {
    const result = await client.query(
      "SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = 'fm_api_login'",
    );
    expect(result.rows).toEqual([{ rolbypassrls: false, rolsuper: false }]);
    const policies = await client.query<{ relrowsecurity: boolean; relforcerowsecurity: boolean }>(
      `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
       WHERE oid = ANY(ARRAY[
         'access.tenant'::regclass,
         'access.organization'::regclass,
         'access.workspace'::regclass,
         'access.membership'::regclass,
         'access.membership_role'::regclass,
         'access.tenant_access_guard'::regclass
       ])`,
    );
    expect(policies.rows).toHaveLength(6);
    expect(policies.rows.every((row) => row.relrowsecurity && row.relforcerowsecurity)).toBe(true);
  });

  it('cannot create tenant roots outside the D02 provisioning contract', async () => {
    await client.query('SAVEPOINT tenant_root_write');
    await expect(
      client.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name)
         VALUES ($1::uuid, 'direct-write', 'direct-write', 'Forbidden')`,
        [randomUUID()],
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await client.query('ROLLBACK TO SAVEPOINT tenant_root_write');
  });

  it('does not allow the runtime role to create database objects', async () => {
    await expect(
      client.query('CREATE TABLE access.runtime_must_not_ddl (id integer)'),
    ).rejects.toMatchObject({
      code: '42501',
    });
  });

  it('confines the worker login to narrow outbox and inbox functions', async () => {
    if (!workerPool) throw new Error('FIM_WORKER_DATABASE_URL is required');
    await expect(workerPool.query('SELECT * FROM access.membership')).rejects.toMatchObject({
      code: '42501',
    });
    await expect(workerPool.query('SELECT * FROM audit.audit_event')).rejects.toMatchObject({
      code: '42501',
    });
    await expect(workerPool.query('SELECT * FROM infra.outbox_event')).rejects.toMatchObject({
      code: '42501',
    });
    await expect(
      workerPool.query('SELECT * FROM infra.claim_outbox_batch($1, 1, 5)', ['privilege-smoke']),
    ).resolves.toBeDefined();
  });

  async function seedTenantFixtures(): Promise<void> {
    const fixtureClient = await requiredMigrationPool().connect();
    try {
      await fixtureClient.query('BEGIN');
      await fixtureClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantA]);
      await fixtureClient.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name) VALUES ($1, 'rls-a', 'rls-a', 'RLS A')`,
        [tenantA],
      );
      await fixtureClient.query(
        `INSERT INTO access.organization(tenant_id, name, name_key) VALUES ($1, 'A Org', 'a org')`,
        [tenantA],
      );
      await fixtureClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantB]);
      await fixtureClient.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name) VALUES ($1, 'rls-b', 'rls-b', 'RLS B')`,
        [tenantB],
      );
      await fixtureClient.query(
        `INSERT INTO access.organization(tenant_id, name, name_key) VALUES ($1, 'B Org', 'b org')`,
        [tenantB],
      );
      await fixtureClient.query('COMMIT');
    } catch (error) {
      await fixtureClient.query('ROLLBACK');
      throw error;
    } finally {
      fixtureClient.release();
    }
  }

  async function removeTenantFixtures(): Promise<void> {
    if (!migrationPool) return;
    const fixtureClient = await migrationPool.connect();
    try {
      await fixtureClient.query('BEGIN');
      for (const tenantId of [tenantA, tenantB]) {
        await fixtureClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await fixtureClient.query('DELETE FROM access.organization WHERE tenant_id = $1', [
          tenantId,
        ]);
        await fixtureClient.query('DELETE FROM access.tenant WHERE id = $1', [tenantId]);
      }
      await fixtureClient.query('COMMIT');
    } catch (error) {
      await fixtureClient.query('ROLLBACK');
      throw error;
    } finally {
      fixtureClient.release();
    }
  }
});
