import { randomUUID } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const enabled = process.env.TEST_PHASE === 'p02';
const apiPool = enabled
  ? new Pool({ connectionString: process.env.FIM_DATABASE_URL, max: 1 })
  : undefined;
const migrationPool = enabled
  ? new Pool({ connectionString: process.env.FIM_MIGRATION_DATABASE_URL, max: 1 })
  : undefined;
const tenantId = randomUUID();
const principals = {
  owner: randomUUID(),
  admin: randomUUID(),
  editor: randomUUID(),
  viewer: randomUUID(),
  auditReader: randomUUID(),
};
const roleByActor = {
  owner: 'tenant_owner',
  admin: 'tenant_admin',
  editor: 'tenant_editor',
  viewer: 'tenant_viewer',
  auditReader: 'audit_reader',
} as const;

function required(pool: Pool | undefined, label: string): Pool {
  if (!pool) throw new Error(`${label} is required for P02 foundation integration tests`);
  return pool;
}

async function inTransaction<T>(pool: Pool, work: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function inRollback<T>(pool: Pool, work: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    return await work(client);
  } finally {
    await client.query('ROLLBACK').catch(() => undefined);
    client.release();
  }
}

describe.skipIf(!enabled)('P02 M1 D05 foundation', () => {
  beforeAll(async () => {
    const migration = required(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    await inTransaction(migration, async (client) => {
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      for (const [actor, principalId] of Object.entries(principals)) {
        await client.query(
          `INSERT INTO identity.principal(id, issuer, subject, status, display_name)
           VALUES ($1::uuid, 'https://p02-foundation.invalid', $2, 'ACTIVE', $3)`,
          [principalId, principalId, `P02 ${actor}`],
        );
      }
      await client.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name)
         VALUES ($1::uuid, 'p02-foundation', $2, 'P02 Foundation')`,
        [tenantId, `p02-${tenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES ($1::uuid)', [
        tenantId,
      ]);
      for (const [actor, principalId] of Object.entries(principals)) {
        const membership = await client.query<{ id: string }>(
          `INSERT INTO access.membership(tenant_id, principal_id)
           VALUES ($1::uuid,$2::uuid) RETURNING id`,
          [tenantId, principalId],
        );
        await client.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES ($1::uuid,$2::uuid,$3,$4::uuid)`,
          [
            tenantId,
            membership.rows[0]?.id,
            roleByActor[actor as keyof typeof roleByActor],
            principals.owner,
          ],
        );
      }
    });
  });

  afterAll(async () => {
    if (migrationPool) {
      await inTransaction(migrationPool, async (client) => {
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await client.query('DELETE FROM fiber.topology_revision_shard WHERE tenant_id=$1::uuid', [
          tenantId,
        ]);
        await client.query('DELETE FROM access.membership_role WHERE tenant_id=$1::uuid', [
          tenantId,
        ]);
        await client.query('DELETE FROM access.membership WHERE tenant_id=$1::uuid', [tenantId]);
        await client.query('DELETE FROM access.tenant_access_guard WHERE tenant_id=$1::uuid', [
          tenantId,
        ]);
        await client.query('DELETE FROM access.tenant WHERE id=$1::uuid', [tenantId]);
        await client.query('DELETE FROM identity.principal WHERE id=ANY($1::uuid[])', [
          Object.values(principals),
        ]);
      });
    }
    await apiPool?.end();
    await migrationPool?.end();
  });

  it('bootstraps only the D05 runtime role to API login', async () => {
    const migration = required(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    const result = await migration.query<{ runtime_member: boolean; owner_member: boolean }>(
      `SELECT pg_catalog.pg_has_role('fm_api_login','fm_d05_runtime','MEMBER') AS runtime_member,
              pg_catalog.pg_has_role('fm_api_login','fm_d05_command_owner','MEMBER') AS owner_member`,
    );
    expect(result.rows[0]).toEqual({ runtime_member: true, owner_member: false });
  });

  it('keeps D05 base tables unavailable to runtime and grants no internal helper execution', async () => {
    const migration = required(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    const result = await migration.query<{
      can_select: boolean;
      can_insert: boolean;
      can_bump: boolean;
      rls: boolean;
      forced: boolean;
    }>(
      `SELECT has_table_privilege('fm_d05_runtime','fiber.topology_revision_shard','SELECT') AS can_select,
              has_table_privilege('fm_d05_runtime','fiber.topology_revision_shard','INSERT') AS can_insert,
              has_function_privilege('fm_d05_runtime','fiber.bump_topology_revisions(uuid,uuid[])','EXECUTE') AS can_bump,
              c.relrowsecurity AS rls, c.relforcerowsecurity AS forced
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='fiber' AND c.relname='topology_revision_shard'`,
    );
    expect(result.rows[0]).toEqual({
      can_select: false,
      can_insert: false,
      can_bump: false,
      rls: true,
      forced: true,
    });
  });

  it('applies tenant RLS to command-owner writes and permits only matching tenant context', async () => {
    const migration = required(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    await expect(
      inRollback(migration, async (client) => {
        await client.query('SET LOCAL ROLE fm_d05_command_owner');
        await client.query("SELECT set_config('app.tenant_id', '', true)");
        await client.query(
          'INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id) VALUES ($1::uuid, 11)',
          [tenantId],
        );
      }),
    ).rejects.toMatchObject({ code: '42501' });

    await expect(
      inRollback(migration, async (client) => {
        await client.query('SET LOCAL ROLE fm_d05_command_owner');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await client.query(
          'INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id) VALUES ($1::uuid, 11)',
          [tenantId],
        );
        const crossTenant = await client.query(
          'INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id) VALUES ($1::uuid, 12)',
          [randomUUID()],
        );
        return crossTenant.rowCount;
      }),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('enforces the approved fixed-role D05 permission matrix through D02', async () => {
    const api = required(apiPool, 'FIM_DATABASE_URL');
    await inTransaction(api, async (client) => {
      await client.query('SET LOCAL ROLE fm_d02_runtime');
      const cases = [
        [principals.owner, 'fiber.cable.lifecycle', true],
        [principals.admin, 'fiber.splitter.manage', true],
        [principals.editor, 'fiber.cable.create', true],
        [principals.editor, 'fiber.connect', true],
        [principals.editor, 'fiber.cable.lifecycle', false],
        [principals.viewer, 'fiber.trace', true],
        [principals.viewer, 'fiber.connect', false],
        [principals.auditReader, 'fiber.read', false],
      ] as const;
      for (const [principalId, permission, expected] of cases) {
        await client.query("SELECT set_config('app.principal_id', $1, true)", [principalId]);
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        const result = await client.query<{ authorized: boolean }>(
          'SELECT access.authorize_tenant_permission($1::uuid,$2::uuid,$3) AS authorized',
          [tenantId, principalId, permission],
        );
        expect(result.rows[0]?.authorized).toBe(expected);
      }
    });
  });
});
