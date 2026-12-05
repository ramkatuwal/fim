import { createHash, randomUUID } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const apiUrl = process.env.FIM_DATABASE_URL;
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const apiPool = apiUrl ? new Pool({ connectionString: apiUrl, max: 1 }) : undefined;
const migrationPool = migrationUrl
  ? new Pool({ connectionString: migrationUrl, max: 1 })
  : undefined;
const tenantId = randomUUID();
const principals = {
  owner: randomUUID(),
  editor: randomUUID(),
  viewer: randomUUID(),
  auditReader: randomUUID(),
  disabled: randomUUID(),
};
const roles = {
  owner: ['tenant_owner'],
  editor: ['tenant_editor'],
  viewer: ['tenant_viewer'],
  auditReader: ['audit_reader'],
  disabled: ['tenant_owner'],
} as const;

function requiredPool(pool: Pool | undefined, name: string): Pool {
  if (!pool) throw new Error(`${name} is required for Phase 01 foundation tests`);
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

describe('Phase 01 M1 permission and owner-command foundation', () => {
  beforeAll(async () => {
    const migration = requiredPool(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    await inTransaction(migration, async (client) => {
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      for (const [kind, principalId] of Object.entries(principals)) {
        await client.query(
          `INSERT INTO identity.principal(id, issuer, subject, status, display_name)
           VALUES ($1::uuid, 'https://p01-permissions.invalid', $2, $3, $4)`,
          [principalId, principalId, kind === 'disabled' ? 'DISABLED' : 'ACTIVE', `P01 ${kind}`],
        );
      }
      await client.query(
        `INSERT INTO access.tenant(id, slug, slug_key, display_name)
         VALUES ($1::uuid, 'p01-permissions', $2, 'P01 Permissions')`,
        [tenantId, `p01-${tenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES ($1::uuid)', [
        tenantId,
      ]);
      for (const [kind, principalId] of Object.entries(principals)) {
        const membership = await client.query<{ id: string }>(
          `INSERT INTO access.membership(tenant_id, principal_id)
           VALUES ($1::uuid, $2::uuid) RETURNING id`,
          [tenantId, principalId],
        );
        for (const roleKey of roles[kind as keyof typeof roles]) {
          await client.query(
            `INSERT INTO access.membership_role(tenant_id, membership_id, role_key, granted_by_ref)
             VALUES ($1::uuid, $2::uuid, $3, $4::uuid)`,
            [tenantId, membership.rows[0].id, roleKey, principals.owner],
          );
        }
      }
    });
  });

  afterAll(async () => {
    if (migrationPool) {
      await inTransaction(migrationPool, async (client) => {
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await client.query('SELECT pg_catalog.pg_advisory_xact_lock(2064334436, 1)');
        await client.query(
          `UPDATE physical.equipment_type_current SET type_version=1,assignable=true
            WHERE type_key='ROUTER'`,
        );
        await client.query(
          `DELETE FROM physical.equipment WHERE tenant_id=$1::uuid AND display_name='Historical Router'`,
          [tenantId],
        );
        await client.query('DELETE FROM access.membership_role WHERE tenant_id = $1::uuid', [
          tenantId,
        ]);
        await client.query('DELETE FROM access.membership WHERE tenant_id = $1::uuid', [tenantId]);
        await client.query('DELETE FROM access.tenant_access_guard WHERE tenant_id = $1::uuid', [
          tenantId,
        ]);
        await client.query('DELETE FROM access.tenant WHERE id = $1::uuid', [tenantId]);
        await client.query('DELETE FROM identity.principal WHERE id = ANY($1::uuid[])', [
          Object.values(principals),
        ]);
      });
    }
    await apiPool?.end();
    await migrationPool?.end();
  });

  it('uses the D02 database permission matrix for fixed tenant roles', async () => {
    const api = requiredPool(apiPool, 'FIM_DATABASE_URL');
    await inTransaction(api, async (client) => {
      await client.query('SET LOCAL ROLE fm_d02_runtime');
      const assertions = [
        [principals.owner, 'equipment.lifecycle', true],
        [principals.owner, 'role.assign', true],
        [principals.editor, 'equipment.install', true],
        [principals.editor, 'equipment.lifecycle', false],
        [principals.viewer, 'site.read', true],
        [principals.viewer, 'site.create', false],
        [principals.auditReader, 'audit.tenant.read', true],
        [principals.auditReader, 'equipment.read', false],
        [principals.disabled, 'equipment.read', false],
      ] as const;

      for (const [principalId, permission, expected] of assertions) {
        await client.query("SELECT set_config('app.principal_id', $1, true)", [principalId]);
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        const result = await client.query<{ authorized: boolean }>(
          `SELECT access.authorize_tenant_permission($1::uuid, $2::uuid, $3) AS authorized`,
          [tenantId, principalId, permission],
        );
        expect(result.rows[0]?.authorized).toBe(expected);
      }
    });
  });

  it('denies missing, mismatched, and cross-tenant request context', async () => {
    const api = requiredPool(apiPool, 'FIM_DATABASE_URL');
    await inTransaction(api, async (client) => {
      await client.query('SET LOCAL ROLE fm_d02_runtime');
      await client.query("SELECT set_config('app.principal_id', $1, true)", [principals.owner]);
      await client.query("SELECT set_config('app.tenant_id', '', true)");
      const missingTenant = await client.query<{ authorized: boolean }>(
        'SELECT access.authorize_tenant_permission($1::uuid, $2::uuid, $3) AS authorized',
        [tenantId, principals.owner, 'equipment.read'],
      );
      expect(missingTenant.rows[0]?.authorized).toBe(false);

      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const mismatchedPrincipal = await client.query<{ authorized: boolean }>(
        'SELECT access.authorize_tenant_permission($1::uuid, $2::uuid, $3) AS authorized',
        [tenantId, principals.editor, 'equipment.read'],
      );
      expect(mismatchedPrincipal.rows[0]?.authorized).toBe(false);

      const otherTenant = randomUUID();
      const crossTenant = await client.query<{ authorized: boolean }>(
        'SELECT access.authorize_tenant_permission($1::uuid, $2::uuid, $3) AS authorized',
        [otherTenant, principals.owner, 'equipment.read'],
      );
      expect(crossTenant.rows[0]?.authorized).toBe(false);
    });
  });

  it('forces RLS on all tenant-owned D03/D04 inventory tables', async () => {
    const inspector = requiredPool(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    const policies = await inspector.query<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(
      `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
         FROM pg_class AS c
        WHERE c.oid = ANY(ARRAY[
          'geospatial.place'::regclass,
          'physical.site'::regclass,
          'physical.location'::regclass,
          'physical.support_asset'::regclass,
          'physical.equipment'::regclass,
          'physical.equipment_installation'::regclass,
          'physical.physical_port'::regclass,
          'physical.equipment_replacement'::regclass,
          'physical.port_replacement'::regclass,
          'physical.connectivity_clearance'::regclass
        ])
        ORDER BY c.relname`,
    );
    expect(policies.rows).toHaveLength(10);
    expect(policies.rows.every((row) => row.relrowsecurity && row.relforcerowsecurity)).toBe(true);
  });

  it('seeds an immutable equipment-type catalog with a reproducible release digest', async () => {
    const inspector = requiredPool(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    const result = await inspector.query<{
      type_count: number;
      assignable_count: number;
      digest_matches: boolean;
    }>(
      `WITH canonical AS (
         SELECT pg_catalog.string_agg(
           v.type_key || E'\\t' || v.type_version::text || E'\\t' || v.display_name || E'\\t' ||
           v.category || E'\\t' || v.capabilities::text || E'\\t' || v.description,
           E'\\n' ORDER BY v.type_key, v.type_version
         ) AS payload
           FROM physical.equipment_type_version AS v
          WHERE v.catalog_version = 1
       )
       SELECT count(v.type_key)::integer AS type_count,
              count(c.type_key)::integer AS assignable_count,
              r.content_digest = extensions.digest(convert_to(canonical.payload, 'UTF8'), 'sha256') AS digest_matches
         FROM physical.equipment_type_catalog_release AS r
         CROSS JOIN canonical
         LEFT JOIN physical.equipment_type_version AS v ON v.catalog_version = r.catalog_version
         LEFT JOIN physical.equipment_type_current AS c ON c.type_key = v.type_key AND c.assignable
        WHERE r.catalog_version = 1
        GROUP BY r.content_digest, canonical.payload`,
    );
    expect(result.rows).toEqual([{ type_count: 12, assignable_count: 12, digest_matches: true }]);

    const releaseTwoDigest = createHash('sha256')
      .update('ROUTER\t2\tRouter v2\tACTIVE\t{}\tTest catalog release version 2')
      .digest();
    const client = await inspector.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      await client.query("SELECT set_config('app.principal_id', $1, true)", [principals.owner]);
      await client.query('SELECT pg_catalog.pg_advisory_xact_lock(2064334436, 1)');
      const equipment = await client.query<{ id: string }>(
        `INSERT INTO physical.equipment(tenant_id,equipment_type_key,equipment_type_version,display_name)
         VALUES($1,'ROUTER',1,'Historical Router') RETURNING id`,
        [tenantId],
      );
      await client.query(
        `INSERT INTO physical.equipment_type_catalog_release(catalog_version,published_at,content_digest)
         VALUES(2,clock_timestamp(),$1::bytea)`,
        [releaseTwoDigest],
      );
      await client.query(
        `INSERT INTO physical.equipment_type_version(
           type_key,type_version,display_name,category,capabilities,description,catalog_version)
         VALUES('ROUTER',2,'Router v2','ACTIVE','{}'::jsonb,'Test catalog release version 2',2)`,
      );
      await client.query(
        `UPDATE physical.equipment_type_current SET type_version=2,assignable=true
          WHERE type_key='ROUTER'`,
      );
      await client.query('SET LOCAL ROLE fm_d04_command_owner');
      const beforeDeprecation = await client.query<{ resource: Record<string, unknown> }>(
        'SELECT physical.get_equipment($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principals.owner, equipment.rows[0].id],
      );
      expect(beforeDeprecation.rows[0].resource).toMatchObject({
        equipmentTypeKey: 'ROUTER',
        equipmentTypeVersion: 1,
      });
      const currentRouter = await client.query<{
        display_name: string;
        type_version: number;
        catalog_version: number;
      }>(
        `SELECT v.display_name,c.type_version,v.catalog_version
           FROM physical.equipment_type_current c
           JOIN physical.equipment_type_version v
             ON v.type_key=c.type_key AND v.type_version=c.type_version
          WHERE c.type_key='ROUTER' AND c.assignable`,
      );
      expect(currentRouter.rows).toEqual([
        { display_name: 'Router v2', type_version: 2, catalog_version: 2 },
      ]);

      await client.query('RESET ROLE');
      await client.query(
        `UPDATE physical.equipment_type_current SET assignable=false
          WHERE type_key='ROUTER' AND type_version=2`,
      );
      await client.query('SET LOCAL ROLE fm_d04_command_owner');
      const typesAfterDeprecation = await client.query<{ resource: Record<string, unknown> }>(
        'SELECT physical.list_equipment_types($1::uuid,$2::uuid) AS resource',
        [tenantId, principals.owner],
      );
      expect(typesAfterDeprecation.rows.map((row) => row.resource.typeKey)).not.toContain('ROUTER');
      const historicalResolution = await client.query<{
        equipment_type_version: number;
        display_name: string;
        catalog_version: number;
      }>(
        `SELECT e.equipment_type_version,v.display_name,v.catalog_version
           FROM physical.equipment e
           JOIN physical.equipment_type_version v
             ON v.type_key=e.equipment_type_key AND v.type_version=e.equipment_type_version
          WHERE e.tenant_id=$1 AND e.id=$2`,
        [tenantId, equipment.rows[0].id],
      );
      expect(historicalResolution.rows).toEqual([
        { equipment_type_version: 1, display_name: 'Router', catalog_version: 1 },
      ]);
    } finally {
      await client.query('ROLLBACK').catch(() => undefined);
      client.release();
    }
  });

  it('prevents API/runtime roles from reading or writing D03/D04 tables or assuming command-owner roles', async () => {
    const api = requiredPool(apiPool, 'FIM_DATABASE_URL');
    for (const [role, readSql, insertSql, updateSql, deleteSql] of [
      [
        'fm_d03_runtime',
        'SELECT id FROM geospatial.place',
        `INSERT INTO geospatial.place(tenant_id, name, name_key, kind)
         VALUES ($1::uuid, 'Denied', 'denied', 'OTHER')`,
        `UPDATE geospatial.place SET name = 'Denied' WHERE tenant_id = $1::uuid`,
        'DELETE FROM geospatial.place',
      ],
      [
        'fm_d04_runtime',
        'SELECT id FROM physical.site',
        `INSERT INTO physical.site(tenant_id, site_code, site_code_key, name, name_key)
         VALUES ($1::uuid, 'denied', 'denied', 'Denied', 'denied')`,
        `UPDATE physical.site SET name = 'Denied' WHERE tenant_id = $1::uuid`,
        'DELETE FROM physical.site',
      ],
    ] as const) {
      await inTransaction(api, async (client) => {
        await client.query(`SET LOCAL ROLE ${role}`);
        for (const sql of [readSql, insertSql, updateSql, deleteSql]) {
          await client.query('SAVEPOINT denied_dml');
          await expect(
            client.query(sql, sql.includes('$1') ? [tenantId] : []),
          ).rejects.toMatchObject({
            code: '42501',
          });
          await client.query('ROLLBACK TO SAVEPOINT denied_dml');
          await client.query('RELEASE SAVEPOINT denied_dml');
        }
      });
    }

    await inTransaction(api, async (client) => {
      await client.query('SAVEPOINT owner_role_escalation');
      await expect(client.query('SET LOCAL ROLE fm_d04_command_owner')).rejects.toMatchObject({
        code: '42501',
      });
      await client.query('ROLLBACK TO SAVEPOINT owner_role_escalation');
      await client.query('RELEASE SAVEPOINT owner_role_escalation');
    });

    await inTransaction(api, async (client) => {
      await client.query('SET LOCAL ROLE fm_d02_runtime');
      await client.query('SAVEPOINT permission_matrix_read');
      await expect(client.query('SELECT * FROM access.role_permission')).rejects.toMatchObject({
        code: '42501',
      });
      await client.query('ROLLBACK TO SAVEPOINT permission_matrix_read');
      await client.query('RELEASE SAVEPOINT permission_matrix_read');
      await client.query('SAVEPOINT permission_matrix_write');
      await expect(
        client.query("UPDATE access.permission_definition SET description = 'tampered'"),
      ).rejects.toMatchObject({ code: '42501' });
      await client.query('ROLLBACK TO SAVEPOINT permission_matrix_write');
      await client.query('RELEASE SAVEPOINT permission_matrix_write');
    });

    const inspector = requiredPool(migrationPool, 'FIM_MIGRATION_DATABASE_URL');
    const privileges = await inspector.query<{
      d03_select: boolean;
      d04_select: boolean;
      private_execute: boolean;
      d03_command_create: boolean;
      d04_command_create: boolean;
      d03_idempotency_private: boolean;
      d04_idempotency_private: boolean;
      d04_owner_acl_clean: boolean;
      api_not_d04_command_member: boolean;
      d01_read_create: boolean;
      d02_authz_create: boolean;
    }>(
      `SELECT has_table_privilege('fm_d03_runtime', 'geospatial.place', 'SELECT') AS d03_select,
              has_table_privilege('fm_d04_runtime', 'physical.site', 'SELECT') AS d04_select,
              has_function_privilege('fm_d04_runtime', 'physical._assert_authorized(uuid,uuid,text)', 'EXECUTE') AS private_execute,
              has_schema_privilege('fm_d03_command_owner', 'geospatial', 'CREATE') AS d03_command_create,
              has_schema_privilege('fm_d04_command_owner', 'physical', 'CREATE') AS d04_command_create,
              has_function_privilege('fm_d03_runtime', 'geospatial._reserve_command(uuid,uuid,text,text,bytea,integer)', 'EXECUTE') AS d03_idempotency_private,
              has_function_privilege('fm_d04_runtime', 'physical._reserve_command(uuid,uuid,text,text,bytea,integer)', 'EXECUTE') AS d04_idempotency_private,
              NOT EXISTS (
                SELECT 1 FROM unnest(ARRAY[
                  'physical.site','physical.location','physical.support_asset','physical.equipment',
                  'physical.equipment_installation','physical.physical_port','physical.equipment_replacement',
                  'physical.port_replacement','physical.connectivity_clearance',
                  'physical.equipment_type_version','physical.equipment_type_current',
                  'physical.equipment_type_catalog_release'
                ]::text[]) AS owned(table_name)
                WHERE has_table_privilege('fm_api_login', owned.table_name, 'SELECT,INSERT,UPDATE,DELETE')
                   OR has_table_privilege('fm_d04_runtime', owned.table_name, 'SELECT,INSERT,UPDATE,DELETE')
              ) AS d04_owner_acl_clean,
              NOT pg_has_role('fm_api_login', 'fm_d04_command_owner', 'MEMBER') AS api_not_d04_command_member,
              has_schema_privilege('fm_d01_read_owner', 'identity', 'CREATE') AS d01_read_create,
              has_schema_privilege('fm_d02_authz_owner', 'access', 'CREATE') AS d02_authz_create`,
    );
    expect(privileges.rows[0]).toEqual({
      d03_select: false,
      d04_select: false,
      private_execute: false,
      d03_command_create: false,
      d04_command_create: false,
      d03_idempotency_private: false,
      d04_idempotency_private: false,
      d04_owner_acl_clean: true,
      api_not_d04_command_member: true,
      d01_read_create: false,
      d02_authz_create: false,
    });
  });
});
