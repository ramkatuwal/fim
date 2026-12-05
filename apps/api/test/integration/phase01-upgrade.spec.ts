import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { copyFile, mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

const phase01 = process.env.TEST_PHASE === 'p01';
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const apiUrl = process.env.FIM_DATABASE_URL;
const upgradeDatabase = `fibermap_p01_upgrade_${randomUUID().replaceAll('-', '').slice(0, 12)}`;
const upgradePrincipalId = randomUUID();

describe.skipIf(!phase01)('Phase 01 upgrade rehearsal from Phase 00 migration 015', () => {
  it('preserves Phase 00 rows while applying migrations 016-024', async () => {
    if (!migrationUrl || !apiUrl) throw new Error('Isolated P01 database URLs are required');
    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    if (!adminPassword)
      throw new Error('POSTGRES_ADMIN_PASSWORD is required for upgrade rehearsal');

    const adminUrl = new URL(apiUrl);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    adminUrl.pathname = '/postgres';
    const adminPool = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    const upgradeUrl = new URL(migrationUrl);
    upgradeUrl.pathname = `/${upgradeDatabase}`;
    const upgradeMigrationUrl = upgradeUrl.toString();
    const upgradePool = new Pool({ connectionString: upgradeMigrationUrl, max: 1 });
    const upgradeAdminUrl = new URL(adminUrl);
    upgradeAdminUrl.pathname = `/${upgradeDatabase}`;
    const upgradeAdminPool = new Pool({ connectionString: upgradeAdminUrl.toString(), max: 1 });
    const migrationDirectory = await mkdtemp(join(tmpdir(), 'fibermap-p01-upgrade-migrations-'));

    try {
      const existing = await adminPool.query<{ exists: boolean }>(
        'SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1) AS exists',
        [upgradeDatabase],
      );
      if (existing.rows[0]?.exists)
        throw new Error('Upgrade rehearsal database name is already in use');
      await adminPool.query(
        `CREATE DATABASE ${upgradeDatabase} OWNER fm_schema_owner ENCODING 'UTF8' TEMPLATE template0`,
      );
      await adminPool.query(`REVOKE ALL ON DATABASE ${upgradeDatabase} FROM PUBLIC`);
      await adminPool.query(
        `GRANT CONNECT ON DATABASE ${upgradeDatabase} TO fm_schema_owner, fm_migrator, fm_api_login, fm_worker_login`,
      );

      await upgradeAdminPool.query(`CREATE SCHEMA identity AUTHORIZATION fm_schema_owner`);
      await upgradeAdminPool.query(`CREATE SCHEMA access AUTHORIZATION fm_schema_owner`);
      await upgradeAdminPool.query(`CREATE SCHEMA audit AUTHORIZATION fm_schema_owner`);
      await upgradeAdminPool.query(`CREATE SCHEMA platform AUTHORIZATION fm_schema_owner`);
      await upgradeAdminPool.query(`CREATE SCHEMA infra AUTHORIZATION fm_schema_owner`);
      await upgradeAdminPool.query(`CREATE SCHEMA extensions AUTHORIZATION fm_schema_owner`);
      await upgradeAdminPool.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
      await upgradeAdminPool.query('CREATE EXTENSION postgis');
      await upgradeAdminPool.query('CREATE EXTENSION pgcrypto WITH SCHEMA extensions');
      await upgradeAdminPool.query(
        `GRANT USAGE ON SCHEMA extensions TO fm_d11_append_owner, fm_d11_read_owner`,
      );

      const sourceMigrations = resolve(process.cwd(), '../../db/migrations');
      const migrationFiles = (await readdir(sourceMigrations))
        .filter((name) => /^\d{3}-.*\.sql$/.test(name) && Number(name.slice(0, 3)) <= 15)
        .sort();
      expect(migrationFiles).toHaveLength(15);
      for (const file of migrationFiles) {
        await copyFile(join(sourceMigrations, file), join(migrationDirectory, file));
      }

      const baseEnvironment: NodeJS.ProcessEnv = {
        ...process.env,
        FIM_MIGRATION_DATABASE_URL: upgradeMigrationUrl,
        FIM_MIGRATIONS_DIR: migrationDirectory,
      };
      execFileSync('sh', ['../../scripts/migrate.sh'], {
        cwd: process.cwd(),
        env: baseEnvironment,
        encoding: 'utf8',
        timeout: 180000,
      });

      const tenantId = randomUUID();
      const organizationId = randomUUID();
      const workspaceId = randomUUID();
      await upgradePool.query('BEGIN');
      try {
        await upgradePool.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await upgradePool.query(
          `INSERT INTO access.tenant(id, slug, slug_key, display_name)
           VALUES ($1::uuid, 'upgrade-tenant', $2, 'Upgrade Tenant')`,
          [tenantId, `upgrade-${tenantId.slice(0, 8)}`],
        );
        await upgradePool.query(
          'INSERT INTO access.tenant_access_guard(tenant_id) VALUES ($1::uuid)',
          [tenantId],
        );
        await upgradePool.query(
          `INSERT INTO identity.principal(id,issuer,subject,display_name)
           VALUES($1::uuid,'https://p01-upgrade.invalid',$1,'Upgrade Owner')`,
          [upgradePrincipalId],
        );
        const membership = await upgradePool.query<{ id: string }>(
          `INSERT INTO access.membership(tenant_id,principal_id)
           VALUES($1::uuid,$2::uuid) RETURNING id`,
          [tenantId, upgradePrincipalId],
        );
        await upgradePool.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`,
          [tenantId, membership.rows[0].id, upgradePrincipalId],
        );
        await upgradePool.query(
          `INSERT INTO access.organization(tenant_id, id, name, name_key)
           VALUES ($1::uuid, $2::uuid, 'Preserved Organization', 'preserved organization')`,
          [tenantId, organizationId],
        );
        await upgradePool.query(
          `INSERT INTO access.workspace(tenant_id, id, organization_id, name, name_key)
           VALUES ($1::uuid, $2::uuid, $3::uuid, 'Preserved Workspace', 'preserved workspace')`,
          [tenantId, workspaceId, organizationId],
        );
        await upgradePool.query('COMMIT');
      } catch (error) {
        await upgradePool.query('ROLLBACK').catch(() => undefined);
        throw error;
      }

      await copyFile(
        join(sourceMigrations, '016-phase-01-d02-permission-contract.sql'),
        join(migrationDirectory, '016-phase-01-d02-permission-contract.sql'),
      );
      await adminPool.query('ALTER ROLE fm_d03_runtime RENAME TO fm_d03_runtime_missing_test');
      let missingRoleFailure = '';
      try {
        execFileSync('sh', ['../../scripts/migrate.sh'], {
          cwd: process.cwd(),
          env: baseEnvironment,
          encoding: 'utf8',
          timeout: 120000,
        });
      } catch (error) {
        const details = error as { stdout?: string | Buffer; stderr?: string | Buffer };
        missingRoleFailure = `${details.stdout?.toString() ?? ''}\n${details.stderr?.toString() ?? ''}`;
      } finally {
        await adminPool.query('ALTER ROLE fm_d03_runtime_missing_test RENAME TO fm_d03_runtime');
      }
      expect(missingRoleFailure).toContain('Phase 01 role bootstrap is incomplete');

      const fullEnvironment: NodeJS.ProcessEnv = {
        ...process.env,
        FIM_MIGRATION_DATABASE_URL: upgradeMigrationUrl,
      };
      delete fullEnvironment.FIM_MIGRATIONS_DIR;
      execFileSync('sh', ['../../scripts/migrate.sh'], {
        cwd: process.cwd(),
        env: fullEnvironment,
        encoding: 'utf8',
        timeout: 180000,
      });

      await upgradePool.query('BEGIN');
      await upgradePool.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const preserved = await upgradePool.query<{
        organization_name: string;
        workspace_name: string;
      }>(
        `SELECT o.name AS organization_name, w.name AS workspace_name
           FROM access.organization AS o
           JOIN access.workspace AS w
             ON w.tenant_id = o.tenant_id AND w.organization_id = o.id
          WHERE o.tenant_id = $1::uuid AND o.id = $2::uuid AND w.id = $3::uuid`,
        [tenantId, organizationId, workspaceId],
      );
      await upgradePool.query('COMMIT');
      expect(preserved.rows).toEqual([
        { organization_name: 'Preserved Organization', workspace_name: 'Preserved Workspace' },
      ]);

      const phase01Objects = await upgradePool.query<{
        place_exists: boolean;
        site_exists: boolean;
        permission_count: number;
        d03_command_create: boolean;
        d04_command_create: boolean;
        d01_read_create: boolean;
        d02_authz_create: boolean;
      }>(
        `SELECT to_regclass('geospatial.place') IS NOT NULL AS place_exists,
                to_regclass('physical.site') IS NOT NULL AS site_exists,
                (SELECT count(*)::integer FROM access.permission_definition
                  WHERE permission_key = 'equipment.read') AS permission_count,
                has_schema_privilege('fm_d03_command_owner', 'geospatial', 'CREATE') AS d03_command_create,
                has_schema_privilege('fm_d04_command_owner', 'physical', 'CREATE') AS d04_command_create,
                has_schema_privilege('fm_d01_read_owner', 'identity', 'CREATE') AS d01_read_create,
                has_schema_privilege('fm_d02_authz_owner', 'access', 'CREATE') AS d02_authz_create`,
      );
      expect(phase01Objects.rows[0]).toEqual({
        place_exists: true,
        site_exists: true,
        permission_count: 1,
        d03_command_create: false,
        d04_command_create: false,
        d01_read_create: false,
        d02_authz_create: false,
      });
      const migrations = await upgradePool.query<{ count: number }>(
        `SELECT count(*)::integer AS count FROM infra.schema_migrations
          WHERE name ~ '^(00[1-9]|01[0-9]|02[0-4])-'
        `,
      );
      expect(migrations.rows[0]?.count).toBe(24);

      const requestHash = createHash('sha256')
        .update(JSON.stringify({ typeKey: 'OTHER', displayName: 'D04 failure injection' }))
        .digest();
      const baselineAudit = await upgradeAdminPool.query<{ count: number }>(
        `SELECT count(*)::integer AS count FROM audit.audit_event
          WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.created'`,
        [tenantId],
      );
      const baselineOutbox = await upgradeAdminPool.query<{ count: number }>(
        `SELECT count(*)::integer AS count FROM infra.outbox_event
          WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.created'`,
        [tenantId],
      );

      const attemptD04Create = async (
        displayName: string,
        idempotencyKey: string,
        expectedFailure: string,
      ) => {
        const client = await upgradeAdminPool.connect();
        try {
          await client.query('BEGIN');
          await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
          await client.query("SELECT set_config('app.principal_id',$1,true)", [upgradePrincipalId]);
          await client.query('SET LOCAL ROLE fm_d04_command_owner');
          await expect(
            client.query(
              `SELECT physical.create_equipment(
                 $1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7,$8,$9,$10,$11,$12::uuid,$13::jsonb
               ) AS resource`,
              [
                tenantId,
                upgradePrincipalId,
                `p01-failure-${randomUUID()}`,
                idempotencyKey,
                requestHash,
                'OTHER',
                displayName,
                null,
                null,
                null,
                null,
                null,
                JSON.stringify({}),
              ],
            ),
          ).rejects.toMatchObject({ code: '42501', message: expectedFailure });
          await client.query('ROLLBACK');
        } catch (error) {
          await client.query('ROLLBACK').catch(() => undefined);
          throw error;
        } finally {
          client.release();
        }
      };

      const assertCreateRolledBack = async (displayName: string, idempotencyKey: string) => {
        const equipment = await upgradeAdminPool.query<{ count: number }>(
          `SELECT count(*)::integer AS count FROM physical.equipment
            WHERE tenant_id=$1 AND display_name=$2`,
          [tenantId, displayName],
        );
        const audit = await upgradeAdminPool.query<{ count: number }>(
          `SELECT count(*)::integer AS count FROM audit.audit_event
            WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.created'`,
          [tenantId],
        );
        const outbox = await upgradeAdminPool.query<{ count: number }>(
          `SELECT count(*)::integer AS count FROM infra.outbox_event
            WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.created'`,
          [tenantId],
        );
        const idempotency = await upgradeAdminPool.query<{ count: number }>(
          `SELECT count(*)::integer AS count FROM infra.idempotency_record
            WHERE scope_kind='TENANT' AND scope_id=$1 AND principal_id=$2
              AND route=$3 AND idempotency_key=$4`,
          [
            tenantId,
            upgradePrincipalId,
            `POST:/api/v1/tenants/${tenantId}/equipment`,
            idempotencyKey,
          ],
        );
        expect(equipment.rows[0].count).toBe(0);
        expect(audit.rows[0].count).toBe(Number(baselineAudit.rows[0].count));
        expect(outbox.rows[0].count).toBe(Number(baselineOutbox.rows[0].count));
        expect(idempotency.rows[0].count).toBe(0);
      };

      const auditFailureName = `Audit rollback ${randomUUID()}`;
      const auditFailureKey = `m4-audit-${randomUUID()}`;
      await upgradeAdminPool.query(
        `REVOKE EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea)
         FROM fm_d04_command_owner`,
      );
      try {
        await attemptD04Create(
          auditFailureName,
          auditFailureKey,
          'permission denied for function append_event',
        );
      } finally {
        await upgradeAdminPool.query(
          `GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea)
           TO fm_d04_command_owner`,
        );
      }
      await assertCreateRolledBack(auditFailureName, auditFailureKey);

      const outboxFailureName = `Outbox rollback ${randomUUID()}`;
      const outboxFailureKey = `m4-outbox-${randomUUID()}`;
      await upgradeAdminPool.query(
        `REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea)
         FROM fm_d04_command_owner`,
      );
      try {
        await attemptD04Create(
          outboxFailureName,
          outboxFailureKey,
          'permission denied for function enqueue_outbox_event',
        );
      } finally {
        await upgradeAdminPool.query(
          `GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea)
           TO fm_d04_command_owner`,
        );
      }
      await assertCreateRolledBack(outboxFailureName, outboxFailureKey);
    } finally {
      await upgradePool.end();
      await upgradeAdminPool.end();
      await adminPool.end();
      await rm(migrationDirectory, { recursive: true, force: true });
    }
  }, 180000);
});
