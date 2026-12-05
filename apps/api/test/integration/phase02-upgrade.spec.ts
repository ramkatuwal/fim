import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { copyFile, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

const phase02 = process.env.TEST_PHASE === 'p02';
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const apiUrl = process.env.FIM_DATABASE_URL;
const upgradeDatabase = `fibermap_p02_upgrade_${randomUUID().replaceAll('-', '').slice(0, 12)}`;
const rollbackDatabase = `fibermap_p02_rollback_${randomUUID().replaceAll('-', '').slice(0, 12)}`;
const principalId = randomUUID();
const tenantId = randomUUID();
const organizationId = randomUUID();
const workspaceId = randomUUID();

describe.skipIf(!phase02)('P02 migration upgrade from Phase 00 migration 015', () => {
  it('preserves Phase 00 rows while applying migrations 016-042 and owner/runtime grants', async () => {
    if (!migrationUrl || !apiUrl) throw new Error('Isolated P02 database URLs are required');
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
    const upgradeApiUrl = new URL(apiUrl);
    upgradeApiUrl.pathname = `/${upgradeDatabase}`;
    const upgradeApiPool = new Pool({ connectionString: upgradeApiUrl.toString(), max: 1 });
    const upgradeAdminUrl = new URL(adminUrl);
    upgradeAdminUrl.pathname = `/${upgradeDatabase}`;
    const upgradeAdminPool = new Pool({ connectionString: upgradeAdminUrl.toString(), max: 1 });
    const migrationDirectory = await mkdtemp(join(tmpdir(), 'fibermap-p02-upgrade-migrations-'));

    try {
      const roles = await adminPool.query<{ d05_runtime: boolean; d05_owner: boolean }>(
        `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_d05_runtime') AS d05_runtime,
                EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_d05_command_owner') AS d05_owner`,
      );
      expect(roles.rows[0]).toEqual({ d05_runtime: true, d05_owner: true });
      await adminPool.query(
        `CREATE DATABASE ${upgradeDatabase} OWNER fm_schema_owner ENCODING 'UTF8' TEMPLATE template0`,
      );
      await adminPool.query(`REVOKE ALL ON DATABASE ${upgradeDatabase} FROM PUBLIC`);
      await adminPool.query(
        `GRANT CONNECT ON DATABASE ${upgradeDatabase} TO fm_schema_owner,fm_migrator,fm_api_login,fm_worker_login`,
      );

      await upgradeAdminPool.query('CREATE SCHEMA identity AUTHORIZATION fm_schema_owner');
      await upgradeAdminPool.query('CREATE SCHEMA access AUTHORIZATION fm_schema_owner');
      await upgradeAdminPool.query('CREATE SCHEMA audit AUTHORIZATION fm_schema_owner');
      await upgradeAdminPool.query('CREATE SCHEMA platform AUTHORIZATION fm_schema_owner');
      await upgradeAdminPool.query('CREATE SCHEMA infra AUTHORIZATION fm_schema_owner');
      await upgradeAdminPool.query('CREATE SCHEMA extensions AUTHORIZATION fm_schema_owner');
      await upgradeAdminPool.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
      await upgradeAdminPool.query('CREATE EXTENSION postgis');
      await upgradeAdminPool.query('CREATE EXTENSION pgcrypto WITH SCHEMA extensions');
      await upgradeAdminPool.query(
        'GRANT USAGE ON SCHEMA extensions TO fm_d11_append_owner,fm_d11_read_owner',
      );

      const sourceMigrations = resolve(process.cwd(), '../../db/migrations');
      const phase00Migrations = (await readdir(sourceMigrations))
        .filter((name) => /^\d{3}-.*\.sql$/.test(name) && Number(name.slice(0, 3)) <= 15)
        .sort();
      expect(phase00Migrations).toHaveLength(15);
      for (const file of phase00Migrations) {
        await copyFile(join(sourceMigrations, file), join(migrationDirectory, file));
      }
      const environment: NodeJS.ProcessEnv = {
        ...process.env,
        FIM_MIGRATION_DATABASE_URL: upgradeMigrationUrl,
        FIM_MIGRATIONS_DIR: migrationDirectory,
      };
      execFileSync('sh', ['../../scripts/migrate.sh'], {
        cwd: process.cwd(),
        env: environment,
        encoding: 'utf8',
        timeout: 180000,
      });

      await upgradePool.query('BEGIN');
      try {
        await upgradePool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await upgradePool.query(
          `INSERT INTO identity.principal(id,issuer,subject,display_name)
           VALUES($1::uuid,'https://p02-upgrade.invalid',$1,'P02 Upgrade Owner')`,
          [principalId],
        );
        await upgradePool.query(
          `INSERT INTO access.tenant(id,slug,slug_key,display_name)
           VALUES($1::uuid,'p02-upgrade',$2,'P02 Upgrade Tenant')`,
          [tenantId, `p02-${tenantId.slice(0, 8)}`],
        );
        await upgradePool.query(
          'INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)',
          [tenantId],
        );
        const membership = await upgradePool.query<{ id: string }>(
          'INSERT INTO access.membership(tenant_id,principal_id) VALUES($1::uuid,$2::uuid) RETURNING id',
          [tenantId, principalId],
        );
        await upgradePool.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`,
          [tenantId, membership.rows[0]?.id, principalId],
        );
        await upgradePool.query(
          `INSERT INTO access.organization(tenant_id,id,name,name_key)
           VALUES($1::uuid,$2::uuid,'P02 Preserved Organization','p02 preserved organization')`,
          [tenantId, organizationId],
        );
        await upgradePool.query(
          `INSERT INTO access.workspace(tenant_id,id,organization_id,name,name_key)
           VALUES($1::uuid,$2::uuid,$3::uuid,'P02 Preserved Workspace','p02 preserved workspace')`,
          [tenantId, workspaceId, organizationId],
        );
        await upgradePool.query('COMMIT');
      } catch (error) {
        await upgradePool.query('ROLLBACK').catch(() => undefined);
        throw error;
      }

      const laterMigrations = (await readdir(sourceMigrations))
        .filter(
          (name) =>
            /^\d{3}-.*\.sql$/.test(name) &&
            Number(name.slice(0, 3)) > 15 &&
            Number(name.slice(0, 3)) <= 42,
        )
        .sort();
      expect(laterMigrations).toHaveLength(27);
      for (const file of laterMigrations) {
        await copyFile(join(sourceMigrations, file), join(migrationDirectory, file));
      }
      execFileSync('sh', ['../../scripts/migrate.sh'], {
        cwd: process.cwd(),
        env: environment,
        encoding: 'utf8',
        timeout: 240000,
      });

      await upgradePool.query('BEGIN');
      await upgradePool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const preserved = await upgradePool.query<{ organization: string; workspace: string }>(
        `SELECT o.name AS organization, w.name AS workspace
           FROM access.organization o JOIN access.workspace w
             ON w.tenant_id=o.tenant_id AND w.organization_id=o.id
          WHERE o.tenant_id=$1::uuid AND o.id=$2::uuid AND w.id=$3::uuid`,
        [tenantId, organizationId, workspaceId],
      );
      await upgradePool.query('COMMIT');
      expect(preserved.rows).toEqual([
        { organization: 'P02 Preserved Organization', workspace: 'P02 Preserved Workspace' },
      ]);

      const d05 = await upgradeAdminPool.query<{
        schema_exists: boolean;
        shard_rls: boolean;
        shard_forced: boolean;
        migration_025: boolean;
        migration_026: boolean;
        migration_027: boolean;
        migration_028: boolean;
        d05_outbox_ordering_owner: boolean;
        migration_029: boolean;
        d05_event_causality_owner: boolean;
        connectivity_rls: boolean;
        observation_rls: boolean;
        port_reference_fk: boolean;
        splitter_assignment_fk: boolean;
        splitter_assignment_endpoint_fk: boolean;
        permissions: number;
        runtime_select: boolean;
        runtime_command_owner: boolean;
        lock_helper_owner: boolean;
        d05_can_lock_port: boolean;
        runtime_cannot_lock_port: boolean;
        coordinated_attributes_owner: boolean;
        d05_can_coordinate_attributes: boolean;
        api_cannot_coordinate_attributes: boolean;
        d04_runtime_cannot_coordinate_attributes: boolean;
        d05_runtime_cannot_coordinate_attributes: boolean;
        operation_id_helper_owner: boolean;
        api_cannot_call_operation_id_helper: boolean;
        d05_ordering_index: boolean;
        migration_030: boolean;
        port_replacement_owner: boolean;
        d05_can_replace_port: boolean;
        runtime_can_replace_port: boolean;
        api_cannot_replace_port: boolean;
        migration_031: boolean;
        equipment_replacement_owner: boolean;
        d05_can_replace_equipment: boolean;
        runtime_can_replace_equipment: boolean;
        api_cannot_replace_equipment: boolean;
        migration_032: boolean;
        equipment_move_owner: boolean;
        d05_can_move_equipment: boolean;
        runtime_can_move_equipment: boolean;
        api_cannot_move_equipment: boolean;
        migration_033: boolean;
        strand_replacement_closes_claims: boolean;
        cable_retirement_closes_claims: boolean;
        cable_replacement_closes_claims: boolean;
        command_owner_can_close_inventory_claims: boolean;
        runtime_cannot_close_inventory_claims: boolean;
        migration_034: boolean;
        trace_cleanup_owner: boolean;
        worker_can_purge_trace_observations: boolean;
        api_cannot_purge_trace_observations: boolean;
        runtime_cannot_purge_trace_observations: boolean;
        worker_cannot_delete_trace_observations: boolean;
        runtime_cannot_delete_trace_observations: boolean;
        migration_035: boolean;
        lifecycle_preview_tables_rls: boolean;
        lifecycle_preview_owner: boolean;
        runtime_can_start_lifecycle_preview: boolean;
        api_cannot_start_lifecycle_preview: boolean;
        runtime_cannot_read_lifecycle_preview_table: boolean;
        worker_can_purge_lifecycle_previews: boolean;
        worker_cannot_delete_lifecycle_preview_table: boolean;
        lifecycle_guard_owner: boolean;
        claim_guard_helper_owner: boolean;
        runtime_cannot_call_claim_guard_helper: boolean;
        claim_guard_ids_are_sorted: boolean;
        runtime_cannot_read_lifecycle_guard: boolean;
        guard_rows_match_cables: boolean;
        connection_writer_uses_lifecycle_guard_before_d04: boolean;
        inventory_writer_uses_lifecycle_guard: boolean;
        retire_cable_requires_impact_token: boolean;
        replace_cable_requires_impact_token: boolean;
        replace_strand_requires_impact_token: boolean;
        old_retire_cable_signature_denied: boolean;
        response_snapshot_column: boolean;
        command_owner_can_update_tube_for_row_locks: boolean;
        runtime_cannot_update_tube: boolean;
        api_login_cannot_update_tube: boolean;
        api_login_is_not_command_owner_member: boolean;
        command_owner_is_nologin_noinherit_nobypassrls: boolean;
        legacy_retire_cable_signature_denied: boolean;
        legacy_replace_strand_signature_denied: boolean;
        legacy_replace_cable_signature_denied: boolean;
        api_login_cannot_call_legacy_retire_cable: boolean;
        api_login_cannot_call_legacy_replace_strand: boolean;
        api_login_cannot_call_legacy_replace_cable: boolean;
        runtime_can_call_token_retire_cable: boolean;
        runtime_can_call_token_replace_strand: boolean;
        runtime_can_call_token_replace_cable: boolean;
        runtime_tube_for_update_functions: string[];
        runtime_tube_mutator_functions: string[];
        migration_036: boolean;
        recovery_generation_columns: boolean;
        recovery_case_rls: boolean;
        recovery_history_rls: boolean;
        recovery_owner_hardened: boolean;
        recovery_runtime_executes_contract: boolean;
        recovery_runtime_has_no_table_access: boolean;
        worker_cannot_execute_recovery: boolean;
        worker_claim_return_shape_unchanged: boolean;
      }>(
        `SELECT to_regnamespace('fiber') IS NOT NULL AS schema_exists,
                c.relrowsecurity AS shard_rls,
                c.relforcerowsecurity AS shard_forced,
                EXISTS(SELECT 1 FROM infra.schema_migrations WHERE name='025-phase-02-d05-foundation') AS migration_025,
                EXISTS(SELECT 1 FROM infra.schema_migrations WHERE name='026-phase-02-d05-cable-inventory') AS migration_026,
                EXISTS(SELECT 1 FROM infra.schema_migrations WHERE name='027-phase-02-d05-connectivity') AS migration_027,
                EXISTS(SELECT 1 FROM infra.schema_migrations WHERE name='028-phase-02-d05-outbox-ordering') AS migration_028,
                 EXISTS(SELECT 1 FROM infra.schema_migrations WHERE name='029-phase-02-d05-event-causality') AS migration_029,
                 EXISTS(SELECT 1 FROM infra.schema_migrations WHERE name='030-phase-02-d05-coordinated-port-replacement') AS migration_030,
                  EXISTS(SELECT 1 FROM pg_catalog.pg_indexes WHERE schemaname='infra'
                   AND indexname='outbox_d05_ordering_idx'
                   AND indexdef LIKE '%scope_kind, scope_id, aggregate_ref, aggregate_version, created_at, event_id%'
                   AND indexdef LIKE '%producer_domain = ''D05''%'
                    AND indexdef LIKE '%status <> ''DELIVERED''%') AS d05_ordering_index,
                  EXISTS(SELECT 1 FROM infra.schema_migrations
                    WHERE name='031-phase-02-d05-coordinated-equipment-replacement') AS migration_031,
                (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_infra_worker_owner'
                   AND position('prior.aggregate_version' IN pg_catalog.pg_get_functiondef(p.oid))>0
                   FROM pg_catalog.pg_proc p
                  WHERE p.oid='infra.claim_outbox_batch(text,integer,integer)'::regprocedure)
                  AS d05_outbox_ordering_owner,
                (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                   AND position('correlationId' IN pg_catalog.pg_get_functiondef(p.oid))>0
                   AND position('causationId' IN pg_catalog.pg_get_functiondef(p.oid))>0
                   AND position('operationId' IN pg_catalog.pg_get_functiondef(p.oid))>0
                    FROM pg_catalog.pg_proc p
                  WHERE p.oid='fiber._record_change(uuid,uuid,text,uuid,bigint,text,text,text[],jsonb)'::regprocedure)
                   AS d05_event_causality_owner,
                  (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                     AND position('coordinated_equipment_replacement' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber.replace_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text)'::regprocedure)
                    AS equipment_replacement_owner,
                  has_function_privilege('fm_d05_command_owner',
                    'physical.coordinated_equipment_replacement(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text)','EXECUTE')
                    AS d05_can_replace_equipment,
                  has_function_privilege('fm_d05_runtime',
                    'fiber.replace_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text)','EXECUTE')
                    AS runtime_can_replace_equipment,
                   NOT has_function_privilege('fm_api_login',
                     'fiber.replace_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text)','EXECUTE')
                     AS api_cannot_replace_equipment,
                   EXISTS(SELECT 1 FROM infra.schema_migrations
                     WHERE name='032-phase-02-d05-coordinated-equipment-move') AS migration_032,
                   (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                      AND position('coordinated_equipment_installation' IN pg_catalog.pg_get_functiondef(p.oid))>0
                      FROM pg_catalog.pg_proc p
                     WHERE p.oid='fiber.move_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,uuid,timestamptz,text)'::regprocedure)
                     AS equipment_move_owner,
                   has_function_privilege('fm_d05_command_owner',
                     'physical.coordinated_equipment_installation(uuid,uuid,text,uuid,bigint,uuid,text,uuid,bytea,text,bytea,uuid,timestamptz,text)','EXECUTE')
                     AS d05_can_move_equipment,
                   has_function_privilege('fm_d05_runtime',
                     'fiber.move_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,uuid,timestamptz,text)','EXECUTE')
                     AS runtime_can_move_equipment,
                   NOT has_function_privilege('fm_api_login',
                     'fiber.move_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,uuid,timestamptz,text)','EXECUTE')
                     AS api_cannot_move_equipment,
                   EXISTS(SELECT 1 FROM infra.schema_migrations
                     WHERE name='033-phase-02-d05-cable-claim-lifecycle') AS migration_033,
                   (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                      AND position('_close_active_claims_for_strands' IN pg_catalog.pg_get_functiondef(p.oid))>0
                      FROM pg_catalog.pg_proc p
                     WHERE p.oid='fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)'::regprocedure)
                     AS strand_replacement_closes_claims,
                   (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                      AND position('_close_active_claims_for_strands' IN pg_catalog.pg_get_functiondef(p.oid))>0
                      FROM pg_catalog.pg_proc p
                     WHERE p.oid='fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)'::regprocedure)
                     AS cable_retirement_closes_claims,
                   (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                      AND position('_close_active_claims_for_strands' IN pg_catalog.pg_get_functiondef(p.oid))>0
                      FROM pg_catalog.pg_proc p
                     WHERE p.oid='fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)'::regprocedure)
                     AS cable_replacement_closes_claims,
                   has_function_privilege('fm_d05_command_owner',
                     'fiber._close_active_claims_for_strands(uuid,uuid,text,uuid[],uuid,uuid)','EXECUTE')
                     AS command_owner_can_close_inventory_claims,
                    NOT has_function_privilege('fm_d05_runtime',
                      'fiber._close_active_claims_for_strands(uuid,uuid,text,uuid[],uuid,uuid)','EXECUTE')
                      AS runtime_cannot_close_inventory_claims,
                    EXISTS(SELECT 1 FROM infra.schema_migrations
                      WHERE name='034-phase-02-d05-expired-trace-observation-cleanup') AS migration_034,
                    (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                       AND position('SKIP LOCKED' IN pg_catalog.pg_get_functiondef(p.oid))>0
                       AND position('expires_at' IN pg_catalog.pg_get_functiondef(p.oid))>0
                       FROM pg_catalog.pg_proc p
                      WHERE p.oid='fiber.purge_expired_trace_observations(uuid,integer)'::regprocedure)
                      AS trace_cleanup_owner,
                    has_function_privilege('fm_worker_login',
                      'fiber.purge_expired_trace_observations(uuid,integer)','EXECUTE')
                      AS worker_can_purge_trace_observations,
                    NOT has_function_privilege('fm_api_login',
                      'fiber.purge_expired_trace_observations(uuid,integer)','EXECUTE')
                      AS api_cannot_purge_trace_observations,
                    NOT has_function_privilege('fm_d05_runtime',
                      'fiber.purge_expired_trace_observations(uuid,integer)','EXECUTE')
                      AS runtime_cannot_purge_trace_observations,
                    NOT has_table_privilege('fm_worker_login','fiber.trace_observation','DELETE')
                      AS worker_cannot_delete_trace_observations,
                    NOT has_table_privilege('fm_d05_runtime','fiber.trace_observation','DELETE')
                      AS runtime_cannot_delete_trace_observations,
                   (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                     AND position('app.operation_id' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber._current_operation_id()'::regprocedure)
                    AS operation_id_helper_owner,
                  NOT has_function_privilege('fm_api_login',
                    'fiber._current_operation_id()','EXECUTE') AS api_cannot_call_operation_id_helper,
                  (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                     AND position('retire_port_with_connectivity' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     AND position('coordinated_port_replacement' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber.replace_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,integer,integer,text,text)'::regprocedure)
                    AS port_replacement_owner,
                  has_function_privilege('fm_d05_command_owner',
                    'physical.coordinated_port_replacement(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,text,bytea,uuid,text,text,text,text,text,text,integer,integer,text,text)','EXECUTE')
                    AS d05_can_replace_port,
                  has_function_privilege('fm_d05_runtime',
                    'fiber.replace_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,integer,integer,text,text)','EXECUTE')
                    AS runtime_can_replace_port,
                  NOT has_function_privilege('fm_api_login',
                    'fiber.replace_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,integer,integer,text,text)','EXECUTE')
                    AS api_cannot_replace_port,
                 (SELECT c.relrowsecurity AND c.relforcerowsecurity FROM pg_catalog.pg_class c
                   WHERE c.oid='fiber.splitter_port_assignment'::regclass) AS connectivity_rls,
                 (SELECT bool_and(c.relrowsecurity AND c.relforcerowsecurity)
                    FROM pg_catalog.pg_class c
                   WHERE c.oid IN ('fiber.trace_observation'::regclass,
                     'fiber.trace_observation_endpoint'::regclass,
                     'fiber.trace_observation_shard'::regclass,
                     'fiber.d04_reference_snapshot'::regclass)) AS observation_rls,
                 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
                   WHERE c.conrelid='fiber.endpoint_port_ref'::regclass
                     AND c.confrelid='physical.physical_port'::regclass AND c.contype='f'
                     AND c.confdeltype='r' AND c.confupdtype='r'
                     AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                            FROM unnest(c.conkey) WITH ORDINALITY k(attnum,ord)
                            JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum)
                         =ARRAY['tenant_id','physical_port_id']
                     AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                            FROM unnest(c.confkey) WITH ORDINALITY k(attnum,ord)
                            JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.attnum)
                         =ARRAY['tenant_id','id']) AS port_reference_fk,
                  EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
                    WHERE c.conrelid='fiber.splitter_port_assignment'::regclass
                     AND c.confrelid='physical.physical_port'::regclass AND c.contype='f'
                     AND c.confdeltype='r' AND c.confupdtype='r'
                     AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                            FROM unnest(c.conkey) WITH ORDINALITY k(attnum,ord)
                            JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum)
                         =ARRAY['tenant_id','physical_port_id']
                     AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                            FROM unnest(c.confkey) WITH ORDINALITY k(attnum,ord)
                            JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.attnum)
                          =ARRAY['tenant_id','id']) AS splitter_assignment_fk,
                  EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
                    WHERE c.conrelid='fiber.splitter_port_assignment'::regclass
                      AND c.confrelid='fiber.endpoint_port_ref'::regclass AND c.contype='f'
                      AND c.confdeltype='r' AND c.confupdtype='r'
                      AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                             FROM unnest(c.conkey) WITH ORDINALITY k(attnum,ord)
                             JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum)
                          =ARRAY['tenant_id','endpoint_id','physical_port_id']
                      AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                             FROM unnest(c.confkey) WITH ORDINALITY k(attnum,ord)
                             JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.attnum)
                          =ARRAY['tenant_id','endpoint_id','physical_port_id']) AS splitter_assignment_endpoint_fk,
                 (SELECT count(*)::integer FROM access.permission_definition WHERE permission_key LIKE 'fiber.%') AS permissions,
                 has_table_privilege('fm_d05_runtime','fiber.topology_revision_shard','SELECT') AS runtime_select,
                 pg_catalog.pg_has_role('fm_api_login','fm_d05_command_owner','MEMBER') AS runtime_command_owner,
                 (SELECT p.proowner='fm_d04_command_owner'::regrole
                    FROM pg_catalog.pg_proc p
                   WHERE p.oid='physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint)'::regprocedure)
                   AS lock_helper_owner,
                 has_function_privilege('fm_d05_command_owner',
                   'physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint)','EXECUTE') AS d05_can_lock_port,
                  NOT has_function_privilege('fm_d05_runtime',
                    'physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint)','EXECUTE')
                    AS runtime_cannot_lock_port,
                  (SELECT p.proowner='fm_d04_command_owner'::regrole
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='physical.coordinated_port_attributes(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb)'::regprocedure)
                    AS coordinated_attributes_owner,
                  has_function_privilege('fm_d05_command_owner',
                    'physical.coordinated_port_attributes(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb)','EXECUTE')
                    AS d05_can_coordinate_attributes,
                  NOT has_function_privilege('fm_api_login',
                    'physical.coordinated_port_attributes(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb)','EXECUTE')
                    AS api_cannot_coordinate_attributes,
                  NOT has_function_privilege('fm_d04_runtime',
                    'physical.coordinated_port_attributes(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb)','EXECUTE')
                    AS d04_runtime_cannot_coordinate_attributes,
                   NOT has_function_privilege('fm_d05_runtime',
                     'physical.coordinated_port_attributes(uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb)','EXECUTE')
                     AS d05_runtime_cannot_coordinate_attributes,
                  EXISTS(SELECT 1 FROM infra.schema_migrations
                    WHERE name='035-phase-02-d05-lifecycle-impact-preview') AS migration_035,
                  (SELECT bool_and(c.relrowsecurity AND c.relforcerowsecurity)
                     FROM pg_catalog.pg_class c
                    WHERE c.oid IN ('fiber.cable_lifecycle_guard'::regclass,
                      'fiber.lifecycle_impact_preview'::regclass,
                      'fiber.lifecycle_impact_claim'::regclass,
                      'fiber.lifecycle_impact_endpoint'::regclass,
                      'fiber.lifecycle_impact_splitter_effect'::regclass,
                      'fiber.lifecycle_impact_page_ack'::regclass)) AS lifecycle_preview_tables_rls,
                  (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber.start_lifecycle_impact_preview(uuid,uuid,text,text,bytea,text,uuid,bigint)'::regprocedure)
                    AS lifecycle_preview_owner,
                  has_function_privilege('fm_d05_runtime',
                    'fiber.start_lifecycle_impact_preview(uuid,uuid,text,text,bytea,text,uuid,bigint)','EXECUTE')
                    AS runtime_can_start_lifecycle_preview,
                  NOT has_function_privilege('fm_api_login',
                    'fiber.start_lifecycle_impact_preview(uuid,uuid,text,text,bytea,text,uuid,bigint)','EXECUTE')
                    AS api_cannot_start_lifecycle_preview,
                  NOT has_table_privilege('fm_d05_runtime','fiber.lifecycle_impact_preview','SELECT')
                    AS runtime_cannot_read_lifecycle_preview_table,
                  has_function_privilege('fm_worker_login',
                    'fiber.purge_expired_lifecycle_impact_previews(uuid,integer)','EXECUTE')
                    AS worker_can_purge_lifecycle_previews,
                  NOT has_table_privilege('fm_worker_login','fiber.lifecycle_impact_preview','DELETE')
                    AS worker_cannot_delete_lifecycle_preview_table,
                  (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber._lock_cable_lifecycle_guard(uuid,uuid,boolean)'::regprocedure)
                    AS lifecycle_guard_owner,
                  (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_d05_command_owner'
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber._lock_claim_lifecycle_guards(uuid,uuid[])'::regprocedure)
                    AS claim_guard_helper_owner,
                  NOT has_function_privilege('fm_d05_runtime',
                    'fiber._lock_claim_lifecycle_guards(uuid,uuid[])','EXECUTE')
                    AS runtime_cannot_call_claim_guard_helper,
                  (SELECT position('ORDER BY g.cable_id' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='fiber._lock_claim_lifecycle_guards(uuid,uuid[])'::regprocedure)
                    AS claim_guard_ids_are_sorted,
                  NOT has_table_privilege('fm_d05_runtime','fiber.cable_lifecycle_guard','SELECT')
                    AS runtime_cannot_read_lifecycle_guard,
                  NOT EXISTS(SELECT 1 FROM fiber.cable c LEFT JOIN fiber.cable_lifecycle_guard g
                    ON g.tenant_id=c.tenant_id AND g.cable_id=c.id WHERE g.cable_id IS NULL)
                    AS guard_rows_match_cables,
                  (SELECT position('_lock_claim_lifecycle_guards' IN pg_catalog.pg_get_functiondef(p.oid))>0
                       AND position('_lock_claim_lifecycle_guards' IN pg_catalog.pg_get_functiondef(p.oid))<
                           position('physical.lock_port_for_connectivity' IN pg_catalog.pg_get_functiondef(p.oid))
                     FROM pg_catalog.pg_proc p WHERE p.oid='fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[])'::regprocedure)
                    AS connection_writer_uses_lifecycle_guard_before_d04,
                  (SELECT position('_lock_cable_lifecycle_guard' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p WHERE p.oid='fiber.create_cable_inventory(uuid,uuid,text,uuid,bigint,text,bytea,jsonb)'::regprocedure)
                    AS inventory_writer_uses_lifecycle_guard,
                  (SELECT position('p_impact_token text' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p WHERE p.oid='fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text,text)'::regprocedure)
                    AS retire_cable_requires_impact_token,
                  (SELECT position('p_impact_token text' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p WHERE p.oid='fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text,text)'::regprocedure)
                    AS replace_cable_requires_impact_token,
                  (SELECT position('p_impact_token text' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p WHERE p.oid='fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text,text)'::regprocedure)
                    AS replace_strand_requires_impact_token,
                  NOT has_function_privilege('fm_d05_runtime',
                    'fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)','EXECUTE')
                    AS old_retire_cable_signature_denied,
                  EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
                    WHERE a.attrelid='fiber.lifecycle_impact_preview'::regclass
                      AND a.attname='response_snapshot' AND NOT a.attisdropped)
                    AS response_snapshot_column,
                  has_table_privilege('fm_d05_command_owner','fiber.tube','UPDATE')
                    AS command_owner_can_update_tube_for_row_locks,
                  NOT has_table_privilege('fm_d05_runtime','fiber.tube','UPDATE')
                    AS runtime_cannot_update_tube,
                  NOT has_table_privilege('fm_api_login','fiber.tube','UPDATE')
                    AS api_login_cannot_update_tube,
                  NOT pg_catalog.pg_has_role('fm_api_login','fm_d05_command_owner','MEMBER')
                    AS api_login_is_not_command_owner_member,
                  (SELECT NOT r.rolcanlogin AND NOT r.rolinherit AND NOT r.rolbypassrls
                     FROM pg_catalog.pg_roles r WHERE r.rolname='fm_d05_command_owner')
                    AS command_owner_is_nologin_noinherit_nobypassrls,
                  NOT has_function_privilege('fm_d05_runtime',
                    'fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)','EXECUTE')
                    AS legacy_retire_cable_signature_denied,
                  NOT has_function_privilege('fm_d05_runtime',
                    'fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)','EXECUTE')
                    AS legacy_replace_strand_signature_denied,
                  NOT has_function_privilege('fm_d05_runtime',
                    'fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)','EXECUTE')
                    AS legacy_replace_cable_signature_denied,
                  NOT has_function_privilege('fm_api_login',
                    'fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)','EXECUTE')
                    AS api_login_cannot_call_legacy_retire_cable,
                  NOT has_function_privilege('fm_api_login',
                    'fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)','EXECUTE')
                    AS api_login_cannot_call_legacy_replace_strand,
                  NOT has_function_privilege('fm_api_login',
                    'fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)','EXECUTE')
                    AS api_login_cannot_call_legacy_replace_cable,
                  has_function_privilege('fm_d05_runtime',
                    'fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text,text)','EXECUTE')
                    AS runtime_can_call_token_retire_cable,
                  has_function_privilege('fm_d05_runtime',
                    'fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text,text)','EXECUTE')
                    AS runtime_can_call_token_replace_strand,
                  has_function_privilege('fm_d05_runtime',
                    'fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text,text)','EXECUTE')
                    AS runtime_can_call_token_replace_cable,
                   (SELECT COALESCE(array_agg(p.proname::text ORDER BY p.proname),ARRAY[]::text[])
                     FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname='fiber' AND p.prosecdef
                      AND p.proowner='fm_d05_command_owner'::regrole
                      AND has_function_privilege('fm_d05_runtime',p.oid,'EXECUTE')
                      AND position('FROM fiber.tube' IN pg_catalog.pg_get_functiondef(p.oid))>0
                      AND position('FOR UPDATE' IN pg_catalog.pg_get_functiondef(p.oid))>0)
                    AS runtime_tube_for_update_functions,
                  (SELECT COALESCE(array_agg(p.proname::text ORDER BY p.proname),ARRAY[]::text[])
                     FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname='fiber' AND p.prosecdef
                      AND p.proowner='fm_d05_command_owner'::regrole
                      AND has_function_privilege('fm_d05_runtime',p.oid,'EXECUTE')
                      AND (position('UPDATE fiber.tube' IN pg_catalog.pg_get_functiondef(p.oid))>0 OR
                           position('DELETE FROM fiber.tube' IN pg_catalog.pg_get_functiondef(p.oid))>0))
                     AS runtime_tube_mutator_functions
                   ,EXISTS(SELECT 1 FROM infra.schema_migrations
                     WHERE name='036-phase-02-infra-dead-outbox-recovery') AS migration_036
                   ,(SELECT count(*)=2 FROM pg_catalog.pg_attribute
                      WHERE attrelid='infra.outbox_event'::regclass AND attname IN
                        ('recovery_generation','generation_attempts') AND NOT attisdropped)
                     AS recovery_generation_columns
                   ,(SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
                      WHERE oid='infra.outbox_recovery_case'::regclass) AS recovery_case_rls
                   ,(SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
                      WHERE oid='infra.outbox_recovery_history'::regclass) AS recovery_history_rls
                   ,(SELECT NOT rolcanlogin AND NOT rolinherit AND NOT rolbypassrls
                      FROM pg_catalog.pg_roles WHERE rolname='fm_infra_recovery_owner') AS recovery_owner_hardened
                   ,has_function_privilege('fm_infra_recovery_runtime',
                      'infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)','EXECUTE')
                     AS recovery_runtime_executes_contract
                   ,NOT has_table_privilege('fm_infra_recovery_runtime',
                      'infra.outbox_recovery_case','SELECT') AS recovery_runtime_has_no_table_access
                   ,NOT has_function_privilege('fm_worker_login',
                      'infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text)','EXECUTE')
                     AS worker_cannot_execute_recovery
                   ,pg_catalog.pg_get_function_result('infra.claim_outbox_batch(text,integer,integer)'::regprocedure)
                      LIKE '%canonical_payload bytea, attempts integer%'
                     AS worker_claim_return_shape_unchanged
             FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname='fiber' AND c.relname='topology_revision_shard'`,
      );
      const connectivity = await upgradeAdminPool.query<{
        connectivity_rls: boolean;
        port_reference_fk: boolean;
        splitter_assignment_fk: boolean;
      }>(`SELECT
          (SELECT c.relrowsecurity AND c.relforcerowsecurity FROM pg_catalog.pg_class c
            WHERE c.oid='fiber.splitter_port_assignment'::regclass) AS connectivity_rls,
          EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
            WHERE c.conrelid='fiber.endpoint_port_ref'::regclass
              AND c.confrelid='physical.physical_port'::regclass AND c.contype='f'
              AND c.confdeltype='r' AND c.confupdtype='r') AS port_reference_fk,
          EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
            WHERE c.conrelid='fiber.splitter_port_assignment'::regclass
              AND c.confrelid='physical.physical_port'::regclass AND c.contype='f'
              AND c.confdeltype='r' AND c.confupdtype='r') AS splitter_assignment_fk`);
      expect(d05.rows[0]).toEqual({
        schema_exists: true,
        shard_rls: true,
        shard_forced: true,
        migration_025: true,
        migration_026: true,
        migration_027: true,
        migration_028: true,
        d05_outbox_ordering_owner: true,
        migration_029: true,
        migration_030: true,
        migration_031: true,
        d05_event_causality_owner: true,
        operation_id_helper_owner: true,
        api_cannot_call_operation_id_helper: true,
        d05_ordering_index: true,
        port_replacement_owner: true,
        d05_can_replace_port: true,
        runtime_can_replace_port: true,
        api_cannot_replace_port: true,
        equipment_replacement_owner: true,
        d05_can_replace_equipment: true,
        runtime_can_replace_equipment: true,
        api_cannot_replace_equipment: true,
        migration_032: true,
        equipment_move_owner: true,
        d05_can_move_equipment: true,
        runtime_can_move_equipment: true,
        api_cannot_move_equipment: true,
        migration_033: true,
        strand_replacement_closes_claims: true,
        cable_retirement_closes_claims: true,
        cable_replacement_closes_claims: true,
        command_owner_can_close_inventory_claims: true,
        runtime_cannot_close_inventory_claims: true,
        migration_034: true,
        trace_cleanup_owner: true,
        worker_can_purge_trace_observations: true,
        api_cannot_purge_trace_observations: true,
        runtime_cannot_purge_trace_observations: true,
        worker_cannot_delete_trace_observations: true,
        runtime_cannot_delete_trace_observations: true,
        migration_035: true,
        lifecycle_preview_tables_rls: true,
        lifecycle_preview_owner: true,
        runtime_can_start_lifecycle_preview: true,
        api_cannot_start_lifecycle_preview: true,
        runtime_cannot_read_lifecycle_preview_table: true,
        worker_can_purge_lifecycle_previews: true,
        worker_cannot_delete_lifecycle_preview_table: true,
        lifecycle_guard_owner: true,
        claim_guard_helper_owner: true,
        runtime_cannot_call_claim_guard_helper: true,
        claim_guard_ids_are_sorted: true,
        runtime_cannot_read_lifecycle_guard: true,
        guard_rows_match_cables: true,
        connection_writer_uses_lifecycle_guard_before_d04: true,
        inventory_writer_uses_lifecycle_guard: true,
        retire_cable_requires_impact_token: true,
        replace_cable_requires_impact_token: true,
        replace_strand_requires_impact_token: true,
        old_retire_cable_signature_denied: true,
        response_snapshot_column: true,
        command_owner_can_update_tube_for_row_locks: true,
        runtime_cannot_update_tube: true,
        api_login_cannot_update_tube: true,
        api_login_is_not_command_owner_member: true,
        command_owner_is_nologin_noinherit_nobypassrls: true,
        legacy_retire_cable_signature_denied: true,
        legacy_replace_strand_signature_denied: true,
        legacy_replace_cable_signature_denied: true,
        api_login_cannot_call_legacy_retire_cable: true,
        api_login_cannot_call_legacy_replace_strand: true,
        api_login_cannot_call_legacy_replace_cable: true,
        runtime_can_call_token_retire_cable: true,
        runtime_can_call_token_replace_strand: true,
        runtime_can_call_token_replace_cable: true,
        migration_036: true,
        recovery_generation_columns: true,
        recovery_case_rls: true,
        recovery_history_rls: true,
        recovery_owner_hardened: true,
        recovery_runtime_executes_contract: true,
        recovery_runtime_has_no_table_access: true,
        worker_cannot_execute_recovery: true,
        worker_claim_return_shape_unchanged: true,
        runtime_tube_for_update_functions: ['replace_strand'],
        runtime_tube_mutator_functions: [],
        connectivity_rls: true,
        observation_rls: true,
        port_reference_fk: true,
        splitter_assignment_fk: true,
        splitter_assignment_endpoint_fk: true,
        permissions: 9,
        runtime_select: false,
        runtime_command_owner: false,
        lock_helper_owner: true,
        d05_can_lock_port: true,
        runtime_cannot_lock_port: true,
        coordinated_attributes_owner: true,
        d05_can_coordinate_attributes: true,
        api_cannot_coordinate_attributes: true,
        d04_runtime_cannot_coordinate_attributes: true,
        d05_runtime_cannot_coordinate_attributes: true,
      });
      const d01PrincipalAcl = await upgradeAdminPool.query<{
        runtime_cannot_update_principal: boolean;
        runtime_cannot_update_principal_status: boolean;
        runtime_can_lock_principal_row: boolean;
        api_login_cannot_update_principal: boolean;
        api_login_cannot_update_principal_status: boolean;
        d01_read_owner_cannot_update_principal_status: boolean;
        api_login_can_assume_d01_runtime: boolean;
        public_cannot_update_principal: boolean;
        principal_owner_is_schema_owner: boolean;
        d01_pin_is_owned_security_definer: boolean;
        unguarded_status_definer_count: number;
        principal_trigger_count: number;
        migration_037: boolean;
        diagnosis_history_owner: boolean;
        diagnosis_history_is_scope_filtered: boolean;
        diagnosis_search_path_is_pinned: boolean;
        diagnosis_cases_are_limited: boolean;
        diagnosis_history_is_limited: boolean;
        diagnosis_has_response_size_guard: boolean;
        diagnosis_omits_proof_and_raw_error: boolean;
        migration_038: boolean;
        d02_runtime_cannot_update_tenant: boolean;
        api_login_cannot_update_tenant: boolean;
        api_login_cannot_access_recovery_tables: boolean;
        d05_runtime_cannot_access_recovery_tables: boolean;
        worker_login_cannot_access_recovery_tables: boolean;
        migration_039: boolean;
        migration_040: boolean;
        escalation_table_rls: boolean;
        recovery_owner_can_select_insert_escalation: boolean;
        recovery_owner_cannot_update_escalation: boolean;
        recovery_runtime_cannot_access_escalation: boolean;
        api_login_cannot_execute_escalation_response: boolean;
        recovery_request_owned_security_definer: boolean;
        migration_041: boolean;
        migration_042: boolean;
        tenant_status_maintenance_owned_by_d02: boolean;
        tenant_status_maintenance_search_path_pinned: boolean;
        migrator_can_execute_tenant_status_maintenance: boolean;
        schema_owner_can_execute_tenant_status_maintenance: boolean;
        api_cannot_execute_tenant_status_maintenance: boolean;
        tenant_status_guard_trigger_count: number;
        bootstrap_owner_can_update_status_column: boolean;
        non_recovery_roles_cannot_dml_recovery_tables: boolean;
        non_recovery_roles_cannot_execute_recovery_contracts: boolean;
        built_in_roles_have_no_recovery_permission_mapping: boolean;
      }>(`SELECT NOT has_table_privilege('fm_d01_runtime','identity.principal','UPDATE')
                  AS runtime_cannot_update_principal,
                 NOT has_column_privilege('fm_d01_runtime','identity.principal','status','UPDATE')
                  AS runtime_cannot_update_principal_status,
                 has_column_privilege('fm_d01_runtime','identity.principal','row_version','UPDATE')
                  AS runtime_can_lock_principal_row,
                  NOT has_table_privilege('fm_api_login','identity.principal','UPDATE')
                   AS api_login_cannot_update_principal,
                  NOT has_column_privilege('fm_api_login','identity.principal','status','UPDATE')
                   AS api_login_cannot_update_principal_status,
                  NOT has_column_privilege('fm_d01_read_owner','identity.principal','status','UPDATE')
                   AS d01_read_owner_cannot_update_principal_status,
                  pg_catalog.pg_has_role('fm_api_login','fm_d01_runtime','MEMBER')
                  AS api_login_can_assume_d01_runtime,
                 NOT EXISTS(
                   SELECT 1 FROM pg_catalog.pg_class c
                   CROSS JOIN LATERAL pg_catalog.aclexplode(
                     COALESCE(c.relacl,pg_catalog.acldefault('r',c.relowner))) acl
                    WHERE c.oid='identity.principal'::regclass AND acl.grantee=0
                      AND acl.privilege_type='UPDATE'
                 ) AND NOT EXISTS(
                   SELECT 1 FROM pg_catalog.pg_attribute a
                   JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
                   CROSS JOIN LATERAL pg_catalog.aclexplode(
                     COALESCE(a.attacl,pg_catalog.acldefault('c',c.relowner))) acl
                    WHERE a.attrelid='identity.principal'::regclass AND a.attnum>0
                      AND NOT a.attisdropped AND acl.grantee=0 AND acl.privilege_type='UPDATE'
                 ) AS public_cannot_update_principal,
                 (SELECT pg_catalog.pg_get_userbyid(c.relowner)='fm_schema_owner'
                    FROM pg_catalog.pg_class c WHERE c.oid='identity.principal'::regclass)
                   AS principal_owner_is_schema_owner,
                 (SELECT p.prosecdef AND pg_catalog.pg_get_userbyid(p.proowner)='fm_d01_read_owner'
                    FROM pg_catalog.pg_proc p
                   WHERE p.oid='identity.pin_active_principal(uuid)'::regprocedure)
                   AS d01_pin_is_owned_security_definer,
                 (SELECT count(*)::integer FROM pg_catalog.pg_proc p
                   WHERE p.prosecdef AND
                     (position('UPDATE IDENTITY.PRINCIPAL' IN upper(pg_catalog.pg_get_functiondef(p.oid)))>0 OR
                      position('UPDATE PRINCIPAL' IN upper(pg_catalog.pg_get_functiondef(p.oid)))>0))
                   AS unguarded_status_definer_count,
                 (SELECT count(*)::integer FROM pg_catalog.pg_trigger t
                   WHERE t.tgrelid='identity.principal'::regclass AND NOT t.tgisinternal)
                   AS principal_trigger_count,
                 EXISTS(SELECT 1 FROM infra.schema_migrations
                     WHERE name='037-phase-02-d01-principal-status-runtime-acl') AS migration_037,
                 (SELECT pg_catalog.pg_get_userbyid(p.proowner)='fm_infra_recovery_owner'
                    AND p.prosecdef
                    FROM pg_catalog.pg_proc p
                   WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                    AS diagnosis_history_owner,
                  (SELECT position('authorization_scope_id' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     AND position('p_scope_id' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     AND position('outbox_recovery_history' IN pg_catalog.pg_get_functiondef(p.oid))>0
                    FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                     AS diagnosis_history_is_scope_filtered,
                  (SELECT p.proconfig @> ARRAY['search_path=pg_catalog']
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                     AS diagnosis_search_path_is_pinned,
                  (SELECT position('LIMIT 10' IN upper(pg_catalog.pg_get_functiondef(p.oid)))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                     AS diagnosis_cases_are_limited,
                  (SELECT position('LIMIT 20' IN upper(pg_catalog.pg_get_functiondef(p.oid)))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                     AS diagnosis_history_is_limited,
                  (SELECT position('65536' IN pg_catalog.pg_get_functiondef(p.oid))>0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                     AS diagnosis_has_response_size_guard,
                  (SELECT position('authorizationProof' IN pg_catalog.pg_get_functiondef(p.oid))=0
                     AND position('lastError' IN pg_catalog.pg_get_functiondef(p.oid))=0
                     AND position('requesterPrincipalId' IN pg_catalog.pg_get_functiondef(p.oid))=0
                     AND position('approverPrincipalId' IN pg_catalog.pg_get_functiondef(p.oid))=0
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'::regprocedure)
                     AS diagnosis_omits_proof_and_raw_error,
                   EXISTS(SELECT 1 FROM infra.schema_migrations
                       WHERE name='038-phase-02-outbox-recovery-diagnosis-history') AS migration_038,
                 NOT has_table_privilege('fm_d02_runtime','access.tenant','UPDATE')
                   AS d02_runtime_cannot_update_tenant,
                 NOT has_table_privilege('fm_api_login','access.tenant','UPDATE')
                   AS api_login_cannot_update_tenant,
                 NOT has_table_privilege('fm_api_login','infra.outbox_recovery_case','SELECT,INSERT,UPDATE,DELETE')
                   AND NOT has_table_privilege('fm_api_login','infra.outbox_recovery_history','SELECT,INSERT,UPDATE,DELETE')
                   AS api_login_cannot_access_recovery_tables,
                 NOT has_table_privilege('fm_d05_runtime','infra.outbox_recovery_case','SELECT,INSERT,UPDATE,DELETE')
                   AND NOT has_table_privilege('fm_d05_runtime','infra.outbox_recovery_history','SELECT,INSERT,UPDATE,DELETE')
                   AS d05_runtime_cannot_access_recovery_tables,
                  NOT has_table_privilege('fm_worker_login','infra.outbox_recovery_case','SELECT,INSERT,UPDATE,DELETE')
                    AND NOT has_table_privilege('fm_worker_login','infra.outbox_recovery_history','SELECT,INSERT,UPDATE,DELETE')
                    AS worker_login_cannot_access_recovery_tables,
                  (SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
                    WHERE oid='infra.outbox_recovery_escalation'::regclass) AS escalation_table_rls,
                  has_table_privilege('fm_infra_recovery_owner','infra.outbox_recovery_escalation','SELECT,INSERT')
                    AS recovery_owner_can_select_insert_escalation,
                  NOT has_table_privilege('fm_infra_recovery_owner','infra.outbox_recovery_escalation','UPDATE,DELETE')
                    AS recovery_owner_cannot_update_escalation,
                  NOT has_table_privilege('fm_infra_recovery_runtime','infra.outbox_recovery_escalation',
                    'SELECT,INSERT,UPDATE,DELETE') AS recovery_runtime_cannot_access_escalation,
                  NOT has_function_privilege('fm_api_login',
                    'infra._outbox_recovery_escalation_response(uuid,boolean)','EXECUTE')
                    AS api_login_cannot_execute_escalation_response,
                  (SELECT p.prosecdef AND pg_catalog.pg_get_userbyid(p.proowner)='fm_infra_recovery_owner'
                     FROM pg_catalog.pg_proc p
                    WHERE p.oid='infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text)'::regprocedure)
                    AS recovery_request_owned_security_definer,
                   EXISTS(SELECT 1 FROM infra.schema_migrations
                       WHERE name='039-phase-02-d02-tenant-status-runtime-acl') AS migration_039,
                   EXISTS(SELECT 1 FROM infra.schema_migrations
                       WHERE name='040-phase-02-bounded-redacted-outbox-diagnosis') AS migration_040,
                    EXISTS(SELECT 1 FROM infra.schema_migrations
                        WHERE name='041-phase-02-recovery-generation-escalation') AS migration_041,
                    EXISTS(SELECT 1 FROM infra.schema_migrations
                        WHERE name='042-phase-02-d02-fenced-tenant-status-maintenance') AS migration_042,
                    (SELECT p.prosecdef AND pg_catalog.pg_get_userbyid(p.proowner)='fm_d02_bootstrap_owner'
                       FROM pg_catalog.pg_proc p
                      WHERE p.oid='access.maintain_tenant_status(uuid,text,bigint,text,text,text)'::regprocedure)
                       AS tenant_status_maintenance_owned_by_d02,
                    (SELECT p.proconfig @> ARRAY['search_path=pg_catalog']
                       FROM pg_catalog.pg_proc p
                      WHERE p.oid='access.maintain_tenant_status(uuid,text,bigint,text,text,text)'::regprocedure)
                       AS tenant_status_maintenance_search_path_pinned,
                     has_function_privilege('fm_migrator',
                       'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
                        AS migrator_can_execute_tenant_status_maintenance,
                     has_function_privilege('fm_schema_owner',
                       'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
                        AS schema_owner_can_execute_tenant_status_maintenance,
                    NOT has_function_privilege('fm_api_login',
                      'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
                       AS api_cannot_execute_tenant_status_maintenance,
                    (SELECT count(*)::integer FROM pg_catalog.pg_trigger t
                      WHERE t.tgrelid='access.tenant'::regclass
                        AND t.tgname='tenant_status_requires_d02_maintenance' AND NOT t.tgisinternal)
                       AS tenant_status_guard_trigger_count,
                    has_column_privilege('fm_d02_bootstrap_owner','access.tenant','status','UPDATE')
                       AS bootstrap_owner_can_update_status_column,
                    NOT EXISTS(
                      SELECT 1 FROM (VALUES('fm_api_login'),('fm_d05_runtime'),
                        ('fm_d11_read_runtime'),('fm_worker_login')) roles(role_name)
                     CROSS JOIN (VALUES('infra.outbox_recovery_case'),
                       ('infra.outbox_recovery_history'),('infra.outbox_recovery_escalation')) tables(table_name)
                    WHERE has_table_privilege(roles.role_name,tables.table_name,
                      'SELECT,INSERT,UPDATE,DELETE')) AS non_recovery_roles_cannot_dml_recovery_tables,
                   NOT EXISTS(
                     SELECT 1 FROM (VALUES('fm_api_login'),('fm_d05_runtime'),
                       ('fm_d11_read_runtime'),('fm_worker_login')) roles(role_name)
                     CROSS JOIN (VALUES
                       ('infra.diagnose_outbox_recovery(text,uuid,uuid,uuid)'),
                       ('infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text)'),
                       ('infra.decide_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text,text)'),
                       ('infra.execute_outbox_recovery(text,uuid,uuid,uuid,bigint,text)'),
                       ('infra.revoke_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text)')) functions(signature)
                     WHERE has_function_privilege(roles.role_name,functions.signature,'EXECUTE'))
                      AS non_recovery_roles_cannot_execute_recovery_contracts,
                    NOT EXISTS(
                      SELECT 1 FROM access.role_permission
                       WHERE role_key IN ('tenant_owner','tenant_admin','platform_operator')
                         AND permission_key LIKE 'outbox.recovery.%')
                      AS built_in_roles_have_no_recovery_permission_mapping`);
      expect(d01PrincipalAcl.rows[0]).toEqual({
        runtime_cannot_update_principal: true,
        runtime_cannot_update_principal_status: true,
        runtime_can_lock_principal_row: true,
        api_login_cannot_update_principal: true,
        api_login_cannot_update_principal_status: true,
        d01_read_owner_cannot_update_principal_status: true,
        api_login_can_assume_d01_runtime: true,
        public_cannot_update_principal: true,
        principal_owner_is_schema_owner: true,
        d01_pin_is_owned_security_definer: true,
        unguarded_status_definer_count: 0,
        principal_trigger_count: 0,
        migration_037: true,
        diagnosis_history_owner: true,
        diagnosis_history_is_scope_filtered: true,
        diagnosis_search_path_is_pinned: true,
        diagnosis_cases_are_limited: true,
        diagnosis_history_is_limited: true,
        diagnosis_has_response_size_guard: true,
        diagnosis_omits_proof_and_raw_error: true,
        migration_038: true,
        d02_runtime_cannot_update_tenant: true,
        api_login_cannot_update_tenant: true,
        api_login_cannot_access_recovery_tables: true,
        d05_runtime_cannot_access_recovery_tables: true,
        worker_login_cannot_access_recovery_tables: true,
        migration_039: true,
        migration_040: true,
        escalation_table_rls: true,
        recovery_owner_can_select_insert_escalation: true,
        recovery_owner_cannot_update_escalation: true,
        recovery_runtime_cannot_access_escalation: true,
        api_login_cannot_execute_escalation_response: true,
        recovery_request_owned_security_definer: true,
        migration_041: true,
        migration_042: true,
        tenant_status_maintenance_owned_by_d02: true,
        tenant_status_maintenance_search_path_pinned: true,
        migrator_can_execute_tenant_status_maintenance: true,
        schema_owner_can_execute_tenant_status_maintenance: true,
        api_cannot_execute_tenant_status_maintenance: true,
        tenant_status_guard_trigger_count: 1,
        bootstrap_owner_can_update_status_column: true,
        non_recovery_roles_cannot_dml_recovery_tables: true,
        non_recovery_roles_cannot_execute_recovery_contracts: true,
        built_in_roles_have_no_recovery_permission_mapping: true,
      });
      await upgradeApiPool.query('BEGIN');
      try {
        await upgradeApiPool.query('SET LOCAL ROLE fm_d01_runtime');
        const lockedPrincipal = await upgradeApiPool.query<{ id: string }>(
          'SELECT id FROM identity.principal WHERE id=$1::uuid FOR UPDATE',
          [principalId],
        );
        expect(lockedPrincipal.rows).toHaveLength(1);
        await expect(
          upgradeApiPool.query(
            "UPDATE identity.principal SET status='DISABLED' WHERE id=$1::uuid",
            [principalId],
          ),
        ).rejects.toThrow(/permission denied/);
      } finally {
        await upgradeApiPool.query('ROLLBACK').catch(() => undefined);
      }
      await upgradeApiPool.query('BEGIN');
      try {
        await upgradeApiPool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await upgradeApiPool.query('SET LOCAL ROLE fm_d02_runtime');
        await expect(
          upgradeApiPool.query("UPDATE access.tenant SET status='SUSPENDED' WHERE id=$1::uuid", [
            tenantId,
          ]),
        ).rejects.toThrow(/permission denied/);
      } finally {
        await upgradeApiPool.query('ROLLBACK').catch(() => undefined);
      }
      await assertTenantStatusAclAndLock(upgradeAdminPool, upgradeApiPool, tenantId);
      expect(connectivity.rows[0]).toEqual({
        connectivity_rls: true,
        port_reference_fk: true,
        splitter_assignment_fk: true,
      });
    } finally {
      await upgradePool.end();
      await upgradeApiPool.end();
      await upgradeAdminPool.end();
      await adminPool.query(`DROP DATABASE IF EXISTS ${upgradeDatabase}`).catch(() => undefined);
      await adminPool.end();
      await rm(migrationDirectory, { recursive: true, force: true });
    }
  }, 240000);

  it('verifies tenant-status ACL and lock contracts on a fresh install', async () => {
    if (!migrationUrl || !apiUrl) throw new Error('Isolated P02 database URLs are required');
    const catalogPool = new Pool({ connectionString: migrationUrl, max: 1 });
    const apiPool = new Pool({ connectionString: apiUrl, max: 2 });
    const fixtureTenant = randomUUID();
    try {
      await catalogPool.query('BEGIN');
      await catalogPool.query("SELECT set_config('app.tenant_id',$1,true)", [fixtureTenant]);
      await catalogPool.query(
        `INSERT INTO access.tenant(id,slug,slug_key,display_name)
         VALUES($1::uuid,'m039-fresh',$2,'M039 fresh ACL fixture')`,
        [fixtureTenant, `m039-${fixtureTenant.slice(0, 8)}`],
      );
      await catalogPool.query(
        'INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)',
        [fixtureTenant],
      );
      await catalogPool.query('COMMIT');

      await assertTenantStatusAclAndLock(catalogPool, apiPool, fixtureTenant);
    } finally {
      await catalogPool.query('ROLLBACK').catch(() => undefined);
      await catalogPool.query('BEGIN').catch(() => undefined);
      await catalogPool
        .query("SELECT set_config('app.tenant_id',$1,true)", [fixtureTenant])
        .catch(() => undefined);
      await catalogPool
        .query('DELETE FROM access.tenant_access_guard WHERE tenant_id=$1::uuid', [fixtureTenant])
        .catch(() => undefined);
      await catalogPool
        .query('DELETE FROM access.tenant WHERE id=$1::uuid', [fixtureTenant])
        .catch(() => undefined);
      await catalogPool.query('COMMIT').catch(() => undefined);
      await catalogPool.end();
      await apiPool.end();
    }
  }, 60000);

  it('fences privileged tenant-status changes by scope and audits them atomically', async () => {
    if (!migrationUrl || !apiUrl) throw new Error('Isolated P02 database URLs are required');
    const operatorConnections = new Pool({ connectionString: migrationUrl, max: 1 });
    const apiConnections = new Pool({ connectionString: apiUrl, max: 1 });
    const waiterConnections = new Pool({ connectionString: migrationUrl, max: 1 });
    const operatorPool = await operatorConnections.connect();
    const apiPool = await apiConnections.connect();
    const waiterPool = await waiterConnections.connect();
    const tenantA = randomUUID();
    const tenantB = randomUUID();
    const requestA = `tenant-status-a-${randomUUID()}`;
    const requestB = `tenant-status-b-${randomUUID()}`;
    try {
      for (const [tenantId, slug] of [
        [tenantA, `status-a-${tenantA.slice(0, 8)}`],
        [tenantB, `status-b-${tenantB.slice(0, 8)}`],
      ] as const) {
        await operatorPool.query('BEGIN');
        await operatorPool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
        await operatorPool.query(
          `INSERT INTO access.tenant(id,slug,slug_key,display_name)
           VALUES($1::uuid,$2,$2,$3)`,
          [tenantId, slug, `Tenant status ${tenantId.slice(0, 8)}`],
        );
        await operatorPool.query(
          'INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)',
          [tenantId],
        );
        await operatorPool.query('SET LOCAL ROLE fm_d02_bootstrap_owner');
        await operatorPool.query(
          `INSERT INTO access.outbox_recovery_scope_guard(scope_kind,scope_id)
           VALUES('TENANT',$1::uuid)`,
          [tenantId],
        );
        await operatorPool.query('COMMIT');
      }

      await apiPool.query('BEGIN');
      await apiPool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantA]);
      await expect(
        apiPool.query("UPDATE access.tenant SET status='SUSPENDED' WHERE id=$1::uuid", [tenantA]),
      ).rejects.toThrow(/permission denied/);
      await apiPool.query('ROLLBACK');

      await operatorPool.query('BEGIN');
      await operatorPool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantA]);
      await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
      await operatorPool.query('SAVEPOINT raw_schema_owner_update');
      await expect(
        operatorPool.query("UPDATE access.tenant SET status='SUSPENDED' WHERE id=$1::uuid", [
          tenantA,
        ]),
      ).rejects.toThrow(/D02 maintenance contract/);
      await operatorPool.query('ROLLBACK TO SAVEPOINT raw_schema_owner_update');
      await operatorPool.query('RELEASE SAVEPOINT raw_schema_owner_update');
      await operatorPool.query('SET LOCAL ROLE fm_d02_bootstrap_owner');
      await operatorPool.query('SAVEPOINT raw_privileged_update');
      await expect(
        operatorPool.query("UPDATE access.tenant SET status='SUSPENDED' WHERE id=$1::uuid", [
          tenantA,
        ]),
      ).rejects.toThrow(/D02 maintenance contract/);
      await operatorPool.query('ROLLBACK TO SAVEPOINT raw_privileged_update');
      await operatorPool.query('RELEASE SAVEPOINT raw_privileged_update');
      await operatorPool.query('SAVEPOINT forged_maintenance_permit');
      await expect(
        operatorPool.query(
          `INSERT INTO access._tenant_status_maintenance_permit(transaction_id,backend_pid,tenant_id)
           VALUES(pg_catalog.txid_current(),pg_catalog.pg_backend_pid(),$1::uuid)`,
          [tenantA],
        ),
      ).rejects.toThrow(/permit requires the D02 maintenance contract/);
      await operatorPool.query('ROLLBACK TO SAVEPOINT forged_maintenance_permit');
      await operatorPool.query('RELEASE SAVEPOINT forged_maintenance_permit');
      await operatorPool.query('RESET ROLE');

      await operatorPool.query('SAVEPOINT cross_tenant_request');
      await expect(
        operatorPool.query(
          `SELECT access.maintain_tenant_status($1::uuid,'ACTIVE',1,'SUSPENDED',$2,'cross-tenant negative')`,
          [tenantB, requestB],
        ),
      ).rejects.toThrow(/scope is unavailable/);
      await operatorPool.query('ROLLBACK TO SAVEPOINT cross_tenant_request');
      await operatorPool.query('RELEASE SAVEPOINT cross_tenant_request');
      const changed = await operatorPool.query<{ maintain_tenant_status: string }>(
        `SELECT access.maintain_tenant_status($1::uuid,'ACTIVE',1,'SUSPENDED',$2,
          'approved isolated status-fence integration test')`,
        [tenantA, requestA],
      );
      expect(changed.rows).toEqual([{ maintain_tenant_status: '2' }]);
      await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
      const state = await operatorPool.query<{
        status: string;
        row_version: string;
        authorization_epoch: string;
      }>(
        `SELECT t.status,t.row_version::text,g.authorization_epoch::text
            FROM access.tenant t
            JOIN access.outbox_recovery_scope_guard g
              ON g.scope_kind='TENANT' AND g.scope_id=t.id
           WHERE t.id=$1::uuid`,
        [tenantA],
      );
      expect(state.rows).toEqual([
        { status: 'SUSPENDED', row_version: '2', authorization_epoch: '2' },
      ]);
      const audit = await operatorPool.query<{
        event_type: string;
        actor_ref: string;
        request_id: string;
        event: Record<string, unknown>;
      }>(
        `SELECT event_type,actor_ref,request_id,
                 pg_catalog.convert_from(canonical_event,'UTF8')::jsonb AS event
            FROM audit.audit_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid
              AND request_id=$2`,
        [tenantA, requestA],
      );
      expect(audit.rows).toEqual([
        {
          event_type: 'access.tenant.status.maintained',
          actor_ref: 'fm_migrator',
          request_id: requestA,
          event: expect.objectContaining({
            tenantId: tenantA,
            previousStatus: 'ACTIVE',
            newStatus: 'SUSPENDED',
            previousRowVersion: 1,
            newRowVersion: 2,
            authorizationEpochAdvanced: true,
            operatorRole: 'fm_migrator',
            requestId: requestA,
          }),
        },
      ]);
      await operatorPool.query('RESET ROLE');

      // A stale expected version must roll back the scope epoch and create no audit row.
      await operatorPool.query('SAVEPOINT stale_version');
      await expect(
        operatorPool.query(
          `SELECT access.maintain_tenant_status($1::uuid,'ACTIVE',1,'ARCHIVED',$2,'stale version')`,
          [tenantA, `${requestA}-stale`],
        ),
      ).rejects.toThrow(/tenant status maintenance version is stale/);
      await operatorPool.query('ROLLBACK TO SAVEPOINT stale_version');
      await operatorPool.query('RELEASE SAVEPOINT stale_version');
      await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
      const noDuplicateAudit = await operatorPool.query<{ count: string }>(
        'SELECT count(*)::text AS count FROM audit.audit_event WHERE scope_id=$1::uuid AND request_id=$2',
        [tenantA, `${requestA}-stale`],
      );
      expect(noDuplicateAudit.rows).toEqual([{ count: '0' }]);
      await operatorPool.query('RESET ROLE');

      // Force the D11 append to fail and prove the status/epoch/audit roll back together.
      await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
      await operatorPool.query(`CREATE FUNCTION access._test_reject_tenant_status_audit()
        RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
          IF NEW.event_type='access.tenant.status.maintained' THEN
            RAISE EXCEPTION 'injected D11 status-audit failure';
          END IF;
          RETURN NEW;
        END $$`);
      await operatorPool.query(`CREATE TRIGGER _test_reject_tenant_status_audit
        BEFORE INSERT ON audit.audit_event FOR EACH ROW
        EXECUTE FUNCTION access._test_reject_tenant_status_audit()`);
      await operatorPool.query('RESET ROLE');
      await operatorPool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantB]);
      await operatorPool.query('SAVEPOINT audit_failure');
      await expect(
        operatorPool.query(
          `SELECT access.maintain_tenant_status($1::uuid,'ACTIVE',1,'SUSPENDED',$2,
            'D11 rollback test')`,
          [tenantB, requestB],
        ),
      ).rejects.toThrow(/injected D11 status-audit failure/);
      await operatorPool.query('ROLLBACK TO SAVEPOINT audit_failure');
      await operatorPool.query('RELEASE SAVEPOINT audit_failure');
      await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
      const rollbackState = await operatorPool.query<{
        status: string;
        row_version: string;
        authorization_epoch: string;
        audit_count: string;
        permits: string;
      }>(
        `SELECT t.status,t.row_version::text,COALESCE(g.authorization_epoch,1)::text AS authorization_epoch,
                 (SELECT count(*)::text FROM audit.audit_event a
                   WHERE a.scope_kind='TENANT' AND a.scope_id=t.id AND a.request_id=$2) AS audit_count
            FROM access.tenant t LEFT JOIN access.outbox_recovery_scope_guard g
              ON g.scope_kind='TENANT' AND g.scope_id=t.id
           WHERE t.id=$1::uuid`,
        [tenantB, requestB],
      );
      expect(rollbackState.rows).toEqual([
        {
          status: 'ACTIVE',
          row_version: '1',
          authorization_epoch: '1',
          audit_count: '0',
        },
      ]);
      await operatorPool.query('SET LOCAL ROLE fm_d02_bootstrap_owner');
      const permits = await operatorPool.query<{ count: string }>(
        'SELECT count(*)::text AS count FROM access._tenant_status_maintenance_permit WHERE tenant_id=$1::uuid',
        [tenantB],
      );
      expect(permits.rows).toEqual([{ count: '0' }]);
      await operatorPool.query('RESET ROLE');
      await operatorPool.query('SET LOCAL ROLE fm_schema_owner');
      await operatorPool.query(
        'DROP TRIGGER _test_reject_tenant_status_audit ON audit.audit_event',
      );
      await operatorPool.query('DROP FUNCTION access._test_reject_tenant_status_audit()');

      // An R2 shared authorization pin must wait while this D02 maintenance
      // transaction holds the same scope guard exclusively.
      await waiterPool.query('BEGIN');
      await waiterPool.query("SELECT set_config('app.tenant_id',$1,true)", [tenantA]);
      const waiterPid = Number(
        (await waiterPool.query<{ pid: number }>('SELECT pg_catalog.pg_backend_pid() AS pid'))
          .rows[0]?.pid,
      );
      const waiterPin = waiterPool.query<{ authorization_epoch: string; status: string }>(
        `SELECT g.authorization_epoch::text,t.status
           FROM access.outbox_recovery_scope_guard g
           JOIN access.tenant t ON t.id=g.scope_id
          WHERE g.scope_kind='TENANT' AND g.scope_id=$1::uuid FOR SHARE OF g`,
        [tenantA],
      );
      const operatorPid = Number(
        (await operatorPool.query<{ pid: number }>('SELECT pg_catalog.pg_backend_pid() AS pid'))
          .rows[0]?.pid,
      );
      let blockers: number[] = [];
      for (let attempt = 0; attempt < 100; attempt += 1) {
        const observed = await operatorPool.query<{ blockers: number[] }>(
          'SELECT pg_catalog.pg_blocking_pids($1::integer) AS blockers',
          [waiterPid],
        );
        blockers = observed.rows[0]?.blockers ?? [];
        if (blockers.includes(operatorPid)) break;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      await operatorPool.query('ROLLBACK');
      const afterRollbackPin = await waiterPin;
      expect(blockers).toContain(operatorPid);
      expect(afterRollbackPin.rows).toEqual([{ authorization_epoch: '1', status: 'ACTIVE' }]);
      console.info(
        '[P02-C2 D02 tenant-status scope-fence waiter]',
        JSON.stringify({
          operatorPid,
          waiterPid,
          waiterBlockedOnOperator: blockers.includes(operatorPid),
          postRollbackEpoch: afterRollbackPin.rows[0]?.authorization_epoch,
          postRollbackStatus: afterRollbackPin.rows[0]?.status,
        }),
      );
      await waiterPool.query('COMMIT');
    } finally {
      await operatorPool.query('ROLLBACK').catch(() => undefined);
      await waiterPool.query('ROLLBACK').catch(() => undefined);
      for (const tenantId of [tenantA, tenantB]) {
        await operatorPool.query('BEGIN').catch(() => undefined);
        await operatorPool
          .query("SELECT set_config('app.tenant_id',$1,true)", [tenantId])
          .catch(() => undefined);
        await operatorPool.query('SET LOCAL ROLE fm_schema_owner').catch(() => undefined);
        await operatorPool
          .query(
            "DELETE FROM access.outbox_recovery_scope_guard WHERE scope_kind='TENANT' AND scope_id=$1::uuid",
            [tenantId],
          )
          .catch(() => undefined);
        await operatorPool
          .query('DELETE FROM access.tenant_access_guard WHERE tenant_id=$1::uuid', [tenantId])
          .catch(() => undefined);
        await operatorPool
          .query('DELETE FROM access.tenant WHERE id=$1::uuid', [tenantId])
          .catch(() => undefined);
        await operatorPool.query('COMMIT').catch(() => undefined);
      }
      operatorPool.release();
      apiPool.release();
      waiterPool.release();
      await operatorConnections.end();
      await apiConnections.end();
      await waiterConnections.end();
    }
  }, 60000);

  it('validates the versioned P02 cross-domain and event manifest addendum', async () => {
    const manifest = await readFile(
      resolve(
        process.cwd(),
        '../../docs/phases/phase-02/G2-P02-IMPLEMENTATION-MANIFEST-ADDENDUM-001.yaml',
      ),
      'utf8',
    );
    expect(manifest).toContain('CFK-018');
    expect(manifest).toContain('source: fiber.endpoint_port_ref.(tenant_id, physical_port_id)');
    expect(manifest).toContain('target: physical.physical_port.(tenant_id, id)');
    expect(manifest).toContain('CFK-019');
    expect(manifest).toContain(
      'source: fiber.splitter_port_assignment.(tenant_id, endpoint_id, physical_port_id)',
    );
    expect(manifest).toContain('synchronous_graph_acyclic: true');
    expect(manifest).toContain('name: connectivity.claim.changed.v1');
    expect(manifest).toContain('name: splitter.mapping.changed.v1');
    expect(manifest).toContain('name: active_port.connection.changed.v1');
    expect(manifest).toContain(
      'forbidden: [D04_to_D05_synchronous_callback, D05_direct_D04_table_write]',
    );
  });

  it('rolls back every pending migration and journal row when a migration fails', async () => {
    if (!migrationUrl || !apiUrl) throw new Error('Isolated P02 database URLs are required');
    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    if (!adminPassword)
      throw new Error('POSTGRES_ADMIN_PASSWORD is required for rollback rehearsal');

    const adminUrl = new URL(apiUrl);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    adminUrl.pathname = '/postgres';
    const adminPool = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    const rollbackUrl = new URL(migrationUrl);
    rollbackUrl.pathname = `/${rollbackDatabase}`;
    const rollbackPool = new Pool({ connectionString: rollbackUrl.toString(), max: 1 });
    const migrationDirectory = await mkdtemp(join(tmpdir(), 'fibermap-p02-rollback-migrations-'));

    try {
      await adminPool.query(
        `CREATE DATABASE ${rollbackDatabase} OWNER fm_schema_owner ENCODING 'UTF8' TEMPLATE template0`,
      );
      await adminPool.query(`REVOKE ALL ON DATABASE ${rollbackDatabase} FROM PUBLIC`);
      await adminPool.query(
        `GRANT CONNECT ON DATABASE ${rollbackDatabase} TO fm_schema_owner,fm_migrator,fm_api_login,fm_worker_login`,
      );
      await rollbackPool.query('CREATE SCHEMA infra AUTHORIZATION fm_schema_owner');
      await writeFile(
        join(migrationDirectory, '001-create-fixture.sql'),
        `-- Up Migration
         CREATE TABLE infra.migration_rollback_fixture(id integer PRIMARY KEY);
         INSERT INTO infra.migration_rollback_fixture VALUES (1);\n`,
      );
      await writeFile(
        join(migrationDirectory, '002-fail-fixture.sql'),
        `-- Up Migration
         ALTER TABLE infra.migration_rollback_fixture ADD COLUMN should_rollback boolean DEFAULT true;
         DO $$ BEGIN RAISE EXCEPTION 'intentional isolated migration rollback probe'; END $$;\n`,
      );
      expect(() =>
        execFileSync('sh', ['../../scripts/migrate.sh'], {
          cwd: process.cwd(),
          env: {
            ...process.env,
            FIM_MIGRATION_DATABASE_URL: rollbackUrl.toString(),
            FIM_MIGRATIONS_DIR: migrationDirectory,
          },
          encoding: 'utf8',
          timeout: 30000,
        }),
      ).toThrow();

      const state = await rollbackPool.query<{
        fixture_table_exists: boolean;
        journal_rows: number;
      }>(`SELECT to_regclass('infra.migration_rollback_fixture') IS NOT NULL AS fixture_table_exists,
                 (SELECT count(*)::integer FROM infra.schema_migrations) AS journal_rows`);
      expect(state.rows[0]).toEqual({ fixture_table_exists: false, journal_rows: 0 });
    } finally {
      await rollbackPool.end();
      await adminPool.query(`DROP DATABASE IF EXISTS ${rollbackDatabase}`).catch(() => undefined);
      await adminPool.end();
      await rm(migrationDirectory, { recursive: true, force: true });
    }
  }, 60000);
});

async function assertTenantStatusAclAndLock(
  catalogPool: Pool,
  apiPool: Pool,
  tenantId: string,
): Promise<void> {
  const acl = await catalogPool.query<{
    tenant_owner: string;
    public_table_update: boolean;
    public_column_update: boolean;
    d02_table_update: boolean;
    d02_column_update: boolean;
    api_table_update: boolean;
    api_column_update: boolean;
    api_is_d02_member: boolean;
    api_is_bootstrap_owner_member: boolean;
    bootstrap_owner_hardened: boolean;
    bootstrap_owner_can_update_status: boolean;
    bootstrap_owner_cannot_update_identity_columns: boolean;
    privileged_tenant_update_functions: number;
    authorized_tenant_status_mutators: number;
    tenant_status_d02_mutator_definition_count: number;
    tenant_status_function_owner_is_d02: boolean;
    tenant_status_function_exec_for_maintenance_roles_only: boolean;
    tenant_status_trigger_installed: boolean;
    bootstrap_create_tenant_exec: boolean;
  }>(`SELECT
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c
         WHERE c.oid='access.tenant'::regclass) AS tenant_owner,
       EXISTS(SELECT 1 FROM pg_catalog.pg_class c
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl,
           pg_catalog.acldefault('r',c.relowner))) acl
        WHERE c.oid='access.tenant'::regclass AND acl.grantee=0 AND acl.privilege_type='UPDATE')
         AS public_table_update,
       EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid='access.tenant'::regclass AND a.attnum>0 AND NOT a.attisdropped
          AND a.attacl IS NOT NULL AND EXISTS(
            SELECT 1 FROM pg_catalog.aclexplode(a.attacl) acl
             WHERE acl.grantee=0 AND acl.privilege_type='UPDATE')) AS public_column_update,
       has_table_privilege('fm_d02_runtime','access.tenant','UPDATE') AS d02_table_update,
       EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid='access.tenant'::regclass AND a.attnum>0 AND NOT a.attisdropped
          AND has_column_privilege('fm_d02_runtime','access.tenant',a.attname,'UPDATE'))
         AS d02_column_update,
       has_table_privilege('fm_api_login','access.tenant','UPDATE') AS api_table_update,
       EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid='access.tenant'::regclass AND a.attnum>0 AND NOT a.attisdropped
          AND has_column_privilege('fm_api_login','access.tenant',a.attname,'UPDATE'))
         AS api_column_update,
       pg_catalog.pg_has_role('fm_api_login','fm_d02_runtime','MEMBER') AS api_is_d02_member,
       pg_catalog.pg_has_role('fm_api_login','fm_d02_bootstrap_owner','MEMBER')
         AS api_is_bootstrap_owner_member,
       (SELECT NOT rolcanlogin AND NOT rolinherit AND NOT rolbypassrls
          FROM pg_catalog.pg_roles WHERE rolname='fm_d02_bootstrap_owner') AS bootstrap_owner_hardened,
        has_column_privilege('fm_d02_bootstrap_owner','access.tenant','status','UPDATE')
          AS bootstrap_owner_can_update_status,
        NOT has_column_privilege('fm_d02_bootstrap_owner','access.tenant','display_name','UPDATE')
          AS bootstrap_owner_cannot_update_identity_columns,
       (SELECT count(*)::integer FROM pg_catalog.pg_proc p
         WHERE p.prosecdef AND
           pg_catalog.pg_get_userbyid(p.proowner) IN ('fm_d02_bootstrap_owner','fm_d02_authz_owner')
           AND upper(pg_catalog.pg_get_functiondef(p.oid)) ~
             '\\mUPDATE[[:space:]]+(access\\.)?tenant\\M')
         AS privileged_tenant_update_functions,
        (SELECT count(*)::integer FROM pg_catalog.pg_proc p
          WHERE p.prosecdef AND upper(pg_catalog.pg_get_functiondef(p.oid)) ~
            '\\mUPDATE[[:space:]]+(access\\.)?tenant\\M') AS authorized_tenant_status_mutators,
        (SELECT count(*)::integer FROM pg_catalog.pg_proc p
          WHERE p.oid='access.maintain_tenant_status(uuid,text,bigint,text,text,text)'::regprocedure
            AND p.prosecdef
            AND position('UPDATE ACCESS.TENANT' IN upper(pg_catalog.pg_get_functiondef(p.oid)))>0)
          AS tenant_status_d02_mutator_definition_count,
        (SELECT p.prosecdef AND pg_catalog.pg_get_userbyid(p.proowner)='fm_d02_bootstrap_owner'
           FROM pg_catalog.pg_proc p
          WHERE p.oid='access.maintain_tenant_status(uuid,text,bigint,text,text,text)'::regprocedure)
          AS tenant_status_function_owner_is_d02,
        has_function_privilege('fm_migrator',
          'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
          AND has_function_privilege('fm_schema_owner',
          'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
          AND NOT has_function_privilege('fm_api_login',
          'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
          AND NOT has_function_privilege('fm_d02_runtime',
          'access.maintain_tenant_status(uuid,text,bigint,text,text,text)','EXECUTE')
          AS tenant_status_function_exec_for_maintenance_roles_only,
        EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
          WHERE t.tgrelid='access.tenant'::regclass
            AND t.tgname='tenant_status_requires_d02_maintenance' AND NOT t.tgisinternal)
          AS tenant_status_trigger_installed,
        has_function_privilege('fm_d02_runtime',
         'access.create_tenant_with_owner(uuid,uuid,text,text,text,uuid)','EXECUTE')
         AS bootstrap_create_tenant_exec`);
  expect(acl.rows[0]).toEqual({
    tenant_owner: 'fm_schema_owner',
    public_table_update: false,
    public_column_update: false,
    d02_table_update: false,
    d02_column_update: false,
    api_table_update: false,
    api_column_update: false,
    api_is_d02_member: true,
    api_is_bootstrap_owner_member: false,
    bootstrap_owner_hardened: true,
    bootstrap_owner_can_update_status: true,
    bootstrap_owner_cannot_update_identity_columns: true,
    privileged_tenant_update_functions: 0,
    authorized_tenant_status_mutators: 0,
    tenant_status_d02_mutator_definition_count: 1,
    tenant_status_function_owner_is_d02: true,
    tenant_status_function_exec_for_maintenance_roles_only: true,
    tenant_status_trigger_installed: true,
    bootstrap_create_tenant_exec: true,
  });

  const client = await apiPool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    await client.query('SAVEPOINT api_direct_update');
    await expect(
      client.query("UPDATE access.tenant SET status='SUSPENDED' WHERE id=$1::uuid", [tenantId]),
    ).rejects.toThrow(/permission denied/);
    await client.query('ROLLBACK TO SAVEPOINT api_direct_update');
    await client.query('RELEASE SAVEPOINT api_direct_update');

    await client.query('SET LOCAL ROLE fm_d02_runtime');
    const tenant = await client.query<{ status: string }>(
      'SELECT status FROM access.tenant WHERE id=$1::uuid',
      [tenantId],
    );
    expect(tenant.rows).toEqual([{ status: 'ACTIVE' }]);
    await client.query('SELECT access.lock_tenant_access_guard($1::uuid)', [tenantId]);
    await client.query('SAVEPOINT d02_direct_update');
    await expect(
      client.query("UPDATE access.tenant SET status='SUSPENDED' WHERE id=$1::uuid", [tenantId]),
    ).rejects.toThrow(/permission denied/);
    await client.query('ROLLBACK TO SAVEPOINT d02_direct_update');
    await client.query('RELEASE SAVEPOINT d02_direct_update');
    await client.query('ROLLBACK');
  } finally {
    await client.query('ROLLBACK').catch(() => undefined);
    client.release();
  }
}
