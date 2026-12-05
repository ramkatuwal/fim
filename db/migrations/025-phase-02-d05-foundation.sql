-- Up Migration
-- D05 M1 foundation. The role bootstrap must be run with the database
-- administrator before this schema migration, including on upgrade databases.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d05_runtime') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d05_command_owner') THEN
    RAISE EXCEPTION 'Phase 02 D05 role bootstrap is incomplete; run 02-phase02-runtime-roles.sql first';
  END IF;
  IF pg_catalog.pg_has_role('fm_api_login', 'fm_d05_command_owner', 'MEMBER') THEN
    RAISE EXCEPTION 'fm_api_login must not be a member of fm_d05_command_owner';
  END IF;
END
$$;

CREATE SCHEMA fiber AUTHORIZATION fm_schema_owner;
GRANT USAGE ON SCHEMA fiber TO fm_d05_runtime, fm_d05_command_owner;
GRANT USAGE, CREATE ON SCHEMA fiber TO fm_d05_command_owner;
GRANT USAGE ON SCHEMA access, audit, infra, extensions TO fm_d05_command_owner;
GRANT EXECUTE ON FUNCTION extensions.gen_random_uuid() TO fm_d05_command_owner;

-- Phase 02 permissions are additive. No prior permission or role mapping is removed.
INSERT INTO access.permission_definition(permission_key, scope, description, introduced_permission_version) VALUES
  ('fiber.read', 'TENANT', 'Read D05 fiber plant, connectivity, occupancy and history', 3),
  ('fiber.cable.create', 'TENANT', 'Create D05 cable and strand inventory', 3),
  ('fiber.cable.update', 'TENANT', 'Update D05 cable metadata and geometry', 3),
  ('fiber.cable.lifecycle', 'TENANT', 'Retire or replace D05 cable inventory', 3),
  ('fiber.connect', 'TENANT', 'Create and change D05 connectivity claims', 3),
  ('fiber.splice', 'TENANT', 'Create and change D05 splice joints', 3),
  ('fiber.patch', 'TENANT', 'Create and change D05 patch claims', 3),
  ('fiber.splitter.manage', 'TENANT', 'Create and change D05 splitter mappings', 3),
  ('fiber.trace', 'TENANT', 'Trace current and historical D05 physical topology', 3);

INSERT INTO access.role_permission(role_key, permission_key, scope)
SELECT role_key, permission_key, 'TENANT'
  FROM (VALUES ('tenant_owner'), ('tenant_admin')) AS roles(role_key)
 CROSS JOIN access.permission_definition p
 WHERE p.scope = 'TENANT' AND p.introduced_permission_version = 3;

INSERT INTO access.role_permission(role_key, permission_key, scope) VALUES
  ('tenant_editor', 'fiber.read', 'TENANT'),
  ('tenant_editor', 'fiber.cable.create', 'TENANT'),
  ('tenant_editor', 'fiber.cable.update', 'TENANT'),
  ('tenant_editor', 'fiber.connect', 'TENANT'),
  ('tenant_editor', 'fiber.splice', 'TENANT'),
  ('tenant_editor', 'fiber.patch', 'TENANT'),
  ('tenant_editor', 'fiber.splitter.manage', 'TENANT'),
  ('tenant_editor', 'fiber.trace', 'TENANT'),
  ('tenant_viewer', 'fiber.read', 'TENANT'),
  ('tenant_viewer', 'fiber.trace', 'TENANT');

UPDATE access.role_definition SET permission_version = 3 WHERE scope = 'TENANT';

-- D05 command functions use the same narrow cross-domain contracts as D03/D04.
SET LOCAL ROLE fm_d02_authz_owner;
GRANT EXECUTE ON FUNCTION access.authorize_tenant_permission(uuid, uuid, text)
  TO fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d11_append_owner;
GRANT EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
  TO fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_api_owner;
GRANT EXECUTE ON FUNCTION infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz),
  infra.read_idempotency(text, uuid, uuid, text, text),
  infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid),
  infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
  TO fm_d05_command_owner;
RESET ROLE;

CREATE TABLE fiber.topology_revision_shard (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  shard_id smallint NOT NULL CHECK (shard_id BETWEEN 0 AND 4095),
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, shard_id)
);
ALTER TABLE fiber.topology_revision_shard ENABLE ROW LEVEL SECURITY;
ALTER TABLE fiber.topology_revision_shard FORCE ROW LEVEL SECURITY;
CREATE POLICY topology_revision_shard_tenant_policy ON fiber.topology_revision_shard
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON fiber.topology_revision_shard FROM PUBLIC, fm_api_login, fm_d05_runtime;
GRANT SELECT, INSERT, UPDATE ON fiber.topology_revision_shard TO fm_d05_command_owner;

CREATE FUNCTION fiber.endpoint_revision_shard(p_endpoint_id uuid)
RETURNS smallint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT pg_catalog.mod(
    pg_catalog.abs(pg_catalog.hashtextextended(p_endpoint_id::text, 2064334436) % 4096),
    4096
  )::smallint
$$;
ALTER FUNCTION fiber.endpoint_revision_shard(uuid) OWNER TO fm_d05_command_owner;

CREATE FUNCTION fiber.bump_topology_revisions(p_tenant_id uuid, p_endpoint_ids uuid[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_shard smallint;
BEGIN
  IF p_tenant_id IS NULL OR p_endpoint_ids IS NULL THEN
    RAISE EXCEPTION 'tenant and endpoint set are required' USING ERRCODE = '22023';
  END IF;
  IF NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'tenant resource is unavailable' USING ERRCODE = '42501';
  END IF;
  FOR v_shard IN
    SELECT DISTINCT fiber.endpoint_revision_shard(endpoint_id)
      FROM pg_catalog.unnest(p_endpoint_ids) AS endpoints(endpoint_id)
     WHERE endpoint_id IS NOT NULL
     ORDER BY 1
  LOOP
    INSERT INTO fiber.topology_revision_shard(tenant_id, shard_id, revision, updated_at)
    VALUES (p_tenant_id, v_shard, 1, pg_catalog.clock_timestamp())
    ON CONFLICT (tenant_id, shard_id) DO UPDATE
      SET revision = fiber.topology_revision_shard.revision + 1,
          updated_at = pg_catalog.clock_timestamp();
  END LOOP;
END
$$;
ALTER FUNCTION fiber.bump_topology_revisions(uuid, uuid[]) OWNER TO fm_d05_command_owner;

CREATE FUNCTION fiber._assert_authorized(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_permission_key text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  IF NOT access.authorize_tenant_permission(p_tenant_id, p_principal_id, p_permission_key) THEN
    RAISE EXCEPTION 'tenant resource is unavailable' USING ERRCODE = '42501';
  END IF;
END
$$;
ALTER FUNCTION fiber._assert_authorized(uuid, uuid, text) OWNER TO fm_d05_command_owner;

SET LOCAL ROLE fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.endpoint_revision_shard(uuid),
  fiber.bump_topology_revisions(uuid, uuid[]),
  fiber._assert_authorized(uuid, uuid, text)
  FROM PUBLIC, fm_api_login, fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.endpoint_revision_shard(uuid),
  fiber.bump_topology_revisions(uuid, uuid[]),
  fiber._assert_authorized(uuid, uuid, text)
  TO fm_d05_command_owner;
RESET ROLE;

REVOKE CREATE ON SCHEMA fiber FROM fm_d05_command_owner;

-- Forward-only migration. Recovery uses isolated restore/forward repair.
