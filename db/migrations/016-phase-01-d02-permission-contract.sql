-- Up Migration
-- Phase 01 adds a D02-owned permission catalogue and database authorization contract.
-- Runtime roles consume the function; they never write the permission matrix.

DO $$
DECLARE
  v_missing text[];
BEGIN
  SELECT array_agg(required.role_name ORDER BY required.role_name)
    INTO v_missing
    FROM (VALUES
      ('fm_d01_read_owner'),
      ('fm_d02_authz_owner'),
      ('fm_d03_runtime'),
      ('fm_d03_command_owner'),
      ('fm_d04_runtime'),
      ('fm_d04_command_owner')
    ) AS required(role_name)
   WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = required.role_name);
  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION 'Phase 01 role bootstrap is incomplete; missing roles: %', array_to_string(v_missing, ', ');
  END IF;
END
$$;

ALTER TABLE access.role_definition
  ADD CONSTRAINT role_definition_key_scope_uq UNIQUE (role_key, scope);

CREATE TABLE access.permission_definition (
  permission_key text PRIMARY KEY,
  scope text NOT NULL CHECK (scope IN ('TENANT', 'PLATFORM')),
  description text NOT NULL,
  introduced_permission_version integer NOT NULL CHECK (introduced_permission_version > 0),
  UNIQUE (permission_key, scope)
);

CREATE TABLE access.role_permission (
  role_key text NOT NULL,
  permission_key text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('TENANT', 'PLATFORM')),
  PRIMARY KEY (role_key, permission_key),
  FOREIGN KEY (role_key, scope)
    REFERENCES access.role_definition(role_key, scope) ON DELETE RESTRICT,
  FOREIGN KEY (permission_key, scope)
    REFERENCES access.permission_definition(permission_key, scope) ON DELETE RESTRICT
);

INSERT INTO access.permission_definition(permission_key, scope, description, introduced_permission_version) VALUES
  ('platform.tenant.provision', 'PLATFORM', 'Provision a tenant', 1),
  ('platform.status.read', 'PLATFORM', 'Read safe platform status', 1),
  ('audit.platform.read', 'PLATFORM', 'Read platform audit events', 1),
  ('organization.read', 'TENANT', 'Read organizations', 1),
  ('organization.create', 'TENANT', 'Create organizations', 1),
  ('organization.update', 'TENANT', 'Update organizations', 1),
  ('workspace.read', 'TENANT', 'Read workspaces', 1),
  ('workspace.create', 'TENANT', 'Create workspaces', 1),
  ('workspace.update', 'TENANT', 'Update workspaces', 1),
  ('membership.read', 'TENANT', 'Read tenant memberships', 1),
  ('membership.manage', 'TENANT', 'Manage tenant memberships', 1),
  ('role.assign', 'TENANT', 'Assign fixed tenant roles', 1),
  ('audit.tenant.read', 'TENANT', 'Read tenant audit events', 1),
  ('place.read', 'TENANT', 'Read D03 places', 2),
  ('place.create', 'TENANT', 'Create D03 places', 2),
  ('place.update', 'TENANT', 'Update D03 places', 2),
  ('place.lifecycle', 'TENANT', 'Change D03 place lifecycle', 2),
  ('site.read', 'TENANT', 'Read D04 sites', 2),
  ('site.create', 'TENANT', 'Create D04 sites', 2),
  ('site.update', 'TENANT', 'Update D04 sites', 2),
  ('site.lifecycle', 'TENANT', 'Change D04 site lifecycle', 2),
  ('location.read', 'TENANT', 'Read D04 locations', 2),
  ('location.create', 'TENANT', 'Create D04 locations', 2),
  ('location.update', 'TENANT', 'Update or move D04 locations', 2),
  ('location.lifecycle', 'TENANT', 'Change D04 location lifecycle', 2),
  ('support_asset.read', 'TENANT', 'Read D04 support assets', 2),
  ('support_asset.create', 'TENANT', 'Create D04 support assets', 2),
  ('support_asset.update', 'TENANT', 'Update D04 support assets', 2),
  ('support_asset.lifecycle', 'TENANT', 'Change D04 support asset lifecycle', 2),
  ('equipment.read', 'TENANT', 'Read D04 equipment', 2),
  ('equipment.create', 'TENANT', 'Create D04 equipment', 2),
  ('equipment.update', 'TENANT', 'Update D04 equipment', 2),
  ('equipment.install', 'TENANT', 'Install, move, or remove D04 equipment', 2),
  ('equipment.lifecycle', 'TENANT', 'Change D04 equipment lifecycle', 2),
  ('equipment.replace', 'TENANT', 'Replace D04 equipment', 2),
  ('physical_port.read', 'TENANT', 'Read D04 physical ports', 2),
  ('physical_port.create', 'TENANT', 'Create D04 physical ports', 2),
  ('physical_port.update', 'TENANT', 'Update D04 physical ports', 2),
  ('physical_port.lifecycle', 'TENANT', 'Change D04 physical port lifecycle', 2),
  ('physical_port.replace', 'TENANT', 'Replace D04 physical ports', 2);

INSERT INTO access.role_permission(role_key, permission_key, scope)
SELECT 'platform_operator', permission_key, 'PLATFORM'
  FROM access.permission_definition
 WHERE permission_key IN ('platform.tenant.provision', 'platform.status.read');

INSERT INTO access.role_permission(role_key, permission_key, scope)
SELECT 'platform_audit_reader', permission_key, 'PLATFORM'
  FROM access.permission_definition
 WHERE permission_key = 'audit.platform.read';

INSERT INTO access.role_permission(role_key, permission_key, scope)
SELECT role_key, permission_key, 'TENANT'
FROM (VALUES
  ('tenant_owner'), ('tenant_admin')
) AS roles(role_key)
CROSS JOIN access.permission_definition AS p
WHERE p.scope = 'TENANT'
  AND p.permission_key IN (
    'organization.read', 'organization.create', 'organization.update',
    'workspace.read', 'workspace.create', 'workspace.update',
    'membership.read', 'membership.manage',
    'place.read', 'place.create', 'place.update', 'place.lifecycle',
    'site.read', 'site.create', 'site.update', 'site.lifecycle',
    'location.read', 'location.create', 'location.update', 'location.lifecycle',
    'support_asset.read', 'support_asset.create', 'support_asset.update', 'support_asset.lifecycle',
    'equipment.read', 'equipment.create', 'equipment.update', 'equipment.install',
    'equipment.lifecycle', 'equipment.replace',
    'physical_port.read', 'physical_port.create', 'physical_port.update',
    'physical_port.lifecycle', 'physical_port.replace'
  );

INSERT INTO access.role_permission(role_key, permission_key, scope)
VALUES ('tenant_owner', 'role.assign', 'TENANT');

INSERT INTO access.role_permission(role_key, permission_key, scope)
SELECT 'tenant_editor', permission_key, 'TENANT'
  FROM access.permission_definition
 WHERE permission_key IN (
   'organization.read', 'workspace.read', 'workspace.create', 'workspace.update',
   'place.read', 'place.create', 'place.update',
   'site.read', 'site.create', 'site.update',
   'location.read', 'location.create', 'location.update',
   'support_asset.read', 'support_asset.create', 'support_asset.update',
   'equipment.read', 'equipment.create', 'equipment.update', 'equipment.install',
   'physical_port.read', 'physical_port.create', 'physical_port.update'
 );

INSERT INTO access.role_permission(role_key, permission_key, scope)
SELECT 'tenant_viewer', permission_key, 'TENANT'
  FROM access.permission_definition
 WHERE permission_key IN (
   'organization.read', 'workspace.read', 'place.read', 'site.read',
   'location.read', 'support_asset.read', 'equipment.read', 'physical_port.read'
 );

INSERT INTO access.role_permission(role_key, permission_key, scope)
VALUES ('audit_reader', 'audit.tenant.read', 'TENANT');

UPDATE access.role_definition
   SET permission_version = 2
 WHERE scope = 'TENANT';

GRANT USAGE, CREATE ON SCHEMA identity TO fm_d01_read_owner;
GRANT USAGE ON SCHEMA identity TO fm_d02_authz_owner;
GRANT SELECT ON identity.principal TO fm_d01_read_owner;
GRANT USAGE, CREATE ON SCHEMA access TO fm_d02_authz_owner;
GRANT SELECT ON access.tenant, access.membership, access.membership_role,
  access.role_definition, access.permission_definition, access.role_permission
  TO fm_d02_authz_owner;

CREATE FUNCTION identity.is_active_principal(p_principal_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT EXISTS (
    SELECT 1 FROM identity.principal
     WHERE id = p_principal_id AND status = 'ACTIVE'
  )
$$;

ALTER FUNCTION identity.is_active_principal(uuid) OWNER TO fm_d01_read_owner;
SET LOCAL ROLE fm_d01_read_owner;
REVOKE ALL ON FUNCTION identity.is_active_principal(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.is_active_principal(uuid) TO fm_d02_authz_owner;
RESET ROLE;

CREATE FUNCTION access.authorize_tenant_permission(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_permission_key text
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_context_tenant uuid;
  v_context_principal uuid;
  v_authorized boolean;
BEGIN
  BEGIN
    v_context_tenant := NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid;
    v_context_principal := NULLIF(pg_catalog.current_setting('app.principal_id', true), '')::uuid;
  EXCEPTION WHEN SQLSTATE '22P02' THEN
    RETURN false;
  END;

  IF v_context_tenant IS NULL OR v_context_principal IS NULL OR
     p_tenant_id IS NULL OR p_principal_id IS NULL OR p_permission_key IS NULL OR
     p_tenant_id <> v_context_tenant OR p_principal_id <> v_context_principal THEN
    RETURN false;
  END IF;
  IF NOT identity.is_active_principal(p_principal_id) THEN
    RETURN false;
  END IF;

  SELECT true INTO v_authorized
    FROM access.tenant AS t
    JOIN access.membership AS m ON m.tenant_id = t.id
    JOIN access.membership_role AS mr
      ON mr.tenant_id = m.tenant_id AND mr.membership_id = m.id
    JOIN access.role_permission AS rp ON rp.role_key = mr.role_key AND rp.scope = 'TENANT'
    JOIN access.permission_definition AS pd
      ON pd.permission_key = rp.permission_key AND pd.scope = rp.scope
   WHERE t.id = p_tenant_id
     AND t.status = 'ACTIVE'
     AND m.principal_id = p_principal_id
     AND m.status = 'ACTIVE'
     AND mr.revoked_at IS NULL
     AND rp.permission_key = p_permission_key
   LIMIT 1;
  RETURN COALESCE(v_authorized, false);
END
$$;

ALTER FUNCTION access.authorize_tenant_permission(uuid, uuid, text) OWNER TO fm_d02_authz_owner;
SET LOCAL ROLE fm_d02_authz_owner;
REVOKE ALL ON FUNCTION access.authorize_tenant_permission(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.authorize_tenant_permission(uuid, uuid, text)
  TO fm_d02_runtime, fm_d03_command_owner, fm_d04_command_owner;
RESET ROLE;

-- Function-owner roles require schema CREATE only during owner transfer above.
REVOKE CREATE ON SCHEMA identity FROM fm_d01_read_owner;
REVOKE CREATE ON SCHEMA access FROM fm_d02_authz_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
