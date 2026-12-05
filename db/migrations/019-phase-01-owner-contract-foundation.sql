-- Up Migration
-- M1 owner-role foundation. Entity-specific public commands are added with the
-- D03 and D04 workflows in M2/M3; runtime callers receive no base-table access.

GRANT USAGE, CREATE ON SCHEMA geospatial TO fm_d03_command_owner;
GRANT USAGE, CREATE ON SCHEMA physical TO fm_d04_command_owner;
GRANT USAGE ON SCHEMA access, audit, infra TO fm_d03_command_owner, fm_d04_command_owner;
GRANT USAGE ON SCHEMA extensions TO fm_d03_command_owner, fm_d04_command_owner;

SET LOCAL ROLE fm_d02_authz_owner;
GRANT EXECUTE ON FUNCTION access.authorize_tenant_permission(uuid, uuid, text)
  TO fm_d03_command_owner, fm_d04_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d11_append_owner;
GRANT EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
  TO fm_d03_command_owner, fm_d04_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_api_owner;
GRANT EXECUTE ON FUNCTION infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz),
  infra.read_idempotency(text, uuid, uuid, text, text),
  infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid),
  infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
  TO fm_d03_command_owner, fm_d04_command_owner;
RESET ROLE;

CREATE FUNCTION geospatial._assert_authorized(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_permission_key text
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NOT access.authorize_tenant_permission(p_tenant_id, p_principal_id, p_permission_key) THEN
    RAISE EXCEPTION 'tenant resource is unavailable' USING ERRCODE = '42501';
  END IF;
END
$$;
ALTER FUNCTION geospatial._assert_authorized(uuid, uuid, text) OWNER TO fm_d03_command_owner;
SET LOCAL ROLE fm_d03_command_owner;
REVOKE ALL ON FUNCTION geospatial._assert_authorized(uuid, uuid, text) FROM PUBLIC;
RESET ROLE;

CREATE FUNCTION physical._assert_authorized(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_permission_key text
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NOT access.authorize_tenant_permission(p_tenant_id, p_principal_id, p_permission_key) THEN
    RAISE EXCEPTION 'tenant resource is unavailable' USING ERRCODE = '42501';
  END IF;
END
$$;
ALTER FUNCTION physical._assert_authorized(uuid, uuid, text) OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical._assert_authorized(uuid, uuid, text) FROM PUBLIC;
RESET ROLE;

-- Runtime application roles may enter their domain boundary but cannot read or
-- write owner tables until an exact public owner-contract function is granted.
GRANT USAGE ON SCHEMA geospatial TO fm_d03_runtime;
GRANT USAGE ON SCHEMA physical TO fm_d04_runtime;
REVOKE ALL ON geospatial.place FROM PUBLIC, fm_api_login, fm_d03_runtime, fm_d04_runtime;
REVOKE ALL ON physical.site, physical.location, physical.support_asset, physical.equipment,
  physical.equipment_installation, physical.physical_port,
  physical.equipment_replacement, physical.port_replacement,
  physical.equipment_type_version, physical.equipment_type_current,
  physical.equipment_type_catalog_release
  FROM PUBLIC, fm_api_login, fm_d03_runtime, fm_d04_runtime;

REVOKE CREATE ON SCHEMA geospatial FROM fm_d03_command_owner;
REVOKE CREATE ON SCHEMA physical FROM fm_d04_command_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
