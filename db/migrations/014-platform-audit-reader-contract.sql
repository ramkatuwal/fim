-- Up Migration
CREATE FUNCTION access.set_platform_audit_reader(
  p_scope_id uuid,
  p_actor_id uuid,
  p_principal_id uuid,
  p_grant boolean
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, access, identity
AS $$
DECLARE
  v_actor_status text;
  v_target_status text;
BEGIN
  SELECT status INTO v_actor_status FROM identity.principal WHERE id = p_actor_id;
  SELECT status INTO v_target_status FROM identity.principal WHERE id = p_principal_id;
  IF v_actor_status IS DISTINCT FROM 'ACTIVE' OR v_target_status IS DISTINCT FROM 'ACTIVE' OR
     NOT EXISTS (
       SELECT 1 FROM access.role_definition
        WHERE role_key = 'platform_audit_reader' AND scope = 'PLATFORM'
     ) THEN
    RAISE EXCEPTION 'platform audit-reader principal is unavailable' USING ERRCODE = '42501';
  END IF;

  IF p_grant THEN
    INSERT INTO access.access_grant(
      scope_kind, scope_id, principal_id, role_key, granted_by_ref
    ) VALUES ('PLATFORM', p_scope_id, p_principal_id, 'platform_audit_reader', p_actor_id)
    ON CONFLICT (scope_id, principal_id, role_key) WHERE revoked_at IS NULL DO NOTHING;
    RETURN FOUND;
  END IF;

  UPDATE access.access_grant
     SET revoked_at = now(), revoked_by_ref = p_actor_id, row_version = row_version + 1
   WHERE scope_id = p_scope_id AND principal_id = p_principal_id
     AND role_key = 'platform_audit_reader' AND revoked_at IS NULL;
  RETURN FOUND;
END
$$;

ALTER FUNCTION access.set_platform_audit_reader(uuid, uuid, uuid, boolean)
  OWNER TO fm_d02_bootstrap_owner;
SET LOCAL ROLE fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access.set_platform_audit_reader(uuid, uuid, uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.set_platform_audit_reader(uuid, uuid, uuid, boolean)
  TO fm_d02_bootstrap_owner;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
