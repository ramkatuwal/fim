-- Up Migration
REVOKE SELECT ON access.access_grant FROM fm_d02_runtime;

CREATE FUNCTION access.list_my_platform_roles(p_scope_id uuid, p_principal_id uuid)
RETURNS TABLE(role_key text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, access
AS $$
BEGIN
  IF NULLIF(current_setting('app.principal_id', true), '')::uuid IS DISTINCT FROM p_principal_id THEN
    RAISE EXCEPTION 'platform role query is not permitted' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT g.role_key FROM access.access_grant AS g
    WHERE g.scope_kind = 'PLATFORM' AND g.scope_id = p_scope_id
      AND g.principal_id = p_principal_id AND g.revoked_at IS NULL
    ORDER BY g.role_key;
END
$$;

ALTER FUNCTION access.list_my_platform_roles(uuid, uuid) OWNER TO fm_d02_bootstrap_owner;
SET LOCAL ROLE fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access.list_my_platform_roles(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.list_my_platform_roles(uuid, uuid) TO fm_d02_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
