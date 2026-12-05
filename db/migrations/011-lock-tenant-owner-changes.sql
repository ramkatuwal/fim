-- Up Migration
GRANT SELECT, UPDATE ON access.tenant_access_guard TO fm_d02_bootstrap_owner;

CREATE FUNCTION access.lock_tenant_access_guard(p_tenant_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, access
AS $$
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'tenant access guard scope mismatch' USING ERRCODE = '42501';
  END IF;
  PERFORM tenant_id FROM access.tenant_access_guard
    WHERE tenant_id = p_tenant_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'tenant access guard is unavailable' USING ERRCODE = '42501';
  END IF;
END
$$;

ALTER FUNCTION access.lock_tenant_access_guard(uuid) OWNER TO fm_d02_bootstrap_owner;
SET LOCAL ROLE fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access.lock_tenant_access_guard(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.lock_tenant_access_guard(uuid) TO fm_d02_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
