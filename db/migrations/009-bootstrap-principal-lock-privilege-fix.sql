-- Up Migration
SET LOCAL ROLE fm_d02_bootstrap_owner;
CREATE OR REPLACE FUNCTION access.bootstrap_platform_operator(
  p_principal_id uuid,
  p_platform_scope_id uuid,
  p_one_time_token text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, access, identity, extensions
AS $$
DECLARE
  v_expected_digest bytea;
  v_actual_digest bytea;
  v_grant_id uuid;
  v_principal_status text;
BEGIN
  IF length(p_one_time_token) < 40 OR length(p_one_time_token) > 256 THEN
    RAISE EXCEPTION 'invalid bootstrap credential' USING ERRCODE = '42501';
  END IF;
  v_actual_digest := extensions.digest(convert_to(p_one_time_token, 'UTF8'), 'sha256');
  INSERT INTO access.bootstrap_token(platform_scope_id, token_digest)
    VALUES (p_platform_scope_id, v_actual_digest) ON CONFLICT (platform_scope_id) DO NOTHING;
  SELECT token_digest INTO STRICT v_expected_digest
    FROM access.bootstrap_token
    WHERE platform_scope_id = p_platform_scope_id AND consumed_at IS NULL FOR UPDATE;
  IF v_expected_digest <> v_actual_digest THEN
    RAISE EXCEPTION 'invalid bootstrap credential' USING ERRCODE = '42501';
  END IF;

  SELECT status INTO v_principal_status FROM identity.principal WHERE id = p_principal_id;
  IF v_principal_status IS DISTINCT FROM 'ACTIVE' THEN
    RAISE EXCEPTION 'bootstrap principal is unavailable' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM access.role_definition WHERE role_key = 'platform_operator' AND scope = 'PLATFORM'
  ) THEN
    RAISE EXCEPTION 'platform role definition is missing';
  END IF;

  INSERT INTO access.access_grant(
    scope_kind, scope_id, principal_id, role_key, granted_by_ref
  ) VALUES (
    'PLATFORM', p_platform_scope_id, p_principal_id, 'platform_operator', 'system:deployment-bootstrap'
  ) RETURNING grant_id INTO v_grant_id;
  UPDATE access.bootstrap_token SET consumed_at = now()
    WHERE platform_scope_id = p_platform_scope_id;
  RETURN v_grant_id;
END
$$;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
