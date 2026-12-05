-- Up Migration
CREATE TABLE access.bootstrap_token (
  platform_scope_id uuid PRIMARY KEY,
  token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
  consumed_at timestamptz
);

CREATE TABLE access.tenant_provisioning_record (
  tenant_id uuid PRIMARY KEY REFERENCES access.tenant(id) ON DELETE RESTRICT,
  initial_owner_membership_id uuid NOT NULL,
  initiated_by_ref uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, initial_owner_membership_id)
    REFERENCES access.membership(tenant_id, id) ON DELETE RESTRICT
);
ALTER TABLE access.tenant_provisioning_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.tenant_provisioning_record FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_provisioning_policy ON access.tenant_provisioning_record
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON access.bootstrap_token FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA access TO fm_d02_bootstrap_owner;
GRANT USAGE ON SCHEMA identity, extensions TO fm_d02_bootstrap_owner;
GRANT SELECT, INSERT, UPDATE ON access.bootstrap_token, access.access_grant,
  access.tenant, access.tenant_access_guard, access.membership, access.membership_role,
  access.tenant_provisioning_record
  TO fm_d02_bootstrap_owner;
GRANT SELECT ON identity.principal, access.role_definition TO fm_d02_bootstrap_owner;

CREATE FUNCTION access.bootstrap_platform_operator(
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

  SELECT status INTO v_principal_status FROM identity.principal WHERE id = p_principal_id FOR SHARE;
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

ALTER FUNCTION access.bootstrap_platform_operator(uuid, uuid, text) OWNER TO fm_d02_bootstrap_owner;
SET LOCAL ROLE fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access.bootstrap_platform_operator(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.bootstrap_platform_operator(uuid, uuid, text) TO fm_schema_owner;
RESET ROLE;

CREATE FUNCTION access.create_tenant_with_owner(
  p_actor_id uuid,
  p_platform_scope_id uuid,
  p_slug text,
  p_slug_key text,
  p_display_name text,
  p_initial_owner_id uuid
) RETURNS TABLE(created_tenant_id uuid, owner_membership_id uuid)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, access, identity, extensions
AS $$
DECLARE
  v_tenant_id uuid := extensions.gen_random_uuid();
  v_membership_id uuid := extensions.gen_random_uuid();
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM access.access_grant AS g
    JOIN identity.principal AS p ON p.id = g.principal_id
    WHERE g.scope_kind = 'PLATFORM' AND g.scope_id = p_platform_scope_id
      AND g.principal_id = p_actor_id AND g.role_key = 'platform_operator'
      AND g.revoked_at IS NULL AND p.status = 'ACTIVE'
  ) THEN
    RAISE EXCEPTION 'tenant provisioning is not permitted' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM identity.principal
    WHERE id = p_initial_owner_id AND status = 'ACTIVE'
  ) THEN
    RAISE EXCEPTION 'initial owner is unavailable' USING ERRCODE = '42501';
  END IF;

  PERFORM set_config('app.principal_id', p_actor_id::text, true);
  PERFORM set_config('app.tenant_id', v_tenant_id::text, true);
  INSERT INTO access.tenant(id, slug, slug_key, display_name)
    VALUES (v_tenant_id, p_slug, p_slug_key, p_display_name);
  INSERT INTO access.tenant_access_guard(tenant_id) VALUES (v_tenant_id);
  INSERT INTO access.membership(tenant_id, id, principal_id)
    VALUES (v_tenant_id, v_membership_id, p_initial_owner_id);
  INSERT INTO access.membership_role(tenant_id, membership_id, role_key, granted_by_ref)
    VALUES (v_tenant_id, v_membership_id, 'tenant_owner', p_actor_id);
  INSERT INTO access.tenant_provisioning_record(
    tenant_id, initial_owner_membership_id, initiated_by_ref
  ) VALUES (v_tenant_id, v_membership_id, p_actor_id);
  created_tenant_id := v_tenant_id;
  owner_membership_id := v_membership_id;
  RETURN NEXT;
END
$$;

CREATE FUNCTION access.read_tenant_provision_result(
  p_actor_id uuid, p_platform_scope_id uuid, p_tenant_id uuid
) RETURNS TABLE(
  tenant_id uuid, slug text, display_name text, status text,
  initial_owner_membership_id uuid, row_version bigint
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, access, identity
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM access.access_grant AS g
    JOIN identity.principal AS p ON p.id = g.principal_id
    WHERE g.scope_kind = 'PLATFORM' AND g.scope_id = p_platform_scope_id
      AND g.principal_id = p_actor_id AND g.role_key = 'platform_operator'
      AND g.revoked_at IS NULL AND p.status = 'ACTIVE'
  ) THEN
    RAISE EXCEPTION 'tenant provisioning is not permitted' USING ERRCODE = '42501';
  END IF;
  PERFORM set_config('app.principal_id', p_actor_id::text, true);
  PERFORM set_config('app.tenant_id', p_tenant_id::text, true);
  RETURN QUERY
    SELECT t.id, t.slug, t.display_name, t.status, pr.initial_owner_membership_id, t.row_version
    FROM access.tenant AS t
    JOIN access.tenant_provisioning_record AS pr ON pr.tenant_id = t.id
    WHERE t.id = p_tenant_id
    LIMIT 1;
END
$$;

ALTER FUNCTION access.create_tenant_with_owner(uuid, uuid, text, text, text, uuid)
  OWNER TO fm_d02_bootstrap_owner;
ALTER FUNCTION access.read_tenant_provision_result(uuid, uuid, uuid)
  OWNER TO fm_d02_bootstrap_owner;
SET LOCAL ROLE fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access.create_tenant_with_owner(uuid, uuid, text, text, text, uuid),
  access.read_tenant_provision_result(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.create_tenant_with_owner(uuid, uuid, text, text, text, uuid),
  access.read_tenant_provision_result(uuid, uuid, uuid) TO fm_d02_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
