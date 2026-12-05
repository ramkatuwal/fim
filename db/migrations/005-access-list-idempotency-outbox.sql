-- Up Migration
DROP POLICY tenant_scope_policy ON access.tenant;
CREATE POLICY tenant_scope_policy ON access.tenant
  USING (
    id = NULLIF(current_setting('app.tenant_id', true), '')::uuid OR
    EXISTS (
      SELECT 1 FROM access.membership AS own_membership
      WHERE own_membership.tenant_id = tenant.id
        AND own_membership.principal_id = NULLIF(current_setting('app.principal_id', true), '')::uuid
        AND own_membership.status = 'ACTIVE'
    )
  )
  WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY membership_tenant_policy ON access.membership;
CREATE POLICY membership_self_or_tenant_policy ON access.membership
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid OR
    principal_id = NULLIF(current_setting('app.principal_id', true), '')::uuid
  )
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY membership_role_tenant_policy ON access.membership_role;
CREATE POLICY membership_role_self_or_tenant_policy ON access.membership_role
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid OR
    EXISTS (
      SELECT 1 FROM access.membership AS own_membership
      WHERE own_membership.tenant_id = membership_role.tenant_id
        AND own_membership.id = membership_role.membership_id
        AND own_membership.principal_id = NULLIF(current_setting('app.principal_id', true), '')::uuid
    )
  )
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE TABLE infra.idempotency_record (
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT', 'PLATFORM')),
  scope_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  route text NOT NULL,
  idempotency_key text NOT NULL,
  request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
  response_status integer,
  resource_ref uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY(scope_kind, scope_id, principal_id, route, idempotency_key),
  CHECK ((response_status IS NULL) = (resource_ref IS NULL))
);

CREATE TABLE infra.outbox_event (
  event_id uuid PRIMARY KEY,
  producer_domain text NOT NULL,
  aggregate_ref uuid NOT NULL,
  aggregate_version bigint NOT NULL CHECK (aggregate_version > 0),
  event_type text NOT NULL,
  schema_version integer NOT NULL CHECK (schema_version > 0),
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT', 'PLATFORM')),
  scope_id uuid NOT NULL,
  canonical_payload bytea NOT NULL CHECK (octet_length(canonical_payload) <= 65536),
  created_at timestamptz NOT NULL DEFAULT now(),
  available_at timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'LEASED', 'DELIVERED', 'DEAD')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  lease_owner text,
  lease_until timestamptz,
  last_error text,
  CHECK (
    (status = 'LEASED' AND lease_owner IS NOT NULL AND lease_until IS NOT NULL) OR
    (status <> 'LEASED' AND lease_owner IS NULL AND lease_until IS NULL)
  )
);

CREATE INDEX outbox_pending_idx ON infra.outbox_event(available_at, created_at)
  WHERE status IN ('PENDING', 'LEASED');

GRANT SELECT ON access.tenant, access.membership, access.membership_role TO fm_d02_runtime;
GRANT USAGE, CREATE ON SCHEMA infra TO fm_infra_api_owner;
GRANT SELECT, INSERT, UPDATE ON infra.idempotency_record, infra.outbox_event TO fm_infra_api_owner;

CREATE FUNCTION infra.reserve_idempotency(
  p_scope_kind text,
  p_scope_id uuid,
  p_principal_id uuid,
  p_route text,
  p_key text,
  p_request_hash bytea,
  p_expires_at timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
BEGIN
  INSERT INTO infra.idempotency_record(
    scope_kind, scope_id, principal_id, route, idempotency_key, request_hash, expires_at
  ) VALUES (
    p_scope_kind, p_scope_id, p_principal_id, p_route, p_key, p_request_hash, p_expires_at
  ) ON CONFLICT DO NOTHING;
  RETURN FOUND;
END
$$;

CREATE FUNCTION infra.read_idempotency(
  p_scope_kind text, p_scope_id uuid, p_principal_id uuid, p_route text, p_key text
) RETURNS TABLE(request_hash bytea, response_status integer, resource_ref uuid)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  SELECT i.request_hash, i.response_status, i.resource_ref
  FROM infra.idempotency_record AS i
  WHERE i.scope_kind = p_scope_kind AND i.scope_id = p_scope_id
    AND i.principal_id = p_principal_id AND i.route = p_route
    AND i.idempotency_key = p_key AND i.expires_at > now()
$$;

CREATE FUNCTION infra.complete_idempotency(
  p_scope_kind text, p_scope_id uuid, p_principal_id uuid,
  p_route text, p_key text, p_status integer, p_resource_ref uuid
) RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  UPDATE infra.idempotency_record
    SET response_status = p_status, resource_ref = p_resource_ref
    WHERE scope_kind = p_scope_kind AND scope_id = p_scope_id
      AND principal_id = p_principal_id AND route = p_route AND idempotency_key = p_key
$$;

CREATE FUNCTION infra.enqueue_outbox_event(
  p_event_id uuid, p_producer_domain text, p_aggregate_ref uuid,
  p_aggregate_version bigint, p_event_type text, p_schema_version integer,
  p_scope_kind text, p_scope_id uuid, p_canonical_payload bytea
) RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  INSERT INTO infra.outbox_event(
    event_id, producer_domain, aggregate_ref, aggregate_version, event_type,
    schema_version, scope_kind, scope_id, canonical_payload
  ) VALUES (
    p_event_id, p_producer_domain, p_aggregate_ref, p_aggregate_version, p_event_type,
    p_schema_version, p_scope_kind, p_scope_id, p_canonical_payload
  )
$$;

ALTER FUNCTION infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.read_idempotency(text, uuid, uuid, text, text) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea) OWNER TO fm_infra_api_owner;
REVOKE ALL ON FUNCTION infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz),
  infra.read_idempotency(text, uuid, uuid, text, text),
  infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid),
  infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz),
  infra.read_idempotency(text, uuid, uuid, text, text),
  infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid),
  infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
  TO fm_d02_runtime;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
