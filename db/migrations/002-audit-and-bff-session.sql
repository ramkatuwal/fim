-- Up Migration
CREATE TABLE audit.chain_head (
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT', 'PLATFORM')),
  scope_id uuid NOT NULL,
  last_sequence bigint NOT NULL CHECK (last_sequence >= 0),
  last_hash bytea NOT NULL CHECK (octet_length(last_hash) = 32),
  PRIMARY KEY (scope_kind, scope_id)
);

CREATE TABLE audit.audit_event (
  event_id uuid NOT NULL DEFAULT extensions.gen_random_uuid() PRIMARY KEY,
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT', 'PLATFORM')),
  scope_id uuid NOT NULL,
  sequence bigint NOT NULL CHECK (sequence > 0),
  event_type text NOT NULL,
  schema_version integer NOT NULL CHECK (schema_version > 0),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  actor_ref text NOT NULL,
  object_ref text,
  request_id text NOT NULL,
  canonical_event bytea NOT NULL,
  payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
  previous_hash bytea NOT NULL CHECK (octet_length(previous_hash) = 32),
  event_hash bytea NOT NULL CHECK (octet_length(event_hash) = 32),
  UNIQUE (scope_kind, scope_id, sequence)
);

CREATE INDEX audit_event_scope_time_idx ON audit.audit_event(scope_kind, scope_id, occurred_at DESC);

CREATE TABLE infra.oidc_login_state (
  state_digest bytea PRIMARY KEY CHECK (octet_length(state_digest) = 32),
  nonce text NOT NULL,
  encrypted_pkce_verifier bytea NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX oidc_login_state_expiry_idx ON infra.oidc_login_state(expires_at);

CREATE TABLE infra.web_session (
  session_digest bytea PRIMARY KEY CHECK (octet_length(session_digest) = 32),
  principal_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  csrf_digest bytea NOT NULL CHECK (octet_length(csrf_digest) = 32),
  revoked_at timestamptz,
  CHECK (idle_expires_at <= absolute_expires_at)
);

REVOKE ALL ON audit.chain_head, audit.audit_event, infra.oidc_login_state, infra.web_session FROM PUBLIC;
REVOKE ALL ON SCHEMA audit, infra FROM PUBLIC;
GRANT USAGE ON SCHEMA audit TO fm_d01_runtime, fm_d02_runtime, fm_d12_runtime;
GRANT USAGE ON SCHEMA infra TO fm_d01_runtime, fm_d02_runtime, fm_d12_runtime;

GRANT SELECT, INSERT, UPDATE ON audit.chain_head, audit.audit_event TO fm_d11_append_owner;
GRANT USAGE, CREATE ON SCHEMA audit TO fm_d11_append_owner;
GRANT USAGE ON SCHEMA extensions TO fm_d11_append_owner;
GRANT SELECT, INSERT, UPDATE ON infra.oidc_login_state, infra.web_session TO fm_infra_api_owner;
GRANT USAGE, CREATE ON SCHEMA infra TO fm_infra_api_owner;

CREATE FUNCTION audit._frame(value bytea) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$ SELECT pg_catalog.int4send(octet_length(value)) || value $$;

CREATE FUNCTION audit._event_hash(
  p_scope_kind text,
  p_scope_id uuid,
  p_sequence bigint,
  p_previous_hash bytea,
  p_canonical_event bytea
) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$
  SELECT extensions.digest(
    pg_catalog.convert_to('FIM-AUDIT-EVENT-v1', 'UTF8') ||
    audit._frame(pg_catalog.convert_to(p_scope_kind, 'UTF8')) ||
    audit._frame(pg_catalog.uuid_send(p_scope_id)) ||
    audit._frame(pg_catalog.int8send(p_sequence)) ||
    audit._frame(p_previous_hash) ||
    audit._frame(p_canonical_event),
    'sha256'
  )
$$;

CREATE FUNCTION audit.initialize_platform_scope(p_scope_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit, extensions
AS $$
DECLARE
  v_genesis bytea;
  v_payload bytea := convert_to('{"eventType":"platform.audit_scope.initialized","schemaVersion":1}', 'UTF8');
  v_payload_digest bytea;
  v_event_hash bytea;
BEGIN
  v_genesis := extensions.digest(
    convert_to('FIM-AUDIT-GENESIS-v1', 'UTF8') ||
    audit._frame(convert_to('PLATFORM', 'UTF8')) || audit._frame(uuid_send(p_scope_id)),
    'sha256'
  );
  INSERT INTO audit.chain_head(scope_kind, scope_id, last_sequence, last_hash)
    VALUES ('PLATFORM', p_scope_id, 0, v_genesis)
    ON CONFLICT (scope_kind, scope_id) DO NOTHING;
  IF NOT FOUND THEN
    RETURN false;
  END IF;

  v_payload_digest := extensions.digest(v_payload, 'sha256');
  v_event_hash := audit._event_hash('PLATFORM', p_scope_id, 1, v_genesis, v_payload);
  INSERT INTO audit.audit_event(
    scope_kind, scope_id, sequence, event_type, schema_version, actor_ref,
    request_id, canonical_event, payload_digest, previous_hash, event_hash
  ) VALUES (
    'PLATFORM', p_scope_id, 1, 'platform.audit_scope.initialized', 1,
    'system:deployment-bootstrap', 'bootstrap:' || p_scope_id::text, v_payload,
    v_payload_digest, v_genesis, v_event_hash
  );
  UPDATE audit.chain_head SET last_sequence = 1, last_hash = v_event_hash
    WHERE scope_kind = 'PLATFORM' AND scope_id = p_scope_id;
  RETURN true;
END
$$;

CREATE FUNCTION audit.append_event(
  p_scope_kind text,
  p_scope_id uuid,
  p_event_type text,
  p_schema_version integer,
  p_actor_ref text,
  p_object_ref text,
  p_request_id text,
  p_canonical_event bytea
) RETURNS TABLE(event_sequence bigint, event_hash bytea)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit, extensions
AS $$
DECLARE
  v_head audit.chain_head%ROWTYPE;
  v_genesis bytea;
  v_digest bytea;
BEGIN
  IF p_scope_kind NOT IN ('TENANT', 'PLATFORM') OR p_schema_version < 1 OR
     octet_length(p_canonical_event) > 65536 THEN
    RAISE EXCEPTION 'invalid audit event';
  END IF;

  v_genesis := extensions.digest(
    convert_to('FIM-AUDIT-GENESIS-v1', 'UTF8') ||
    audit._frame(convert_to(p_scope_kind, 'UTF8')) || audit._frame(uuid_send(p_scope_id)),
    'sha256'
  );
  INSERT INTO audit.chain_head(scope_kind, scope_id, last_sequence, last_hash)
    VALUES (p_scope_kind, p_scope_id, 0, v_genesis)
    ON CONFLICT (scope_kind, scope_id) DO NOTHING;

  SELECT * INTO STRICT v_head FROM audit.chain_head
    WHERE scope_kind = p_scope_kind AND scope_id = p_scope_id FOR UPDATE;
  event_sequence := v_head.last_sequence + 1;
  event_hash := audit._event_hash(p_scope_kind, p_scope_id, event_sequence, v_head.last_hash, p_canonical_event);
  v_digest := extensions.digest(p_canonical_event, 'sha256');

  INSERT INTO audit.audit_event(
    scope_kind, scope_id, sequence, event_type, schema_version, actor_ref,
    object_ref, request_id, canonical_event, payload_digest, previous_hash, event_hash
  ) VALUES (
    p_scope_kind, p_scope_id, event_sequence, p_event_type, p_schema_version, p_actor_ref,
    p_object_ref, p_request_id, p_canonical_event, v_digest, v_head.last_hash, event_hash
  );
  UPDATE audit.chain_head SET last_sequence = event_sequence, last_hash = event_hash
    WHERE scope_kind = p_scope_kind AND scope_id = p_scope_id;
  RETURN NEXT;
END
$$;

ALTER FUNCTION audit.initialize_platform_scope(uuid) OWNER TO fm_d11_append_owner;
ALTER FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea) OWNER TO fm_d11_append_owner;
GRANT EXECUTE ON FUNCTION audit._frame(bytea), audit._event_hash(text, uuid, bigint, bytea, bytea)
  TO fm_d11_append_owner;
REVOKE ALL ON FUNCTION audit.initialize_platform_scope(uuid),
  audit.append_event(text, uuid, text, integer, text, text, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.initialize_platform_scope(uuid) TO fm_d01_runtime;
GRANT EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
  TO fm_d01_runtime, fm_d02_runtime, fm_d12_runtime;
REVOKE ALL ON FUNCTION audit._frame(bytea), audit._event_hash(text, uuid, bigint, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION infra.create_oidc_login_state(
  p_state_digest bytea, p_nonce text, p_encrypted_verifier bytea, p_expires_at timestamptz
) RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  INSERT INTO infra.oidc_login_state(state_digest, nonce, encrypted_pkce_verifier, expires_at)
  VALUES (p_state_digest, p_nonce, p_encrypted_verifier, p_expires_at)
$$;

CREATE FUNCTION infra.consume_oidc_login_state(p_state_digest bytea)
RETURNS TABLE(login_nonce text, encrypted_pkce_verifier bytea)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  UPDATE infra.oidc_login_state
    SET consumed_at = now()
    WHERE state_digest = p_state_digest AND consumed_at IS NULL AND expires_at > now()
    RETURNING nonce, encrypted_pkce_verifier
$$;

CREATE FUNCTION infra.create_web_session(
  p_session_digest bytea, p_principal_id uuid, p_csrf_digest bytea,
  p_idle_expires_at timestamptz, p_absolute_expires_at timestamptz
) RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  INSERT INTO infra.web_session(session_digest, principal_id, csrf_digest, idle_expires_at, absolute_expires_at)
  VALUES (p_session_digest, p_principal_id, p_csrf_digest, p_idle_expires_at, p_absolute_expires_at)
$$;

CREATE FUNCTION infra.read_web_session(p_session_digest bytea)
RETURNS TABLE(session_principal_id uuid, session_csrf_digest bytea)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  UPDATE infra.web_session
    SET last_seen_at = now(), idle_expires_at = LEAST(now() + interval '30 minutes', absolute_expires_at)
    WHERE session_digest = p_session_digest AND revoked_at IS NULL
      AND idle_expires_at > now() AND absolute_expires_at > now()
    RETURNING principal_id, csrf_digest
$$;

CREATE FUNCTION infra.revoke_web_session(p_session_digest bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  UPDATE infra.web_session SET revoked_at = now()
    WHERE session_digest = p_session_digest AND revoked_at IS NULL
$$;

ALTER FUNCTION infra.create_oidc_login_state(bytea, text, bytea, timestamptz) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.consume_oidc_login_state(bytea) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.create_web_session(bytea, uuid, bytea, timestamptz, timestamptz) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.read_web_session(bytea) OWNER TO fm_infra_api_owner;
ALTER FUNCTION infra.revoke_web_session(bytea) OWNER TO fm_infra_api_owner;
REVOKE ALL ON FUNCTION infra.create_oidc_login_state(bytea, text, bytea, timestamptz),
  infra.consume_oidc_login_state(bytea), infra.create_web_session(bytea, uuid, bytea, timestamptz, timestamptz),
  infra.read_web_session(bytea), infra.revoke_web_session(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.create_oidc_login_state(bytea, text, bytea, timestamptz),
  infra.consume_oidc_login_state(bytea), infra.create_web_session(bytea, uuid, bytea, timestamptz, timestamptz),
  infra.read_web_session(bytea), infra.revoke_web_session(bytea)
  TO fm_d01_runtime, fm_d02_runtime, fm_d12_runtime;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
