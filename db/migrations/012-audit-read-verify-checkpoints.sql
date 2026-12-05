-- Up Migration
CREATE TABLE audit.checkpoint (
  checkpoint_id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT', 'PLATFORM')),
  scope_id uuid NOT NULL,
  through_sequence bigint NOT NULL CHECK (through_sequence > 0),
  head_hash bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  algorithm text NOT NULL CHECK (algorithm = 'Ed25519'),
  key_id text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 128),
  signature bytea NOT NULL CHECK (octet_length(signature) = 64),
  created_at timestamptz NOT NULL,
  canonical_format_version integer NOT NULL CHECK (canonical_format_version = 1),
  UNIQUE (scope_kind, scope_id, through_sequence, key_id)
);

GRANT USAGE ON SCHEMA audit TO fm_d11_read_runtime;
GRANT USAGE ON SCHEMA audit TO fm_d11_checkpoint_writer;
GRANT USAGE, CREATE ON SCHEMA audit TO fm_d11_read_owner;
GRANT SELECT ON audit.chain_head, audit.audit_event TO fm_d11_read_owner;
GRANT SELECT, INSERT ON audit.checkpoint TO fm_d11_read_owner;
GRANT USAGE ON SCHEMA extensions TO fm_d11_read_owner;
GRANT EXECUTE ON FUNCTION audit._frame(bytea), audit._event_hash(text, uuid, bigint, bytea, bytea)
  TO fm_d11_read_owner;

CREATE FUNCTION audit.list_events(
  p_scope_kind text,
  p_scope_id uuid,
  p_principal_id uuid,
  p_after_sequence bigint,
  p_limit integer,
  p_event_type text DEFAULT NULL
) RETURNS TABLE(
  event_id uuid,
  sequence bigint,
  occurred_at timestamptz,
  event_type text,
  actor_ref text,
  object_ref text,
  request_id text,
  canonical_event text,
  event_hash bytea
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit
AS $$
BEGIN
  IF p_scope_kind NOT IN ('TENANT', 'PLATFORM') OR p_after_sequence < 0 OR
     p_limit < 1 OR p_limit > 100 OR
     NULLIF(current_setting('app.principal_id', true), '')::uuid IS DISTINCT FROM p_principal_id THEN
    RAISE EXCEPTION 'audit read is not permitted' USING ERRCODE = '42501';
  END IF;
  IF p_scope_kind = 'TENANT' AND
     NULLIF(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_scope_id THEN
    RAISE EXCEPTION 'audit scope is not permitted' USING ERRCODE = '42501';
  END IF;
  IF p_scope_kind = 'PLATFORM' AND
     NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'platform audit scope is not permitted' USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
    SELECT e.event_id, e.sequence, e.occurred_at, e.event_type, e.actor_ref,
           e.object_ref, e.request_id, convert_from(e.canonical_event, 'UTF8'), e.event_hash
    FROM audit.audit_event AS e
    WHERE e.scope_kind = p_scope_kind AND e.scope_id = p_scope_id
      AND e.sequence > p_after_sequence
      AND (p_event_type IS NULL OR e.event_type = p_event_type)
    ORDER BY e.sequence
    LIMIT p_limit;
END
$$;

CREATE FUNCTION audit.verify_scope(p_scope_kind text, p_scope_id uuid)
RETURNS TABLE(
  verified boolean,
  last_verified_sequence bigint,
  failure_sequence bigint,
  failure_reason text,
  head_sequence bigint
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit, extensions
AS $$
DECLARE
  v_genesis bytea;
  v_previous bytea;
  v_expected_sequence bigint := 1;
  v_event record;
  v_head audit.chain_head%ROWTYPE;
BEGIN
  IF p_scope_kind NOT IN ('TENANT', 'PLATFORM') THEN
    RAISE EXCEPTION 'audit scope kind is invalid';
  END IF;
  IF NULLIF(current_setting('app.principal_id', true), '') IS NULL OR
     (p_scope_kind = 'TENANT' AND
       NULLIF(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_scope_id) OR
     (p_scope_kind = 'PLATFORM' AND NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL) THEN
    RAISE EXCEPTION 'audit verification scope is not permitted' USING ERRCODE = '42501';
  END IF;
  v_genesis := extensions.digest(
    convert_to('FIM-AUDIT-GENESIS-v1', 'UTF8') ||
    audit._frame(convert_to(p_scope_kind, 'UTF8')) || audit._frame(uuid_send(p_scope_id)),
    'sha256'
  );
  v_previous := v_genesis;

  SELECT * INTO v_head FROM audit.chain_head
   WHERE scope_kind = p_scope_kind AND scope_id = p_scope_id;
  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 0::bigint, 0::bigint, 'chain head is missing'::text, 0::bigint;
    RETURN;
  END IF;

  FOR v_event IN
    SELECT sequence, canonical_event, payload_digest, previous_hash, event_hash
      FROM audit.audit_event
     WHERE scope_kind = p_scope_kind AND scope_id = p_scope_id
     ORDER BY sequence
  LOOP
    IF v_event.sequence <> v_expected_sequence THEN
      RETURN QUERY SELECT false, v_expected_sequence - 1, v_expected_sequence,
                          'sequence gap or reordering'::text, v_head.last_sequence;
      RETURN;
    END IF;
    IF v_event.previous_hash <> v_previous THEN
      RETURN QUERY SELECT false, v_expected_sequence - 1, v_expected_sequence,
                          'previous hash mismatch'::text, v_head.last_sequence;
      RETURN;
    END IF;
    IF v_event.payload_digest <> extensions.digest(v_event.canonical_event, 'sha256') THEN
      RETURN QUERY SELECT false, v_expected_sequence - 1, v_expected_sequence,
                          'payload digest mismatch'::text, v_head.last_sequence;
      RETURN;
    END IF;
    IF v_event.event_hash <> audit._event_hash(
      p_scope_kind, p_scope_id, v_expected_sequence, v_previous, v_event.canonical_event
    ) THEN
      RETURN QUERY SELECT false, v_expected_sequence - 1, v_expected_sequence,
                          'event hash mismatch'::text, v_head.last_sequence;
      RETURN;
    END IF;
    v_previous := v_event.event_hash;
    v_expected_sequence := v_expected_sequence + 1;
  END LOOP;

  IF v_head.last_sequence <> v_expected_sequence - 1 OR v_head.last_hash <> v_previous THEN
    RETURN QUERY SELECT false, v_expected_sequence - 1, v_expected_sequence,
                        'chain head does not match event history'::text, v_head.last_sequence;
    RETURN;
  END IF;
  RETURN QUERY SELECT true, v_head.last_sequence, NULL::bigint, NULL::text, v_head.last_sequence;
END
$$;

CREATE FUNCTION audit.list_checkpoints(p_scope_kind text, p_scope_id uuid)
RETURNS TABLE(
  checkpoint_id uuid,
  scope_kind text,
  scope_id uuid,
  through_sequence bigint,
  head_hash bytea,
  algorithm text,
  key_id text,
  signature bytea,
  created_at timestamptz,
  canonical_format_version integer
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit
AS $$
BEGIN
  IF p_scope_kind NOT IN ('TENANT', 'PLATFORM') THEN
    RAISE EXCEPTION 'audit scope kind is invalid';
  END IF;
  IF NULLIF(current_setting('app.principal_id', true), '') IS NULL OR
     (p_scope_kind = 'TENANT' AND
       NULLIF(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_scope_id) OR
     (p_scope_kind = 'PLATFORM' AND NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL) THEN
    RAISE EXCEPTION 'checkpoint read scope is not permitted' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY SELECT c.checkpoint_id, c.scope_kind, c.scope_id, c.through_sequence,
                      c.head_hash, c.algorithm, c.key_id, c.signature, c.created_at,
                      c.canonical_format_version
    FROM audit.checkpoint AS c
   WHERE c.scope_kind = p_scope_kind AND c.scope_id = p_scope_id
   ORDER BY c.through_sequence DESC;
END
$$;

CREATE FUNCTION audit.store_checkpoint(
  p_scope_kind text,
  p_scope_id uuid,
  p_through_sequence bigint,
  p_head_hash bytea,
  p_key_id text,
  p_signature bytea,
  p_created_at timestamptz,
  p_format_version integer
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit
AS $$
DECLARE
  v_event_hash bytea;
  v_checkpoint_id uuid;
BEGIN
  SELECT event_hash INTO v_event_hash FROM audit.audit_event
   WHERE scope_kind = p_scope_kind AND scope_id = p_scope_id
     AND sequence = p_through_sequence;
  IF v_event_hash IS NULL OR v_event_hash <> p_head_hash OR
     p_scope_kind NOT IN ('TENANT', 'PLATFORM') OR octet_length(p_signature) <> 64 OR
     p_format_version <> 1 THEN
    RAISE EXCEPTION 'checkpoint does not match the committed audit chain';
  END IF;
  INSERT INTO audit.checkpoint(
    scope_kind, scope_id, through_sequence, head_hash, algorithm, key_id,
    signature, created_at, canonical_format_version
  ) VALUES (
    p_scope_kind, p_scope_id, p_through_sequence, p_head_hash, 'Ed25519', p_key_id,
    p_signature, p_created_at, p_format_version
  ) RETURNING checkpoint_id INTO v_checkpoint_id;
  RETURN v_checkpoint_id;
END
$$;

ALTER FUNCTION audit.list_events(text, uuid, uuid, bigint, integer, text) OWNER TO fm_d11_read_owner;
ALTER FUNCTION audit.verify_scope(text, uuid) OWNER TO fm_d11_read_owner;
ALTER FUNCTION audit.list_checkpoints(text, uuid) OWNER TO fm_d11_read_owner;
ALTER FUNCTION audit.store_checkpoint(text, uuid, bigint, bytea, text, bytea, timestamptz, integer)
  OWNER TO fm_d11_read_owner;
REVOKE ALL ON audit.checkpoint FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.list_events(text, uuid, uuid, bigint, integer, text),
  audit.verify_scope(text, uuid), audit.list_checkpoints(text, uuid),
  audit.store_checkpoint(text, uuid, bigint, bytea, text, bytea, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.list_events(text, uuid, uuid, bigint, integer, text),
  audit.verify_scope(text, uuid), audit.list_checkpoints(text, uuid)
  TO fm_d11_read_runtime;
GRANT EXECUTE ON FUNCTION audit.store_checkpoint(text, uuid, bigint, bytea, text, bytea, timestamptz, integer)
  TO fm_d11_checkpoint_writer;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
