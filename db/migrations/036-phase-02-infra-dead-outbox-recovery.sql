-- Up Migration
-- Amendment 003-R2 replay-only recovery. RESOLVED/FIFO changes are intentionally absent.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_infra_recovery_owner') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_infra_recovery_runtime') THEN
    RAISE EXCEPTION 'Amendment 003 recovery role bootstrap is incomplete';
  END IF;
END
$$;

ALTER TABLE infra.outbox_event
  ADD COLUMN recovery_generation integer NOT NULL DEFAULT 0 CHECK (recovery_generation >= 0),
  ADD COLUMN generation_attempts integer NOT NULL DEFAULT 0 CHECK (generation_attempts >= 0);
UPDATE infra.outbox_event SET generation_attempts=attempts;

CREATE TABLE access.outbox_recovery_policy_guard (
  guard_id boolean PRIMARY KEY DEFAULT true CHECK (guard_id),
  policy_epoch bigint NOT NULL DEFAULT 1 CHECK (policy_epoch > 0),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
);
INSERT INTO access.outbox_recovery_policy_guard(guard_id) VALUES (true);

CREATE TABLE access.outbox_recovery_scope_guard (
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT','PLATFORM')),
  scope_id uuid NOT NULL,
  authorization_epoch bigint NOT NULL DEFAULT 1 CHECK (authorization_epoch > 0),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  PRIMARY KEY(scope_kind,scope_id)
);

CREATE TABLE access.outbox_recovery_principal_guard (
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT','PLATFORM')),
  scope_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  authorization_epoch bigint NOT NULL DEFAULT 1 CHECK (authorization_epoch > 0),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  PRIMARY KEY(scope_kind,scope_id,principal_id),
  FOREIGN KEY(scope_kind,scope_id)
    REFERENCES access.outbox_recovery_scope_guard(scope_kind,scope_id) ON DELETE RESTRICT
);

ALTER TABLE access.outbox_recovery_scope_guard ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.outbox_recovery_scope_guard FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_recovery_scope_guard_scope ON access.outbox_recovery_scope_guard
  USING (
    (scope_kind='TENANT' AND
      scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  )
  WITH CHECK (
    (scope_kind='TENANT' AND
      scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  );
ALTER TABLE access.outbox_recovery_principal_guard ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.outbox_recovery_principal_guard FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_recovery_principal_guard_scope ON access.outbox_recovery_principal_guard
  USING (
    (scope_kind='TENANT' AND
      scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  )
  WITH CHECK (
    (scope_kind='TENANT' AND
      scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  );

CREATE TABLE infra.outbox_recovery_case (
  case_id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  authorization_scope_kind text NOT NULL CHECK (authorization_scope_kind IN ('TENANT','PLATFORM')),
  authorization_scope_id uuid NOT NULL,
  event_id uuid NOT NULL REFERENCES infra.outbox_event(event_id) ON DELETE RESTRICT,
  event_scope_kind text NOT NULL CHECK (event_scope_kind IN ('TENANT','PLATFORM')),
  event_scope_id uuid NOT NULL,
  producer_domain text NOT NULL,
  aggregate_ref uuid NOT NULL,
  aggregate_version bigint NOT NULL CHECK (aggregate_version > 0),
  event_created_at timestamptz NOT NULL,
  event_type text NOT NULL,
  schema_version integer NOT NULL CHECK (schema_version > 0),
  payload_digest bytea NOT NULL CHECK (octet_length(payload_digest)=32),
  expected_event_status text NOT NULL DEFAULT 'DEAD' CHECK (expected_event_status='DEAD'),
  action text NOT NULL DEFAULT 'REPLAY' CHECK (action='REPLAY'),
  case_state text NOT NULL CHECK (case_state IN
    ('REQUESTED','APPROVED','REJECTED','CANCELLED','REVOKED','EXPIRED','STALE','COMPLETED')),
  case_version bigint NOT NULL DEFAULT 1 CHECK (case_version > 0),
  canonical_request_digest bytea NOT NULL CHECK (octet_length(canonical_request_digest)=32),
  requester_principal_id uuid NOT NULL,
  requester_authz_proof jsonb NOT NULL CHECK (jsonb_typeof(requester_authz_proof)='object'),
  requested_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  request_expires_at timestamptz NOT NULL,
  request_reason text NOT NULL CHECK (length(request_reason) BETWEEN 1 AND 2000),
  remediation_reference text NOT NULL CHECK (length(remediation_reference) BETWEEN 1 AND 1000),
  approver_principal_id uuid,
  approver_authz_proof jsonb,
  approval_digest bytea CHECK (approval_digest IS NULL OR octet_length(approval_digest)=32),
  approved_at timestamptz,
  approval_expires_at timestamptz,
  approval_reason text,
  executor_principal_id uuid,
  executed_at timestamptz,
  execution_idempotency_key text,
  revoke_actor_principal_id uuid,
  revoked_at timestamptz,
  revoke_reason text,
  audit_reference jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(audit_reference)='object'),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  CHECK (requester_principal_id IS DISTINCT FROM approver_principal_id),
  CHECK (case_state<>'APPROVED' OR approved_at IS NOT NULL),
  CHECK (case_state<>'COMPLETED' OR approved_at IS NOT NULL),
  CHECK ((case_state='COMPLETED') = (executed_at IS NOT NULL)),
  CHECK (case_state<>'REVOKED' OR (approved_at IS NOT NULL AND revoked_at IS NOT NULL)),
  CHECK ((case_state='REVOKED') = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX outbox_recovery_one_open_case_per_event_idx
  ON infra.outbox_recovery_case(event_id)
  WHERE case_state IN ('REQUESTED','APPROVED');
CREATE INDEX outbox_recovery_case_scope_time_idx
  ON infra.outbox_recovery_case(authorization_scope_kind,authorization_scope_id,created_at DESC,case_id);

CREATE TABLE infra.outbox_recovery_history (
  history_id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES infra.outbox_recovery_case(case_id) ON DELETE RESTRICT,
  event_id uuid NOT NULL REFERENCES infra.outbox_event(event_id) ON DELETE RESTRICT,
  authorization_scope_kind text NOT NULL CHECK (authorization_scope_kind IN ('TENANT','PLATFORM')),
  authorization_scope_id uuid NOT NULL,
  history_sequence bigint NOT NULL CHECK (history_sequence > 0),
  action text NOT NULL CHECK (action IN ('REQUEST','APPROVE','REJECT','REVOKE','CANCEL','EXECUTE','STALE','EXPIRE')),
  actor_principal_id uuid NOT NULL,
  actor_authz_proof_digest bytea NOT NULL CHECK (octet_length(actor_authz_proof_digest)=32),
  case_state text NOT NULL CHECK (case_state IN
    ('REQUESTED','APPROVED','REJECTED','CANCELLED','REVOKED','EXPIRED','STALE','COMPLETED')),
  canonical_action_digest bytea NOT NULL CHECK (octet_length(canonical_action_digest)=32),
  event_attempts bigint NOT NULL CHECK (event_attempts >= 0),
  event_generation integer NOT NULL CHECK (event_generation >= 0),
  generation_attempts integer NOT NULL CHECK (generation_attempts >= 0),
  redacted_detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(redacted_detail)='object'),
  audit_reference jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(audit_reference)='object'),
  occurred_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  UNIQUE(case_id,history_sequence)
);
CREATE INDEX outbox_recovery_history_scope_time_idx
  ON infra.outbox_recovery_history(authorization_scope_kind,authorization_scope_id,occurred_at DESC,history_id);

ALTER TABLE infra.outbox_recovery_case ENABLE ROW LEVEL SECURITY;
ALTER TABLE infra.outbox_recovery_case FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_recovery_case_scope ON infra.outbox_recovery_case
  USING (
    (authorization_scope_kind='TENANT' AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (authorization_scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  )
  WITH CHECK (
    (authorization_scope_kind='TENANT' AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (authorization_scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  );
ALTER TABLE infra.outbox_recovery_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE infra.outbox_recovery_history FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_recovery_history_scope ON infra.outbox_recovery_history
  USING (
    (authorization_scope_kind='TENANT' AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (authorization_scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  )
  WITH CHECK (
    (authorization_scope_kind='TENANT' AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid) OR
    (authorization_scope_kind='PLATFORM' AND
      NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NULL AND
      authorization_scope_id=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid)
  );

SET LOCAL ROLE fm_schema_owner;
GRANT USAGE ON SCHEMA infra,access,identity,audit,extensions TO fm_infra_recovery_owner;
GRANT USAGE ON SCHEMA infra TO fm_infra_recovery_runtime;
GRANT USAGE,CREATE ON SCHEMA identity TO fm_d01_read_owner;
GRANT USAGE ON SCHEMA identity TO fm_d02_authz_owner,fm_d02_bootstrap_owner;
GRANT UPDATE(row_version) ON identity.principal TO fm_d01_read_owner;
GRANT SELECT,INSERT,UPDATE ON infra.outbox_recovery_case TO fm_infra_recovery_owner;
GRANT SELECT,INSERT ON infra.outbox_recovery_history TO fm_infra_recovery_owner;
GRANT SELECT ON infra.outbox_event TO fm_infra_recovery_owner;
GRANT UPDATE(status,recovery_generation,generation_attempts) ON infra.outbox_event TO fm_infra_recovery_owner;
GRANT SELECT,INSERT,UPDATE ON access.outbox_recovery_policy_guard,
  access.outbox_recovery_scope_guard,access.outbox_recovery_principal_guard TO fm_d02_authz_owner;
GRANT SELECT ON access.access_grant TO fm_d02_authz_owner;
GRANT USAGE,CREATE ON SCHEMA access TO fm_d02_authz_owner;
GRANT SELECT,INSERT,UPDATE ON access.outbox_recovery_policy_guard,
  access.outbox_recovery_scope_guard,access.outbox_recovery_principal_guard TO fm_d02_bootstrap_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_worker_owner;
CREATE OR REPLACE FUNCTION infra.claim_outbox_batch(
  p_worker_id text,p_batch_size integer DEFAULT 20,p_lease_seconds integer DEFAULT 60
) RETURNS TABLE(event_id uuid,producer_domain text,aggregate_ref uuid,aggregate_version bigint,
  event_type text,schema_version integer,scope_kind text,scope_id uuid,canonical_payload bytea,attempts integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra AS $$
BEGIN
  IF p_worker_id IS NULL OR length(p_worker_id) NOT BETWEEN 1 AND 128 OR
     p_batch_size NOT BETWEEN 1 AND 100 OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
    RAISE EXCEPTION 'outbox claim arguments are invalid';
  END IF;
  UPDATE infra.outbox_event AS o
     SET status='DEAD',lease_owner=NULL,lease_until=NULL,
         last_error=COALESCE(o.last_error,'worker lease expired at maximum attempts')
   WHERE o.status='LEASED' AND o.lease_until<=now() AND o.generation_attempts>=8;
  RETURN QUERY
  WITH candidates AS (
    SELECT o.event_id FROM infra.outbox_event o
     WHERE ((o.status='PENDING' AND o.available_at<=now()) OR
            (o.status='LEASED' AND o.lease_until<=now() AND o.generation_attempts<8))
       AND (o.producer_domain<>'D05' OR NOT EXISTS (
         SELECT 1 FROM infra.outbox_event prior
          WHERE prior.scope_kind=o.scope_kind AND prior.scope_id=o.scope_id
            AND prior.producer_domain=o.producer_domain AND prior.aggregate_ref=o.aggregate_ref
            AND prior.status<>'DELIVERED'
            AND (prior.aggregate_version<o.aggregate_version OR
              (prior.aggregate_version=o.aggregate_version AND
                (prior.created_at<o.created_at OR
                  (prior.created_at=o.created_at AND prior.event_id<o.event_id))))
       ))
     ORDER BY o.available_at,o.created_at,o.event_id FOR UPDATE OF o SKIP LOCKED LIMIT p_batch_size
  )
  UPDATE infra.outbox_event o
     SET status='LEASED',lease_owner=p_worker_id,
         lease_until=now()+make_interval(secs=>p_lease_seconds),
         attempts=o.attempts+1,generation_attempts=o.generation_attempts+1
    FROM candidates c WHERE o.event_id=c.event_id
  RETURNING o.event_id,o.producer_domain,o.aggregate_ref,o.aggregate_version,o.event_type,
    o.schema_version,o.scope_kind,o.scope_id,o.canonical_payload,o.attempts;
END $$;

CREATE OR REPLACE FUNCTION infra.fail_outbox_event(
  p_event_id uuid,p_worker_id text,p_redacted_error text
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra AS $$
DECLARE v_generation_attempts integer; v_status text; v_delay double precision;
BEGIN
  SELECT generation_attempts INTO v_generation_attempts FROM infra.outbox_event
   WHERE event_id=p_event_id AND status='LEASED' AND lease_owner=p_worker_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox lease is no longer owned'; END IF;
  v_status:=CASE WHEN v_generation_attempts>=8 THEN 'DEAD' ELSE 'PENDING' END;
  v_delay:=LEAST(900.0,5.0*power(2.0,GREATEST(0,v_generation_attempts-1)))*(0.8+random()*0.4);
  UPDATE infra.outbox_event SET status=v_status,
    available_at=CASE WHEN v_status='PENDING' THEN now()+make_interval(secs=>v_delay::integer) ELSE available_at END,
    lease_owner=NULL,lease_until=NULL,
    last_error=left(regexp_replace(COALESCE(p_redacted_error,'delivery failed'),
      '(?i)(password|token|secret|authorization)[=: ]+[^ ,;]+','\1=[redacted]','g'),500)
   WHERE event_id=p_event_id;
  RETURN v_status;
END $$;
RESET ROLE;

SET LOCAL ROLE fm_d01_read_owner;
CREATE FUNCTION identity.lock_principal_state(p_principal_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_principal identity.principal%ROWTYPE;
BEGIN
  SELECT p.* INTO v_principal FROM identity.principal p
   WHERE p.id=p_principal_id FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN jsonb_build_object('principalId',v_principal.id,'status',v_principal.status,
    'rowVersion',v_principal.row_version);
END $$;
ALTER FUNCTION identity.lock_principal_state(uuid) OWNER TO fm_d01_read_owner;
REVOKE ALL ON FUNCTION identity.lock_principal_state(uuid) FROM PUBLIC,fm_api_login,fm_d01_runtime;
GRANT EXECUTE ON FUNCTION identity.lock_principal_state(uuid) TO fm_d02_authz_owner;
CREATE FUNCTION identity.pin_active_principal(p_principal_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_principal jsonb;
BEGIN
  v_principal:=identity.lock_principal_state(p_principal_id);
  IF v_principal IS NULL OR v_principal->>'status'<>'ACTIVE' THEN RETURN NULL; END IF;
  RETURN v_principal;
END $$;
ALTER FUNCTION identity.pin_active_principal(uuid) OWNER TO fm_d01_read_owner;
REVOKE ALL ON FUNCTION identity.pin_active_principal(uuid) FROM PUBLIC,fm_api_login,fm_d01_runtime;
GRANT EXECUTE ON FUNCTION identity.pin_active_principal(uuid),identity.lock_principal_state(uuid)
  TO fm_d02_authz_owner,fm_d02_bootstrap_owner;
RESET ROLE;
SET LOCAL ROLE fm_d02_authz_owner;
GRANT EXECUTE ON FUNCTION access.authorize_tenant_permission(uuid,uuid,text)
  TO fm_d02_bootstrap_owner;
CREATE FUNCTION access.pin_outbox_recovery_authorization(
  p_scope_kind text,p_scope_id uuid,p_principal_id uuid,p_permission_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_context_tenant uuid; v_context_platform uuid; v_principal jsonb;
  v_policy_epoch bigint; v_scope_epoch bigint; v_principal_epoch bigint;
  v_membership_id uuid; v_membership_version bigint; v_tenant_version bigint;
  v_grants jsonb; v_role_versions jsonb; v_authorized boolean:=false;
BEGIN
  IF p_scope_kind NOT IN ('TENANT','PLATFORM') OR p_scope_id IS NULL OR
     p_principal_id IS NULL OR p_permission_key IS NULL THEN RETURN NULL; END IF;
  BEGIN
    v_context_tenant:=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid;
    v_context_platform:=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid;
  EXCEPTION WHEN SQLSTATE '22P02' THEN RETURN NULL;
  END;
  IF (p_scope_kind='TENANT' AND v_context_tenant IS DISTINCT FROM p_scope_id) OR
     (p_scope_kind='PLATFORM' AND (v_context_tenant IS NOT NULL OR v_context_platform IS DISTINCT FROM p_scope_id)) THEN
    RETURN NULL;
  END IF;
  v_principal:=identity.pin_active_principal(p_principal_id);
  IF v_principal IS NULL THEN RETURN NULL; END IF;
  INSERT INTO access.outbox_recovery_policy_guard(guard_id) VALUES(true) ON CONFLICT DO NOTHING;
  SELECT policy_epoch INTO v_policy_epoch FROM access.outbox_recovery_policy_guard
   WHERE guard_id=true FOR SHARE;
  INSERT INTO access.outbox_recovery_scope_guard(scope_kind,scope_id)
   VALUES(p_scope_kind,p_scope_id) ON CONFLICT DO NOTHING;
  SELECT authorization_epoch INTO v_scope_epoch FROM access.outbox_recovery_scope_guard
   WHERE scope_kind=p_scope_kind AND scope_id=p_scope_id FOR SHARE;
  INSERT INTO access.outbox_recovery_principal_guard(scope_kind,scope_id,principal_id)
   VALUES(p_scope_kind,p_scope_id,p_principal_id) ON CONFLICT DO NOTHING;
  SELECT authorization_epoch INTO v_principal_epoch FROM access.outbox_recovery_principal_guard
   WHERE scope_kind=p_scope_kind AND scope_id=p_scope_id AND principal_id=p_principal_id FOR SHARE;

  IF p_scope_kind='TENANT' THEN
    SELECT t.row_version,m.id,m.row_version,
           COALESCE(jsonb_agg(jsonb_build_object('grantId',mr.grant_id,'roleKey',mr.role_key)
             ORDER BY mr.role_key,mr.grant_id) FILTER(WHERE mr.grant_id IS NOT NULL),'[]'::jsonb),
           COALESCE(jsonb_agg(jsonb_build_object('roleKey',rd.role_key,'permissionVersion',rd.permission_version)
             ORDER BY rd.role_key) FILTER(WHERE rd.role_key IS NOT NULL),'[]'::jsonb),
           COALESCE(bool_or(rp.permission_key=p_permission_key),false)
      INTO v_tenant_version,v_membership_id,v_membership_version,v_grants,v_role_versions,v_authorized
      FROM access.tenant t
      JOIN access.membership m ON m.tenant_id=t.id
      LEFT JOIN access.membership_role mr ON mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.revoked_at IS NULL
      LEFT JOIN access.role_definition rd ON rd.role_key=mr.role_key AND rd.scope='TENANT'
       LEFT JOIN access.role_permission rp ON rp.role_key=rd.role_key AND rp.scope='TENANT'
         AND rp.permission_key=p_permission_key
      LEFT JOIN access.permission_definition pd ON pd.permission_key=rp.permission_key AND pd.scope='TENANT'
     WHERE t.id=p_scope_id AND t.status='ACTIVE' AND m.principal_id=p_principal_id AND m.status='ACTIVE'
     GROUP BY t.row_version,m.id,m.row_version;
  ELSE
    SELECT COALESCE(jsonb_agg(jsonb_build_object('grantId',g.grant_id,'roleKey',g.role_key)
             ORDER BY g.role_key,g.grant_id),'[]'::jsonb),
           COALESCE(jsonb_agg(jsonb_build_object('roleKey',rd.role_key,'permissionVersion',rd.permission_version)
             ORDER BY rd.role_key) FILTER(WHERE rd.role_key IS NOT NULL),'[]'::jsonb),
           COALESCE(bool_or(rp.permission_key=p_permission_key),false)
      INTO v_grants,v_role_versions,v_authorized
       FROM access.access_grant g
      JOIN access.role_definition rd ON rd.role_key=g.role_key AND rd.scope='PLATFORM'
      JOIN access.role_permission rp ON rp.role_key=rd.role_key AND rp.scope='PLATFORM'
        AND rp.permission_key=p_permission_key
      JOIN access.permission_definition pd ON pd.permission_key=rp.permission_key AND pd.scope='PLATFORM'
     WHERE g.scope_kind='PLATFORM' AND g.scope_id=p_scope_id AND g.principal_id=p_principal_id
       AND g.revoked_at IS NULL;
  END IF;
  IF NOT COALESCE(v_authorized,false) THEN RETURN NULL; END IF;
  RETURN jsonb_build_object('scopeKind',p_scope_kind,'scopeId',p_scope_id,
    'principalId',p_principal_id,'permissionKey',p_permission_key,'principalProof',v_principal,
    'tenantVersion',v_tenant_version,'membershipId',v_membership_id,
    'membershipVersion',v_membership_version,'grantSet',v_grants,'rolePermissionVersions',v_role_versions,
    'policyEpoch',v_policy_epoch,'scopeEpoch',v_scope_epoch,'principalEpoch',v_principal_epoch);
END $$;
ALTER FUNCTION access.pin_outbox_recovery_authorization(text,uuid,uuid,text) OWNER TO fm_d02_authz_owner;
REVOKE ALL ON FUNCTION access.pin_outbox_recovery_authorization(text,uuid,uuid,text)
  FROM PUBLIC,fm_api_login,fm_d02_runtime,fm_worker_login;
CREATE FUNCTION access.pin_outbox_recovery_authorizations(
  p_scope_kind text,p_scope_id uuid,p_actor_permission_pairs jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_pair record; v_proof jsonb; v_proofs jsonb:='[]'::jsonb;
BEGIN
  IF p_scope_kind NOT IN ('TENANT','PLATFORM') OR p_scope_id IS NULL OR
     jsonb_typeof(p_actor_permission_pairs)<>'array' OR jsonb_array_length(p_actor_permission_pairs)=0 THEN
    RAISE EXCEPTION 'outbox recovery authorization batch is invalid' USING ERRCODE='22023';
  END IF;
  FOR v_pair IN
    SELECT DISTINCT (item.value->>'principalId')::uuid AS principal_id,
           item.value->>'permissionKey' AS permission_key
      FROM jsonb_array_elements(p_actor_permission_pairs) item(value)
     ORDER BY 1,2
  LOOP
    IF v_pair.permission_key IS NULL THEN
      RAISE EXCEPTION 'outbox recovery permission is invalid' USING ERRCODE='42501';
    END IF;
    v_proof:=access.pin_outbox_recovery_authorization(
      p_scope_kind,p_scope_id,v_pair.principal_id,v_pair.permission_key);
    IF v_proof IS NULL THEN
      RAISE EXCEPTION 'outbox recovery permission is unavailable' USING ERRCODE='42501';
    END IF;
    v_proofs:=v_proofs||jsonb_build_array(jsonb_build_object(
      'principalId',v_pair.principal_id,'permissionKey',v_pair.permission_key,'proof',v_proof));
  END LOOP;
  RETURN v_proofs;
END $$;
ALTER FUNCTION access.pin_outbox_recovery_authorizations(text,uuid,jsonb) OWNER TO fm_d02_authz_owner;
REVOKE ALL ON FUNCTION access.pin_outbox_recovery_authorizations(text,uuid,jsonb)
  FROM PUBLIC,fm_api_login,fm_d02_runtime,fm_worker_login;
CREATE FUNCTION access.lock_outbox_recovery_principal_change(
  p_tenant_id uuid,p_actor_id uuid,p_target_principal_id uuid
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_id uuid; v_principal_state jsonb; v_target_state jsonb;
BEGIN
  IF NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid IS DISTINCT FROM p_tenant_id OR
     NULLIF(pg_catalog.current_setting('app.principal_id',true),'')::uuid IS DISTINCT FROM p_actor_id THEN
    RAISE EXCEPTION 'membership authorization changed' USING ERRCODE='42501';
  END IF;
  FOR v_id IN SELECT DISTINCT x.principal_id
      FROM unnest(ARRAY[p_actor_id,p_target_principal_id]) AS x(principal_id)
     ORDER BY x.principal_id
  LOOP
    v_principal_state:=identity.lock_principal_state(v_id);
    IF v_principal_state IS NULL OR
       (v_id=p_actor_id AND v_principal_state->>'status'<>'ACTIVE') THEN
      RAISE EXCEPTION 'membership actor or target is unavailable' USING ERRCODE='42501';
    END IF;
    IF v_id=p_target_principal_id THEN v_target_state:=v_principal_state; END IF;
  END LOOP;
  IF v_target_state->>'status'<>'ACTIVE' THEN
    RAISE EXCEPTION 'membership target is unavailable' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM access.outbox_recovery_policy_guard WHERE guard_id=true FOR SHARE;
  INSERT INTO access.outbox_recovery_scope_guard(scope_kind,scope_id)
    VALUES('TENANT',p_tenant_id) ON CONFLICT DO NOTHING;
  PERFORM 1 FROM access.outbox_recovery_scope_guard
   WHERE scope_kind='TENANT' AND scope_id=p_tenant_id FOR SHARE;
  FOR v_id IN SELECT DISTINCT x.principal_id
      FROM unnest(ARRAY[p_actor_id,p_target_principal_id]) AS x(principal_id)
     ORDER BY x.principal_id
  LOOP
    INSERT INTO access.outbox_recovery_principal_guard(scope_kind,scope_id,principal_id)
      VALUES('TENANT',p_tenant_id,v_id) ON CONFLICT DO NOTHING;
    IF v_id=p_target_principal_id THEN
      UPDATE access.outbox_recovery_principal_guard
         SET authorization_epoch=authorization_epoch+1,updated_at=pg_catalog.clock_timestamp()
       WHERE scope_kind='TENANT' AND scope_id=p_tenant_id AND principal_id=v_id;
    ELSE
      PERFORM 1 FROM access.outbox_recovery_principal_guard
       WHERE scope_kind='TENANT' AND scope_id=p_tenant_id AND principal_id=v_id FOR SHARE;
    END IF;
  END LOOP;
  IF NOT access.authorize_tenant_permission(p_tenant_id,p_actor_id,'membership.manage') THEN
    RAISE EXCEPTION 'membership authorization changed' USING ERRCODE='42501';
  END IF;
  RETURN v_target_state;
END $$;
ALTER FUNCTION access.lock_outbox_recovery_principal_change(uuid,uuid,uuid) OWNER TO fm_d02_authz_owner;
REVOKE ALL ON FUNCTION access.lock_outbox_recovery_principal_change(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.lock_outbox_recovery_principal_change(uuid,uuid,uuid)
  TO fm_d02_runtime,fm_d02_bootstrap_owner;

CREATE FUNCTION access.lock_outbox_recovery_platform_grant_change(
  p_platform_scope_id uuid,p_actor_id uuid,p_target_principal_id uuid
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_id uuid; v_principal_state jsonb;
BEGIN
  IF NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NOT NULL OR
     NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid IS DISTINCT FROM p_platform_scope_id OR
     NULLIF(pg_catalog.current_setting('app.principal_id',true),'')::uuid IS DISTINCT FROM p_actor_id THEN
    RAISE EXCEPTION 'platform recovery-role assignment is not authorized' USING ERRCODE='42501';
  END IF;
  FOR v_id IN SELECT DISTINCT x.principal_id
      FROM unnest(ARRAY[p_actor_id,p_target_principal_id]) AS x(principal_id)
     ORDER BY x.principal_id
  LOOP
    v_principal_state:=identity.lock_principal_state(v_id);
    IF v_principal_state IS NULL OR v_principal_state->>'status'<>'ACTIVE' THEN
      RAISE EXCEPTION 'platform recovery-role actor or target is unavailable' USING ERRCODE='42501';
    END IF;
  END LOOP;
  PERFORM 1 FROM access.outbox_recovery_policy_guard WHERE guard_id=true FOR SHARE;
  INSERT INTO access.outbox_recovery_scope_guard(scope_kind,scope_id)
    VALUES('PLATFORM',p_platform_scope_id) ON CONFLICT DO NOTHING;
  PERFORM 1 FROM access.outbox_recovery_scope_guard
   WHERE scope_kind='PLATFORM' AND scope_id=p_platform_scope_id FOR SHARE;
  FOR v_id IN SELECT DISTINCT x.principal_id
      FROM unnest(ARRAY[p_actor_id,p_target_principal_id]) AS x(principal_id)
     ORDER BY x.principal_id
  LOOP
    INSERT INTO access.outbox_recovery_principal_guard(scope_kind,scope_id,principal_id)
      VALUES('PLATFORM',p_platform_scope_id,v_id) ON CONFLICT DO NOTHING;
    IF v_id=p_target_principal_id THEN
      UPDATE access.outbox_recovery_principal_guard
         SET authorization_epoch=authorization_epoch+1,updated_at=pg_catalog.clock_timestamp()
       WHERE scope_kind='PLATFORM' AND scope_id=p_platform_scope_id AND principal_id=v_id;
    ELSE
      PERFORM 1 FROM access.outbox_recovery_principal_guard
       WHERE scope_kind='PLATFORM' AND scope_id=p_platform_scope_id AND principal_id=v_id FOR SHARE;
    END IF;
  END LOOP;
  IF NOT EXISTS(SELECT 1 FROM access.access_grant g
      WHERE g.scope_kind='PLATFORM' AND g.scope_id=p_platform_scope_id
        AND g.principal_id=p_actor_id AND g.role_key='platform_operator' AND g.revoked_at IS NULL) THEN
    RAISE EXCEPTION 'platform recovery-role assignment is not authorized' USING ERRCODE='42501';
  END IF;
END $$;
ALTER FUNCTION access.lock_outbox_recovery_platform_grant_change(uuid,uuid,uuid) OWNER TO fm_d02_authz_owner;
REVOKE ALL ON FUNCTION access.lock_outbox_recovery_platform_grant_change(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.lock_outbox_recovery_platform_grant_change(uuid,uuid,uuid)
  TO fm_d02_bootstrap_owner;

CREATE FUNCTION access.bump_outbox_recovery_policy_epoch() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  PERFORM 1 FROM access.outbox_recovery_policy_guard WHERE guard_id=true FOR UPDATE;
  UPDATE access.outbox_recovery_policy_guard
     SET policy_epoch=policy_epoch+1,updated_at=pg_catalog.clock_timestamp() WHERE guard_id=true;
END $$;
ALTER FUNCTION access.bump_outbox_recovery_policy_epoch() OWNER TO fm_d02_authz_owner;
REVOKE ALL ON FUNCTION access.bump_outbox_recovery_policy_epoch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access.bump_outbox_recovery_policy_epoch()
  TO fm_d02_authz_owner,fm_d02_bootstrap_owner;

RESET ROLE;

-- Additive, unassigned permissions: operator roles are provisioned explicitly by D02.
INSERT INTO access.permission_definition(permission_key,scope,description,introduced_permission_version) VALUES
  ('outbox.recovery.tenant.diagnose','TENANT','Diagnose a tenant-scoped dead outbox event',4),
  ('outbox.recovery.tenant.request','TENANT','Request replay of a tenant-scoped dead outbox event',4),
  ('outbox.recovery.tenant.approve','TENANT','Approve replay of a tenant-scoped dead outbox event',4),
  ('outbox.recovery.tenant.execute','TENANT','Execute approved replay of a tenant-scoped dead outbox event',4),
  ('outbox.recovery.tenant.revoke','TENANT','Revoke a pending tenant-scoped outbox recovery approval',4),
  ('outbox.recovery.platform.diagnose','PLATFORM','Diagnose a platform-scoped or tenant dead outbox event',4),
  ('outbox.recovery.platform.request','PLATFORM','Request replay of a platform-scoped or tenant dead outbox event',4),
  ('outbox.recovery.platform.approve','PLATFORM','Approve replay of a platform-scoped or tenant dead outbox event',4),
  ('outbox.recovery.platform.execute','PLATFORM','Execute approved platform-scoped or tenant dead outbox replay',4),
  ('outbox.recovery.platform.revoke','PLATFORM','Revoke a pending platform-scoped outbox recovery approval',4)
ON CONFLICT (permission_key) DO NOTHING;
INSERT INTO access.role_definition(role_key,scope,description,permission_version) VALUES
  ('tenant_outbox_recovery_requester','TENANT','Explicitly assigned tenant outbox recovery requester/executor',1),
  ('tenant_outbox_recovery_approver','TENANT','Explicitly assigned tenant outbox recovery approver',1),
  ('platform_outbox_recovery_requester','PLATFORM','Explicitly assigned platform outbox recovery requester/executor',1),
  ('platform_outbox_recovery_approver','PLATFORM','Explicitly assigned platform outbox recovery approver',1)
ON CONFLICT (role_key) DO NOTHING;
INSERT INTO access.role_permission(role_key,permission_key,scope) VALUES
  ('tenant_outbox_recovery_requester','outbox.recovery.tenant.diagnose','TENANT'),
  ('tenant_outbox_recovery_requester','outbox.recovery.tenant.request','TENANT'),
  ('tenant_outbox_recovery_requester','outbox.recovery.tenant.execute','TENANT'),
  ('tenant_outbox_recovery_requester','outbox.recovery.tenant.revoke','TENANT'),
  ('tenant_outbox_recovery_approver','outbox.recovery.tenant.diagnose','TENANT'),
  ('tenant_outbox_recovery_approver','outbox.recovery.tenant.approve','TENANT'),
  ('platform_outbox_recovery_requester','outbox.recovery.platform.diagnose','PLATFORM'),
  ('platform_outbox_recovery_requester','outbox.recovery.platform.request','PLATFORM'),
  ('platform_outbox_recovery_requester','outbox.recovery.platform.execute','PLATFORM'),
  ('platform_outbox_recovery_requester','outbox.recovery.platform.revoke','PLATFORM'),
  ('platform_outbox_recovery_approver','outbox.recovery.platform.diagnose','PLATFORM'),
  ('platform_outbox_recovery_approver','outbox.recovery.platform.approve','PLATFORM')
ON CONFLICT (role_key,permission_key) DO NOTHING;

-- D02 recovery-role permission map changes are serialized against active recovery authorization pins.
SET LOCAL ROLE fm_d02_authz_owner;
SELECT access.bump_outbox_recovery_policy_epoch();
RESET ROLE;

SET LOCAL ROLE fm_schema_owner;
GRANT USAGE ON SCHEMA audit,infra,extensions TO fm_d02_bootstrap_owner;
REVOKE INSERT,UPDATE,DELETE ON access.membership,access.membership_role
  FROM PUBLIC,fm_api_login,fm_d02_runtime;
RESET ROLE;

SET LOCAL ROLE fm_schema_owner;
GRANT USAGE,CREATE ON SCHEMA infra TO fm_infra_recovery_owner;
GRANT EXECUTE ON FUNCTION extensions.gen_random_uuid(),extensions.digest(bytea,text)
  TO fm_infra_recovery_owner;
RESET ROLE;

SET LOCAL ROLE fm_d01_read_owner;
GRANT EXECUTE ON FUNCTION identity.pin_active_principal(uuid)
  TO fm_infra_recovery_owner;
RESET ROLE;

SET LOCAL ROLE fm_d02_authz_owner;
GRANT EXECUTE ON FUNCTION access.pin_outbox_recovery_authorizations(text,uuid,jsonb)
  TO fm_infra_recovery_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_api_owner;
GRANT EXECUTE ON FUNCTION infra.reserve_idempotency(text,uuid,uuid,text,text,bytea,timestamptz),
  infra.read_idempotency(text,uuid,uuid,text,text),
  infra.complete_idempotency(text,uuid,uuid,text,text,integer,uuid)
  TO fm_infra_recovery_owner;
GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea)
  TO fm_d02_bootstrap_owner,fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d11_append_owner;
GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea)
  TO fm_infra_recovery_owner,fm_d02_bootstrap_owner,fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_recovery_owner;
CREATE FUNCTION infra._pin_outbox_recovery_actors(
  p_scope_kind text,p_scope_id uuid,p_actor_id uuid,p_actor_permissions jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_principal_id uuid; v_principals uuid[]; v_proof jsonb; v_proofs jsonb:='[]'::jsonb;
  v_pair record; v_tenant uuid; v_platform uuid; v_context_actor uuid;
BEGIN
  IF p_scope_kind NOT IN ('TENANT','PLATFORM') OR p_scope_id IS NULL OR p_actor_id IS NULL OR
     jsonb_typeof(p_actor_permissions)<>'array' THEN
    RAISE EXCEPTION 'outbox recovery authorization context is invalid' USING ERRCODE='22023';
  END IF;
  BEGIN
    v_tenant:=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid;
    v_platform:=NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid;
    v_context_actor:=NULLIF(pg_catalog.current_setting('app.principal_id',true),'')::uuid;
  EXCEPTION WHEN SQLSTATE '22P02' THEN
    RAISE EXCEPTION 'outbox recovery authorization context is invalid' USING ERRCODE='42501';
  END;
  IF v_context_actor IS DISTINCT FROM p_actor_id OR
     (p_scope_kind='TENANT' AND v_tenant IS DISTINCT FROM p_scope_id) OR
     (p_scope_kind='PLATFORM' AND (v_tenant IS NOT NULL OR v_platform IS DISTINCT FROM p_scope_id)) THEN
    RAISE EXCEPTION 'outbox recovery scope is unavailable' USING ERRCODE='42501';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT principal_id ORDER BY principal_id),ARRAY[]::uuid[])
    INTO v_principals
    FROM (
      SELECT p_actor_id AS principal_id
      UNION ALL
      SELECT (item.value->>'principalId')::uuid
        FROM jsonb_array_elements(p_actor_permissions) item(value)
    ) requested;
  FOREACH v_principal_id IN ARRAY v_principals LOOP
    IF identity.pin_active_principal(v_principal_id) IS NULL THEN
      RAISE EXCEPTION 'outbox recovery principal is unavailable' USING ERRCODE='42501';
    END IF;
  END LOOP;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_actor_permissions) item(value)
    WHERE item.value->>'permissionKey' IS NULL OR
      (p_scope_kind='TENANT' AND item.value->>'permissionKey' NOT LIKE 'outbox.recovery.tenant.%') OR
      (p_scope_kind='PLATFORM' AND item.value->>'permissionKey' NOT LIKE 'outbox.recovery.platform.%')) THEN
    RAISE EXCEPTION 'outbox recovery permission is invalid' USING ERRCODE='42501';
  END IF;
  v_proofs:=access.pin_outbox_recovery_authorizations(p_scope_kind,p_scope_id,p_actor_permissions);
  RETURN v_proofs;
END $$;

CREATE FUNCTION infra._outbox_recovery_route(
  p_scope_kind text,p_scope_id uuid,p_event_id uuid,p_action text
) RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
  SELECT CASE WHEN p_scope_kind='TENANT' THEN '/api/v1/tenants/'||p_scope_id::text
    ELSE '/api/v1/platform' END||'/operations/outbox/recovery-cases/'||p_event_id::text||'/'||p_action
$$;

CREATE FUNCTION infra._reserve_outbox_recovery_idempotency(
  p_scope_kind text,p_scope_id uuid,p_actor_id uuid,p_route text,p_key text,p_hash bytea
) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_reserved boolean; v_hash bytea; v_status integer; v_case_id uuid;
BEGIN
  v_reserved:=infra.reserve_idempotency(p_scope_kind,p_scope_id,p_actor_id,p_route,p_key,p_hash,
    pg_catalog.clock_timestamp()+interval '24 hours');
  IF v_reserved THEN RETURN NULL; END IF;
  SELECT request_hash,response_status,resource_ref INTO v_hash,v_status,v_case_id
    FROM infra.read_idempotency(p_scope_kind,p_scope_id,p_actor_id,p_route,p_key);
  IF NOT FOUND OR v_hash IS DISTINCT FROM p_hash THEN
    RAISE EXCEPTION 'outbox recovery idempotency key conflicts' USING ERRCODE='23505';
  END IF;
  IF v_status IS NULL OR v_case_id IS NULL THEN
    RAISE EXCEPTION 'outbox recovery request is still pending' USING ERRCODE='55P03';
  END IF;
  RETURN v_case_id;
END $$;

CREATE FUNCTION infra._outbox_recovery_case_response(p_case_id uuid,p_replayed boolean)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT jsonb_build_object(
    'caseId',c.case_id,'caseState',CASE
      WHEN c.case_state='REQUESTED' AND c.request_expires_at<=statement_timestamp() THEN 'EXPIRED'
      WHEN c.case_state='APPROVED' AND c.approval_expires_at<=statement_timestamp() THEN 'EXPIRED'
      ELSE c.case_state END,'caseVersion',c.case_version,
    'action',c.action,'authorizationScopeKind',c.authorization_scope_kind,
    'authorizationScopeId',c.authorization_scope_id,'eventId',c.event_id,
    'eventScopeKind',c.event_scope_kind,'eventScopeId',c.event_scope_id,
    'producerDomain',c.producer_domain,'aggregateId',c.aggregate_ref,
    'aggregateVersion',c.aggregate_version,'eventType',c.event_type,
    'payloadDigest',pg_catalog.encode(c.payload_digest,'hex'),
    'eventStatus',e.status,'attempts',e.attempts,
    'recoveryGeneration',e.recovery_generation,'generationAttempts',e.generation_attempts,
    'requestExpiresAt',c.request_expires_at,'approvalExpiresAt',c.approval_expires_at,
    'requesterPrincipalId',c.requester_principal_id,
    'approverPrincipalId',c.approver_principal_id,'replayed',p_replayed)
    FROM infra.outbox_recovery_case c JOIN infra.outbox_event e ON e.event_id=c.event_id
   WHERE c.case_id=p_case_id
$$;

CREATE FUNCTION infra._append_outbox_recovery_history(
  p_case infra.outbox_recovery_case,p_action text,p_actor_id uuid,p_actor_proof jsonb,
  p_state text,p_action_digest bytea,p_event_attempts bigint,p_generation integer,
  p_generation_attempts integer,p_detail jsonb,p_audit_reference jsonb DEFAULT '{}'::jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_sequence bigint;
BEGIN
  SELECT COALESCE(max(history_sequence),0)+1 INTO v_sequence
    FROM infra.outbox_recovery_history WHERE case_id=p_case.case_id;
  INSERT INTO infra.outbox_recovery_history(
    case_id,event_id,authorization_scope_kind,authorization_scope_id,history_sequence,
    action,actor_principal_id,actor_authz_proof_digest,case_state,canonical_action_digest,
    event_attempts,event_generation,generation_attempts,redacted_detail,audit_reference)
  VALUES(p_case.case_id,p_case.event_id,p_case.authorization_scope_kind,p_case.authorization_scope_id,
    v_sequence,p_action,p_actor_id,extensions.digest(convert_to(p_actor_proof::text,'UTF8'),'sha256'),
    p_state,p_action_digest,p_event_attempts,p_generation,p_generation_attempts,
    COALESCE(p_detail,'{}'::jsonb),COALESCE(p_audit_reference,'{}'::jsonb));
  RETURN v_sequence;
END $$;

CREATE FUNCTION infra.diagnose_outbox_recovery(
  p_scope_kind text,p_scope_id uuid,p_event_id uuid,p_actor_id uuid
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_proof jsonb; v_result jsonb;
BEGIN
  v_proof:=infra._pin_outbox_recovery_actors(p_scope_kind,p_scope_id,p_actor_id,
    jsonb_build_array(jsonb_build_object('principalId',p_actor_id,
      'permissionKey',CASE p_scope_kind WHEN 'TENANT' THEN 'outbox.recovery.tenant.diagnose'
        ELSE 'outbox.recovery.platform.diagnose' END)));
  SELECT jsonb_build_object('eventId',o.event_id,'scopeKind',o.scope_kind,'scopeId',o.scope_id,
    'producerDomain',o.producer_domain,'aggregateId',o.aggregate_ref,'aggregateVersion',o.aggregate_version,
    'createdAt',o.created_at,'eventType',o.event_type,'schemaVersion',o.schema_version,
    'payloadDigest',encode(extensions.digest(o.canonical_payload,'sha256'),'hex'),
    'payloadLength',octet_length(o.canonical_payload),'status',o.status,'attempts',o.attempts,
    'recoveryGeneration',o.recovery_generation,'generationAttempts',o.generation_attempts,
    'availableAt',o.available_at,'leaseUntil',o.lease_until,'lastError',left(regexp_replace(
      COALESCE(o.last_error,''),'(?i)(password|token|secret|authorization)[=: ]+[^ ,;]+',
      '\1=[redacted]','g'),500),
    'predecessorCount',(SELECT count(*) FROM infra.outbox_event prior
      WHERE prior.producer_domain='D05' AND o.producer_domain='D05'
        AND prior.scope_kind=o.scope_kind AND prior.scope_id=o.scope_id
        AND prior.aggregate_ref=o.aggregate_ref AND prior.status<>'DELIVERED'
        AND (prior.aggregate_version<o.aggregate_version OR
          (prior.aggregate_version=o.aggregate_version AND
            (prior.created_at<o.created_at OR (prior.created_at=o.created_at AND prior.event_id<o.event_id))))),
    'successorCount',(SELECT count(*) FROM infra.outbox_event later
      WHERE later.producer_domain='D05' AND o.producer_domain='D05'
        AND later.scope_kind=o.scope_kind AND later.scope_id=o.scope_id
        AND later.aggregate_ref=o.aggregate_ref AND later.status<>'DELIVERED'
        AND (later.aggregate_version>o.aggregate_version OR
          (later.aggregate_version=o.aggregate_version AND
            (later.created_at>o.created_at OR (later.created_at=o.created_at AND later.event_id>o.event_id))))),
    'recoveryCases',COALESCE((SELECT jsonb_agg(infra._outbox_recovery_case_response(c.case_id,false)
       ORDER BY c.created_at DESC,c.case_id) FROM infra.outbox_recovery_case c
      WHERE c.event_id=o.event_id AND c.authorization_scope_kind=p_scope_kind
        AND c.authorization_scope_id=p_scope_id),'[]'::jsonb),'authorizationProof',v_proof)
   INTO v_result
   FROM infra.outbox_event o
  WHERE o.event_id=p_event_id AND (p_scope_kind='PLATFORM' OR
    (o.scope_kind='TENANT' AND o.scope_id=p_scope_id));
  IF v_result IS NULL THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  RETURN v_result;
END $$;

CREATE FUNCTION infra.request_outbox_recovery(
  p_scope_kind text,p_scope_id uuid,p_event_id uuid,p_actor_id uuid,
  p_reason text,p_remediation_reference text,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_route text; v_action jsonb; v_digest bytea; v_existing uuid; v_proof jsonb;
  v_event infra.outbox_event%ROWTYPE; v_case infra.outbox_recovery_case%ROWTYPE;
  v_audit jsonb; v_sequence bigint; v_audit_request_id text;
BEGIN
  IF p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 2000 OR
     p_remediation_reference IS NULL OR length(btrim(p_remediation_reference)) NOT BETWEEN 1 AND 1000 OR
     p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'outbox recovery request is invalid' USING ERRCODE='22023';
  END IF;
  v_action:=jsonb_build_object('schemaVersion',1,'scopeKind',p_scope_kind,'scopeId',p_scope_id,
    'eventId',p_event_id,'action','REPLAY','reason',btrim(p_reason),
    'remediationReference',btrim(p_remediation_reference));
  v_digest:=extensions.digest(convert_to(v_action::text,'UTF8'),'sha256');
  v_route:=infra._outbox_recovery_route(p_scope_kind,p_scope_id,p_event_id,'recovery-cases');
  v_existing:=infra._reserve_outbox_recovery_idempotency(
    p_scope_kind,p_scope_id,p_actor_id,v_route,p_idempotency_key,v_digest);
  v_proof:=infra._pin_outbox_recovery_actors(p_scope_kind,p_scope_id,p_actor_id,
    jsonb_build_array(jsonb_build_object('principalId',p_actor_id,
      'permissionKey',CASE p_scope_kind WHEN 'TENANT' THEN 'outbox.recovery.tenant.request'
        ELSE 'outbox.recovery.platform.request' END)));
  IF v_existing IS NOT NULL THEN RETURN infra._outbox_recovery_case_response(v_existing,true); END IF;
  SELECT * INTO v_event FROM infra.outbox_event o WHERE o.event_id=p_event_id
    AND (p_scope_kind='PLATFORM' OR (o.scope_kind='TENANT' AND o.scope_id=p_scope_id)) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  IF v_event.status<>'DEAD' OR v_event.lease_owner IS NOT NULL OR v_event.lease_until IS NOT NULL THEN
    RAISE EXCEPTION 'outbox event is not eligible for recovery' USING ERRCODE='PT409';
  END IF;
  IF v_event.recovery_generation>=3 THEN
    RAISE EXCEPTION 'RECOVERY_GENERATION_LIMIT' USING ERRCODE='PT409';
  END IF;
  INSERT INTO infra.outbox_recovery_case(authorization_scope_kind,authorization_scope_id,event_id,
    event_scope_kind,event_scope_id,producer_domain,aggregate_ref,aggregate_version,event_created_at,
    event_type,schema_version,payload_digest,case_state,canonical_request_digest,
    requester_principal_id,requester_authz_proof,request_expires_at,request_reason,remediation_reference)
  VALUES(p_scope_kind,p_scope_id,p_event_id,v_event.scope_kind,v_event.scope_id,v_event.producer_domain,
    v_event.aggregate_ref,v_event.aggregate_version,v_event.created_at,v_event.event_type,v_event.schema_version,
    extensions.digest(v_event.canonical_payload,'sha256'),'REQUESTED',v_digest,p_actor_id,
    jsonb_build_object('permissions',v_proof),clock_timestamp()+interval '24 hours',
    btrim(p_reason),btrim(p_remediation_reference)) RETURNING * INTO v_case;
  v_audit_request_id:=COALESCE(NULLIF(pg_catalog.current_setting('app.operation_id',true),''),p_idempotency_key);
  v_sequence:=infra._append_outbox_recovery_history(v_case,'REQUEST',p_actor_id,v_proof,
    'REQUESTED',v_digest,v_event.attempts,v_event.recovery_generation,v_event.generation_attempts,
    jsonb_build_object('lastError',left(regexp_replace(COALESCE(v_event.last_error,''),
      '(?i)(password|token|secret|authorization)[=: ]+[^ ,;]+','\1=[redacted]','g'),500)),
    jsonb_build_object('scopeKind',p_scope_kind,'scopeId',p_scope_id,'requestId',v_audit_request_id,
      'eventType','infrastructure.outbox.recovery.request'));
  v_audit:=infra._append_outbox_recovery_audit(p_scope_kind,p_scope_id,v_event.scope_kind,v_event.scope_id,
    p_actor_id,v_audit_request_id,
    v_case.case_id,p_event_id,'REQUEST',
    NULL,'REQUESTED','DEAD','DEAD',extensions.digest(v_event.canonical_payload,'sha256'),
    jsonb_build_object('reason',btrim(p_reason),'remediationReference',btrim(p_remediation_reference)));
  UPDATE infra.outbox_recovery_case SET audit_reference=jsonb_build_object('REQUEST',v_audit),
    updated_at=clock_timestamp()
    WHERE case_id=v_case.case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_scope_kind,p_scope_id,p_actor_id,v_route,p_idempotency_key,201,v_case.case_id);
  RETURN infra._outbox_recovery_case_response(v_case.case_id,false);
END $$;

CREATE FUNCTION infra.decide_outbox_recovery(
  p_scope_kind text,p_scope_id uuid,p_case_id uuid,p_actor_id uuid,
  p_expected_version bigint,p_decision text,p_reason text,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_event_id uuid; v_requester_id uuid; v_event infra.outbox_event%ROWTYPE;
  v_case infra.outbox_recovery_case%ROWTYPE; v_proof jsonb; v_action jsonb;
  v_digest bytea; v_route text; v_existing uuid; v_request_proof jsonb; v_approve_proof jsonb;
  v_new_state text; v_approval_digest bytea; v_audit jsonb; v_response jsonb; v_audit_request_id text;
BEGIN
  IF p_decision NOT IN ('APPROVE','REJECT') OR p_reason IS NULL OR
     length(btrim(p_reason)) NOT BETWEEN 1 AND 2000 OR
     p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'outbox recovery decision is invalid' USING ERRCODE='22023';
  END IF;
  v_action:=jsonb_build_object('schemaVersion',1,'scopeKind',p_scope_kind,'scopeId',p_scope_id,
    'caseId',p_case_id,'caseVersion',p_expected_version,'decision',p_decision,'reason',btrim(p_reason));
  v_digest:=extensions.digest(convert_to(v_action::text,'UTF8'),'sha256');
  v_route:=infra._outbox_recovery_route(p_scope_kind,p_scope_id,p_case_id,'approve');
  v_existing:=infra._reserve_outbox_recovery_idempotency(p_scope_kind,p_scope_id,p_actor_id,
    v_route,p_idempotency_key,v_digest);
  SELECT c.requester_principal_id INTO v_requester_id FROM infra.outbox_recovery_case c
   WHERE c.case_id=p_case_id AND c.authorization_scope_kind=p_scope_kind
     AND c.authorization_scope_id=p_scope_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  v_proof:=infra._pin_outbox_recovery_actors(p_scope_kind,p_scope_id,p_actor_id,
    jsonb_build_array(
      jsonb_build_object('principalId',p_actor_id,'permissionKey',CASE p_scope_kind
        WHEN 'TENANT' THEN 'outbox.recovery.tenant.approve' ELSE 'outbox.recovery.platform.approve' END),
      jsonb_build_object('principalId',v_requester_id,'permissionKey',CASE p_scope_kind
        WHEN 'TENANT' THEN 'outbox.recovery.tenant.request' ELSE 'outbox.recovery.platform.request' END)));
  IF v_existing IS NOT NULL THEN RETURN infra._outbox_recovery_case_response(v_existing,true); END IF;
  SELECT c.event_id INTO v_event_id FROM infra.outbox_recovery_case c
   WHERE c.case_id=p_case_id AND c.authorization_scope_kind=p_scope_kind
     AND c.authorization_scope_id=p_scope_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  SELECT * INTO v_event FROM infra.outbox_event e WHERE e.event_id=v_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  SELECT * INTO v_case FROM infra.outbox_recovery_case c WHERE c.case_id=p_case_id
    AND c.authorization_scope_kind=p_scope_kind AND c.authorization_scope_id=p_scope_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  IF v_case.case_version<>p_expected_version THEN RAISE EXCEPTION 'recovery case version is stale' USING ERRCODE='PT412'; END IF;
  IF v_case.case_state='REQUESTED' AND v_case.request_expires_at<=clock_timestamp() THEN
    RETURN infra._expire_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key);
  END IF;
  IF v_case.case_state<>'REQUESTED' THEN
    RAISE EXCEPTION 'recovery case is not actionable' USING ERRCODE='PT409';
  END IF;
  IF p_actor_id=v_case.requester_principal_id THEN
    RAISE EXCEPTION 'requester cannot approve own recovery case' USING ERRCODE='42501';
  END IF;
  SELECT COALESCE(jsonb_agg(item.value ORDER BY item.value->>'permissionKey'),'[]'::jsonb)
    INTO v_request_proof FROM jsonb_array_elements(v_proof) item(value)
   WHERE item.value->>'principalId'=v_case.requester_principal_id::text
     AND item.value->>'permissionKey'=CASE p_scope_kind WHEN 'TENANT'
       THEN 'outbox.recovery.tenant.request' ELSE 'outbox.recovery.platform.request' END;
  SELECT COALESCE(jsonb_agg(item.value ORDER BY item.value->>'permissionKey'),'[]'::jsonb)
    INTO v_approve_proof FROM jsonb_array_elements(v_proof) item(value)
   WHERE item.value->>'principalId'=p_actor_id::text
     AND item.value->>'permissionKey'=CASE p_scope_kind WHEN 'TENANT'
       THEN 'outbox.recovery.tenant.approve' ELSE 'outbox.recovery.platform.approve' END;
  IF v_request_proof IS DISTINCT FROM v_case.requester_authz_proof->'permissions' THEN
    RETURN infra._stale_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key,'requester authorization proof changed');
  END IF;
  IF v_event.status<>'DEAD' OR v_event.scope_kind<>v_case.event_scope_kind OR
     v_event.scope_id<>v_case.event_scope_id OR v_event.producer_domain<>v_case.producer_domain OR
     v_event.aggregate_ref<>v_case.aggregate_ref OR v_event.aggregate_version<>v_case.aggregate_version OR
     v_event.created_at<>v_case.event_created_at OR v_event.event_type<>v_case.event_type OR
     v_event.schema_version<>v_case.schema_version OR
     extensions.digest(v_event.canonical_payload,'sha256')<>v_case.payload_digest THEN
    RETURN infra._stale_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key,'outbox event binding changed');
  END IF;
  v_new_state:=CASE p_decision WHEN 'APPROVE' THEN 'APPROVED' ELSE 'REJECTED' END;
  v_approval_digest:=extensions.digest(convert_to(jsonb_build_object('schemaVersion',1,
    'caseId',v_case.case_id,'caseVersion',v_case.case_version,'action',v_case.action,
    'scopeKind',v_case.authorization_scope_kind,'scopeId',v_case.authorization_scope_id,
    'eventId',v_case.event_id,'payloadDigest',encode(v_case.payload_digest,'hex'),
    'producerDomain',v_case.producer_domain,'aggregateId',v_case.aggregate_ref,
    'aggregateVersion',v_case.aggregate_version,'eventCreatedAt',v_case.event_created_at,
    'eventType',v_case.event_type,'schemaVersion',v_case.schema_version,
    'expectedEventStatus',v_case.expected_event_status,
    'canonicalRequestDigest',encode(v_case.canonical_request_digest,'hex'),
    'requesterPrincipalId',v_case.requester_principal_id,'approverPrincipalId',p_actor_id,
    'decision',p_decision,'reason',btrim(p_reason))::text,'UTF8'),'sha256');
  UPDATE infra.outbox_recovery_case SET case_state=v_new_state,case_version=case_version+1,
    approver_principal_id=p_actor_id,approver_authz_proof=jsonb_build_object('permissions',v_approve_proof),
    approval_digest=CASE WHEN p_decision='APPROVE' THEN v_approval_digest ELSE NULL END,
    approved_at=CASE WHEN p_decision='APPROVE' THEN clock_timestamp() ELSE NULL END,
    approval_expires_at=CASE WHEN p_decision='APPROVE' THEN clock_timestamp()+interval '15 minutes' ELSE NULL END,
    approval_reason=btrim(p_reason),updated_at=clock_timestamp()
   WHERE case_id=p_case_id RETURNING * INTO v_case;
  v_audit_request_id:=COALESCE(NULLIF(current_setting('app.operation_id',true),''),p_idempotency_key);
  PERFORM infra._append_outbox_recovery_history(v_case,p_decision,p_actor_id,v_proof,v_new_state,
    v_digest,v_event.attempts,v_event.recovery_generation,v_event.generation_attempts,
    jsonb_build_object('reason',btrim(p_reason)),
    jsonb_build_object('scopeKind',p_scope_kind,'scopeId',p_scope_id,'requestId',v_audit_request_id,
      'eventType','infrastructure.outbox.recovery.'||lower(p_decision)));
  v_audit:=infra._append_outbox_recovery_audit(p_scope_kind,p_scope_id,v_case.event_scope_kind,
    v_case.event_scope_id,p_actor_id,v_audit_request_id,
    v_case.case_id,v_case.event_id,p_decision,'REQUESTED',v_new_state,'DEAD','DEAD',v_case.payload_digest,
    jsonb_build_object('reason',btrim(p_reason),'approvalDigest',CASE WHEN p_decision='APPROVE'
      THEN encode(v_approval_digest,'hex') ELSE NULL END));
  UPDATE infra.outbox_recovery_case SET audit_reference=audit_reference||jsonb_build_object(p_decision,v_audit)
   WHERE case_id=p_case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_scope_kind,p_scope_id,p_actor_id,v_route,p_idempotency_key,200,v_case.case_id);
  v_response:=infra._outbox_recovery_case_response(v_case.case_id,false);
  RETURN v_response;
END $$;

CREATE FUNCTION infra.execute_outbox_recovery(
  p_scope_kind text,p_scope_id uuid,p_case_id uuid,p_actor_id uuid,
  p_expected_version bigint,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_event_id uuid; v_event infra.outbox_event%ROWTYPE; v_case infra.outbox_recovery_case%ROWTYPE;
  v_proof jsonb; v_proof_pairs jsonb; v_request_proof jsonb; v_approve_proof jsonb;
  v_requester_id uuid; v_approver_id uuid;
  v_action jsonb; v_digest bytea; v_approval_digest bytea; v_route text; v_existing uuid;
  v_audit jsonb; v_result jsonb; v_now timestamptz:=clock_timestamp(); v_audit_request_id text;
BEGIN
  IF p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'outbox recovery idempotency key is invalid' USING ERRCODE='22023';
  END IF;
  v_action:=jsonb_build_object('schemaVersion',1,'scopeKind',p_scope_kind,'scopeId',p_scope_id,
    'caseId',p_case_id,'caseVersion',p_expected_version,'action','REPLAY');
  v_digest:=extensions.digest(convert_to(v_action::text,'UTF8'),'sha256');
  v_route:=infra._outbox_recovery_route(p_scope_kind,p_scope_id,p_case_id,'execute');
  v_existing:=infra._reserve_outbox_recovery_idempotency(p_scope_kind,p_scope_id,p_actor_id,
    v_route,p_idempotency_key,v_digest);
  SELECT c.event_id,c.requester_principal_id,c.approver_principal_id INTO v_event_id,
    v_requester_id,v_approver_id FROM infra.outbox_recovery_case c
   WHERE c.case_id=p_case_id AND c.authorization_scope_kind=p_scope_kind
     AND c.authorization_scope_id=p_scope_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  IF p_actor_id=v_requester_id THEN RAISE EXCEPTION 'requester cannot execute recovery case' USING ERRCODE='42501'; END IF;
  v_proof_pairs:=jsonb_build_array(
    jsonb_build_object('principalId',p_actor_id,'permissionKey',CASE p_scope_kind
      WHEN 'TENANT' THEN 'outbox.recovery.tenant.execute' ELSE 'outbox.recovery.platform.execute' END),
    jsonb_build_object('principalId',v_requester_id,'permissionKey',CASE p_scope_kind
      WHEN 'TENANT' THEN 'outbox.recovery.tenant.request' ELSE 'outbox.recovery.platform.request' END),
    jsonb_build_object('principalId',v_approver_id,'permissionKey',CASE p_scope_kind
      WHEN 'TENANT' THEN 'outbox.recovery.tenant.approve' ELSE 'outbox.recovery.platform.approve' END));
  v_proof:=infra._pin_outbox_recovery_actors(p_scope_kind,p_scope_id,p_actor_id,v_proof_pairs);
  IF v_existing IS NOT NULL THEN RETURN infra._outbox_recovery_case_response(v_existing,true); END IF;
  SELECT * INTO v_event FROM infra.outbox_event e WHERE e.event_id=v_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  SELECT * INTO v_case FROM infra.outbox_recovery_case c WHERE c.case_id=p_case_id
    AND c.authorization_scope_kind=p_scope_kind AND c.authorization_scope_id=p_scope_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  IF v_case.case_version<>p_expected_version THEN RAISE EXCEPTION 'recovery case version is stale' USING ERRCODE='PT412'; END IF;
  IF v_case.case_state='APPROVED' AND v_case.approval_expires_at<=v_now THEN
    RETURN infra._expire_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key);
  END IF;
  IF v_case.case_state<>'APPROVED' OR v_case.approval_expires_at IS NULL OR v_case.approval_expires_at<=v_now THEN
    RAISE EXCEPTION 'recovery approval is not actionable' USING ERRCODE='PT409';
  END IF;
  IF p_actor_id=v_case.requester_principal_id OR v_case.approver_principal_id IS NULL OR
     v_case.approver_principal_id=v_case.requester_principal_id THEN
    RAISE EXCEPTION 'recovery separation of duties is invalid' USING ERRCODE='42501';
  END IF;
  SELECT COALESCE(jsonb_agg(item.value ORDER BY item.value->>'permissionKey'), '[]'::jsonb) INTO v_request_proof
    FROM jsonb_array_elements(v_proof) item(value)
   WHERE item.value->>'principalId'=v_case.requester_principal_id::text
     AND item.value->>'permissionKey'=CASE p_scope_kind WHEN 'TENANT'
       THEN 'outbox.recovery.tenant.request' ELSE 'outbox.recovery.platform.request' END;
  SELECT COALESCE(jsonb_agg(item.value ORDER BY item.value->>'permissionKey'), '[]'::jsonb) INTO v_approve_proof
    FROM jsonb_array_elements(v_proof) item(value)
   WHERE item.value->>'principalId'=v_case.approver_principal_id::text
     AND item.value->>'permissionKey'=CASE p_scope_kind WHEN 'TENANT'
       THEN 'outbox.recovery.tenant.approve' ELSE 'outbox.recovery.platform.approve' END;
  IF v_request_proof IS DISTINCT FROM v_case.requester_authz_proof->'permissions' OR
     v_approve_proof IS DISTINCT FROM v_case.approver_authz_proof->'permissions' THEN
    RETURN infra._stale_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key,'authorization proof changed');
  END IF;
  IF v_event.status<>'DEAD' OR v_event.lease_owner IS NOT NULL OR v_event.lease_until IS NOT NULL OR
     v_event.scope_kind<>v_case.event_scope_kind OR v_event.scope_id<>v_case.event_scope_id OR
     v_event.producer_domain<>v_case.producer_domain OR v_event.aggregate_ref<>v_case.aggregate_ref OR
     v_event.aggregate_version<>v_case.aggregate_version OR v_event.created_at<>v_case.event_created_at OR
     v_event.event_type<>v_case.event_type OR v_event.schema_version<>v_case.schema_version OR
     extensions.digest(v_event.canonical_payload,'sha256')<>v_case.payload_digest THEN
    RETURN infra._stale_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key,'outbox event binding changed');
  END IF;
  IF v_event.recovery_generation>=3 THEN RAISE EXCEPTION 'RECOVERY_GENERATION_LIMIT' USING ERRCODE='PT409'; END IF;
  v_approval_digest:=extensions.digest(convert_to(jsonb_build_object('schemaVersion',1,
    'caseId',v_case.case_id,'caseVersion',v_case.case_version-1,'action',v_case.action,
    'scopeKind',v_case.authorization_scope_kind,'scopeId',v_case.authorization_scope_id,
    'eventId',v_case.event_id,'payloadDigest',encode(v_case.payload_digest,'hex'),
    'producerDomain',v_case.producer_domain,'aggregateId',v_case.aggregate_ref,
    'aggregateVersion',v_case.aggregate_version,'eventCreatedAt',v_case.event_created_at,
    'eventType',v_case.event_type,'schemaVersion',v_case.schema_version,
    'expectedEventStatus',v_case.expected_event_status,
    'canonicalRequestDigest',encode(v_case.canonical_request_digest,'hex'),
    'requesterPrincipalId',v_case.requester_principal_id,'approverPrincipalId',v_case.approver_principal_id,
    'decision','APPROVE','reason',v_case.approval_reason)::text,'UTF8'),'sha256');
  IF v_case.approval_digest IS DISTINCT FROM v_approval_digest THEN
    RAISE EXCEPTION 'recovery approval binding is invalid' USING ERRCODE='PT409';
  END IF;
  UPDATE infra.outbox_event SET status='PENDING',recovery_generation=recovery_generation+1,
    generation_attempts=0 WHERE event_id=v_event.event_id;
  UPDATE infra.outbox_recovery_case SET case_state='COMPLETED',case_version=case_version+1,
    executor_principal_id=p_actor_id,executed_at=v_now,execution_idempotency_key=p_idempotency_key,
    updated_at=v_now WHERE case_id=p_case_id RETURNING * INTO v_case;
  v_audit_request_id:=COALESCE(NULLIF(current_setting('app.operation_id',true),''),p_idempotency_key);
  PERFORM infra._append_outbox_recovery_history(v_case,'EXECUTE',p_actor_id,v_proof,'COMPLETED',
    v_digest,v_event.attempts,v_event.recovery_generation,v_event.generation_attempts,
    jsonb_build_object('recoveryGenerationAfter',v_event.recovery_generation+1,
      'lastError',left(regexp_replace(COALESCE(v_event.last_error,''),
        '(?i)(password|token|secret|authorization)[=: ]+[^ ,;]+','\1=[redacted]','g'),500)),
    jsonb_build_object('scopeKind',p_scope_kind,'scopeId',p_scope_id,'requestId',v_audit_request_id,
      'eventType','infrastructure.outbox.recovery.execute'));
  v_audit:=infra._append_outbox_recovery_audit(p_scope_kind,p_scope_id,v_case.event_scope_kind,
    v_case.event_scope_id,p_actor_id,v_audit_request_id,
    v_case.case_id,v_case.event_id,'EXECUTE','APPROVED','COMPLETED','DEAD','PENDING',v_case.payload_digest,
    jsonb_build_object('recoveryGeneration',v_event.recovery_generation+1,
      'generationAttemptsBefore',v_event.generation_attempts));
  UPDATE infra.outbox_recovery_case SET audit_reference=audit_reference||jsonb_build_object('EXECUTE',v_audit)
    WHERE case_id=p_case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_scope_kind,p_scope_id,p_actor_id,v_route,p_idempotency_key,200,v_case.case_id);
  v_result:=infra._outbox_recovery_case_response(v_case.case_id,false);
  RETURN v_result;
END $$;

CREATE FUNCTION infra.revoke_outbox_recovery(
  p_scope_kind text,p_scope_id uuid,p_case_id uuid,p_actor_id uuid,
  p_expected_version bigint,p_reason text,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_event_id uuid; v_event infra.outbox_event%ROWTYPE; v_case infra.outbox_recovery_case%ROWTYPE;
  v_proof jsonb; v_action jsonb; v_digest bytea; v_route text; v_existing uuid;
  v_new_state text; v_audit jsonb; v_audit_request_id text;
BEGIN
  IF p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 2000 OR
     p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'outbox recovery revoke request is invalid' USING ERRCODE='22023';
  END IF;
  v_action:=jsonb_build_object('schemaVersion',1,'scopeKind',p_scope_kind,'scopeId',p_scope_id,
    'caseId',p_case_id,'caseVersion',p_expected_version,'reason',btrim(p_reason));
  v_digest:=extensions.digest(convert_to(v_action::text,'UTF8'),'sha256');
  v_route:=infra._outbox_recovery_route(p_scope_kind,p_scope_id,p_case_id,'revoke');
  v_existing:=infra._reserve_outbox_recovery_idempotency(p_scope_kind,p_scope_id,p_actor_id,
    v_route,p_idempotency_key,v_digest);
  v_proof:=infra._pin_outbox_recovery_actors(p_scope_kind,p_scope_id,p_actor_id,
    jsonb_build_array(jsonb_build_object('principalId',p_actor_id,'permissionKey',CASE p_scope_kind
      WHEN 'TENANT' THEN 'outbox.recovery.tenant.revoke' ELSE 'outbox.recovery.platform.revoke' END)));
  IF v_existing IS NOT NULL THEN RETURN infra._outbox_recovery_case_response(v_existing,true); END IF;
  SELECT c.event_id INTO v_event_id FROM infra.outbox_recovery_case c WHERE c.case_id=p_case_id
    AND c.authorization_scope_kind=p_scope_kind AND c.authorization_scope_id=p_scope_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  SELECT * INTO v_event FROM infra.outbox_event e WHERE e.event_id=v_event_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  SELECT * INTO v_case FROM infra.outbox_recovery_case c WHERE c.case_id=p_case_id
    AND c.authorization_scope_kind=p_scope_kind AND c.authorization_scope_id=p_scope_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'recovery case is unavailable' USING ERRCODE='PT404'; END IF;
  IF v_case.case_version<>p_expected_version THEN RAISE EXCEPTION 'recovery case version is stale' USING ERRCODE='PT412'; END IF;
  IF (v_case.case_state='REQUESTED' AND v_case.request_expires_at<=clock_timestamp()) OR
     (v_case.case_state='APPROVED' AND v_case.approval_expires_at<=clock_timestamp()) THEN
    RETURN infra._expire_outbox_recovery_case(v_case,v_event,p_actor_id,v_proof,v_digest,
      v_route,p_idempotency_key);
  END IF;
  IF v_case.case_state='REQUESTED' AND p_actor_id=v_case.requester_principal_id THEN
    v_new_state:='CANCELLED';
  ELSIF v_case.case_state='APPROVED' AND p_actor_id=v_case.approver_principal_id THEN
    v_new_state:='REVOKED';
  ELSE
    RAISE EXCEPTION 'recovery case cannot be revoked by this actor' USING ERRCODE='PT409';
  END IF;
  UPDATE infra.outbox_recovery_case SET case_state=v_new_state,case_version=case_version+1,
    revoke_actor_principal_id=p_actor_id,revoked_at=CASE WHEN v_new_state='REVOKED' THEN clock_timestamp() ELSE NULL END,
    revoke_reason=btrim(p_reason),updated_at=clock_timestamp() WHERE case_id=p_case_id RETURNING * INTO v_case;
  v_audit_request_id:=COALESCE(NULLIF(current_setting('app.operation_id',true),''),p_idempotency_key);
  PERFORM infra._append_outbox_recovery_history(v_case,
    CASE WHEN v_new_state='CANCELLED' THEN 'CANCEL' ELSE 'REVOKE' END,p_actor_id,v_proof,
    v_new_state,v_digest,v_event.attempts,v_event.recovery_generation,v_event.generation_attempts,
    jsonb_build_object('reason',btrim(p_reason)),
    jsonb_build_object('scopeKind',p_scope_kind,'scopeId',p_scope_id,'requestId',v_audit_request_id,
      'eventType','infrastructure.outbox.recovery.'||lower(CASE WHEN v_new_state='CANCELLED' THEN 'CANCEL' ELSE 'REVOKE' END)));
  v_audit:=infra._append_outbox_recovery_audit(p_scope_kind,p_scope_id,v_case.event_scope_kind,
    v_case.event_scope_id,p_actor_id,v_audit_request_id,
    v_case.case_id,v_case.event_id,CASE WHEN v_new_state='CANCELLED' THEN 'CANCEL' ELSE 'REVOKE' END,
    CASE WHEN v_new_state='CANCELLED' THEN 'REQUESTED' ELSE 'APPROVED' END,v_new_state,
    v_event.status,v_event.status,v_case.payload_digest,jsonb_build_object('reason',btrim(p_reason)));
  UPDATE infra.outbox_recovery_case SET audit_reference=audit_reference||jsonb_build_object(v_new_state,v_audit)
    WHERE case_id=p_case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_scope_kind,p_scope_id,p_actor_id,v_route,p_idempotency_key,200,v_case.case_id);
  RETURN infra._outbox_recovery_case_response(v_case.case_id,false);
END $$;

CREATE FUNCTION infra._append_outbox_recovery_audit(
  p_auth_scope_kind text,p_auth_scope_id uuid,p_event_scope_kind text,p_event_scope_id uuid,
  p_actor_id uuid,p_request_id text,p_case_id uuid,p_event_id uuid,p_action text,
  p_old_case_state text,p_new_case_state text,p_old_event_state text,p_new_event_state text,
  p_event_digest bytea,p_detail jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_payload jsonb; v_tenant_ref uuid; v_refs jsonb:='[]'::jsonb;
  v_sequence bigint; v_hash bytea; v_event_type text:='infrastructure.outbox.recovery.'||lower(p_action);
BEGIN
  v_payload:=jsonb_build_object('caseId',p_case_id,'eventId',p_event_id,
    'eventScopeKind',p_event_scope_kind,'eventScopeId',p_event_scope_id,
    'eventPayloadDigest',encode(p_event_digest,'hex'),'action',p_action,
    'oldCaseState',p_old_case_state,'newCaseState',p_new_case_state,
    'oldEventState',p_old_event_state,'newEventState',p_new_event_state,
    'detail',COALESCE(p_detail,'{}'::jsonb),'schemaVersion',1);
  IF p_auth_scope_kind='PLATFORM' THEN
    SELECT event_sequence,event_hash INTO v_sequence,v_hash FROM audit.append_event(
      'PLATFORM',p_auth_scope_id,v_event_type,1,p_actor_id::text,p_event_id::text,p_request_id,
      convert_to(v_payload::text,'UTF8'));
    v_refs:=v_refs||jsonb_build_array(jsonb_build_object('scopeKind','PLATFORM',
      'scopeId',p_auth_scope_id,'sequence',v_sequence,'hash',encode(v_hash,'hex')));
    IF p_event_scope_kind='TENANT' THEN
      SELECT event_sequence,event_hash INTO v_sequence,v_hash FROM audit.append_event(
        'TENANT',p_event_scope_id,v_event_type,1,p_actor_id::text,p_event_id::text,p_request_id,
        convert_to(v_payload::text,'UTF8'));
      v_refs:=v_refs||jsonb_build_array(jsonb_build_object('scopeKind','TENANT',
        'scopeId',p_event_scope_id,'sequence',v_sequence,'hash',encode(v_hash,'hex')));
    END IF;
  ELSE
    SELECT event_sequence,event_hash INTO v_sequence,v_hash FROM audit.append_event(
      'TENANT',p_auth_scope_id,v_event_type,1,p_actor_id::text,p_event_id::text,p_request_id,
      convert_to(v_payload::text,'UTF8'));
    v_refs:=v_refs||jsonb_build_array(jsonb_build_object('scopeKind','TENANT',
      'scopeId',p_auth_scope_id,'sequence',v_sequence,'hash',encode(v_hash,'hex')));
  END IF;
  RETURN v_refs;
END $$;

CREATE FUNCTION infra._expire_outbox_recovery_case(
  p_case infra.outbox_recovery_case,p_event infra.outbox_event,p_actor_id uuid,
  p_actor_proof jsonb,p_action_digest bytea,p_route text,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_case infra.outbox_recovery_case%ROWTYPE; v_audit jsonb; v_request_id text;
BEGIN
  v_request_id:=COALESCE(NULLIF(current_setting('app.operation_id',true),''),p_idempotency_key);
  UPDATE infra.outbox_recovery_case SET case_state='EXPIRED',case_version=case_version+1,
    updated_at=clock_timestamp() WHERE case_id=p_case.case_id RETURNING * INTO v_case;
  PERFORM infra._append_outbox_recovery_history(v_case,'EXPIRE',p_actor_id,p_actor_proof,'EXPIRED',
    p_action_digest,p_event.attempts,p_event.recovery_generation,p_event.generation_attempts,
    jsonb_build_object('expiredState',p_case.case_state),
    jsonb_build_object('scopeKind',p_case.authorization_scope_kind,
      'scopeId',p_case.authorization_scope_id,'requestId',v_request_id,
      'eventType','infrastructure.outbox.recovery.expire'));
  v_audit:=infra._append_outbox_recovery_audit(p_case.authorization_scope_kind,
    p_case.authorization_scope_id,p_case.event_scope_kind,p_case.event_scope_id,p_actor_id,
    v_request_id,p_case.case_id,p_case.event_id,'EXPIRE',p_case.case_state,'EXPIRED',
    p_event.status,p_event.status,p_case.payload_digest,jsonb_build_object('expiredState',p_case.case_state));
  UPDATE infra.outbox_recovery_case SET audit_reference=audit_reference||jsonb_build_object('EXPIRE',v_audit)
   WHERE case_id=v_case.case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_case.authorization_scope_kind,p_case.authorization_scope_id,
    p_actor_id,p_route,p_idempotency_key,409,p_case.case_id);
  RETURN infra._outbox_recovery_case_response(p_case.case_id,false);
END $$;

CREATE FUNCTION infra._stale_outbox_recovery_case(
  p_case infra.outbox_recovery_case,p_event infra.outbox_event,p_actor_id uuid,
  p_actor_proof jsonb,p_action_digest bytea,p_route text,p_idempotency_key text,p_reason text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_case infra.outbox_recovery_case%ROWTYPE; v_audit jsonb; v_request_id text;
BEGIN
  v_request_id:=COALESCE(NULLIF(current_setting('app.operation_id',true),''),p_idempotency_key);
  UPDATE infra.outbox_recovery_case SET case_state='STALE',case_version=case_version+1,
    updated_at=clock_timestamp() WHERE case_id=p_case.case_id RETURNING * INTO v_case;
  PERFORM infra._append_outbox_recovery_history(v_case,'STALE',p_actor_id,p_actor_proof,'STALE',
    p_action_digest,p_event.attempts,p_event.recovery_generation,p_event.generation_attempts,
    jsonb_build_object('reason',p_reason),
    jsonb_build_object('scopeKind',p_case.authorization_scope_kind,
      'scopeId',p_case.authorization_scope_id,'requestId',v_request_id,
      'eventType','infrastructure.outbox.recovery.stale'));
  v_audit:=infra._append_outbox_recovery_audit(p_case.authorization_scope_kind,
    p_case.authorization_scope_id,p_case.event_scope_kind,p_case.event_scope_id,p_actor_id,
    v_request_id,p_case.case_id,p_case.event_id,'STALE',p_case.case_state,'STALE',
    p_event.status,p_event.status,p_case.payload_digest,jsonb_build_object('reason',p_reason));
  UPDATE infra.outbox_recovery_case SET audit_reference=audit_reference||jsonb_build_object('STALE',v_audit)
   WHERE case_id=v_case.case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_case.authorization_scope_kind,p_case.authorization_scope_id,
    p_actor_id,p_route,p_idempotency_key,409,p_case.case_id);
  RETURN infra._outbox_recovery_case_response(p_case.case_id,false);
END $$;

RESET ROLE;

SET LOCAL ROLE fm_d02_bootstrap_owner;
CREATE FUNCTION access._record_membership_change(
  p_tenant_id uuid,p_actor_id uuid,p_request_id text,p_object_id uuid,p_version bigint,
  p_event_type text,p_changed_fields text[],p_payload jsonb
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_event_id uuid:=extensions.gen_random_uuid(); v_audit jsonb; v_envelope jsonb;
BEGIN
  v_audit:=jsonb_build_object('actorRef',p_actor_id,'changedFields',to_jsonb(p_changed_fields),
    'eventType',p_event_type,'objectRef',p_object_id,'requestId',p_request_id,'schemaVersion',1);
  PERFORM audit.append_event('TENANT',p_tenant_id,p_event_type,1,p_actor_id::text,
    p_object_id::text,p_request_id,convert_to(v_audit::text,'UTF8'));
  v_envelope:=jsonb_build_object('eventId',v_event_id,'eventType',p_event_type,
    'payload',p_payload,'schemaVersion',1);
  PERFORM infra.enqueue_outbox_event(v_event_id,'D02',p_object_id,p_version,p_event_type,1,
    'TENANT',p_tenant_id,convert_to(v_envelope::text,'UTF8'));
END $$;

CREATE FUNCTION access.create_membership_with_roles(
  p_actor_id uuid,p_tenant_id uuid,p_target_principal_id uuid,p_role_keys text[],p_request_id text
) RETURNS TABLE(membership_id uuid,row_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_id uuid; v_actor_roles text[]; v_membership access.membership%ROWTYPE;
  v_recovery_role boolean;
BEGIN
  IF p_tenant_id IS NULL OR p_actor_id IS NULL OR p_target_principal_id IS NULL OR
     p_request_id IS NULL OR p_role_keys IS NULL OR cardinality(p_role_keys)=0 OR
     cardinality(p_role_keys)<>(SELECT count(DISTINCT r) FROM unnest(p_role_keys) r) OR
     EXISTS(SELECT 1 FROM unnest(p_role_keys) r WHERE r NOT IN
       ('tenant_owner','tenant_admin','tenant_editor','tenant_viewer','audit_reader',
        'tenant_outbox_recovery_requester','tenant_outbox_recovery_approver')) OR
     p_actor_id=p_target_principal_id THEN
    RAISE EXCEPTION 'membership request is invalid' USING ERRCODE='22023';
  END IF;
  IF NULLIF(current_setting('app.tenant_id',true),'')::uuid IS DISTINCT FROM p_tenant_id OR
     NULLIF(current_setting('app.principal_id',true),'')::uuid IS DISTINCT FROM p_actor_id OR
     NOT access.authorize_tenant_permission(p_tenant_id,p_actor_id,'membership.manage') THEN
    RAISE EXCEPTION 'membership request is not authorized' USING ERRCODE='42501';
  END IF;
  PERFORM access.lock_outbox_recovery_principal_change(p_tenant_id,p_actor_id,p_target_principal_id);
  SELECT COALESCE(array_agg(mr.role_key ORDER BY mr.role_key),ARRAY[]::text[])
    INTO v_actor_roles
    FROM access.membership m JOIN access.membership_role mr
      ON mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.revoked_at IS NULL
   WHERE m.tenant_id=p_tenant_id AND m.principal_id=p_actor_id AND m.status='ACTIVE';
  IF NOT ('tenant_owner'=ANY(v_actor_roles)) AND EXISTS(SELECT 1 FROM unnest(p_role_keys) r
       WHERE r NOT IN ('tenant_editor','tenant_viewer','audit_reader')) THEN
    RAISE EXCEPTION 'role grant is not permitted' USING ERRCODE='42501';
  END IF;
  v_recovery_role:=p_role_keys && ARRAY['tenant_outbox_recovery_requester','tenant_outbox_recovery_approver'];
  IF v_recovery_role AND NOT ('tenant_owner'=ANY(v_actor_roles)) THEN
    RAISE EXCEPTION 'recovery operator roles require tenant-owner assignment' USING ERRCODE='42501';
  END IF;
  IF 'tenant_owner'=ANY(p_role_keys) THEN
    PERFORM access.lock_tenant_access_guard(p_tenant_id);
  END IF;
  INSERT INTO access.membership(tenant_id,principal_id)
    VALUES(p_tenant_id,p_target_principal_id) RETURNING * INTO v_membership;
  INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
    SELECT p_tenant_id,v_membership.id,r,p_actor_id FROM unnest(p_role_keys) r;
  PERFORM access._record_membership_change(p_tenant_id,p_actor_id,p_request_id,v_membership.id,
    v_membership.row_version,'membership.created',ARRAY['principalId','roleKeys'],
    jsonb_build_object('membershipId',v_membership.id,'principalId',p_target_principal_id,
      'roleKeys',to_jsonb(p_role_keys)));
  RETURN QUERY SELECT v_membership.id,v_membership.row_version;
END $$;

CREATE FUNCTION access.update_membership_status_controlled(
  p_actor_id uuid,p_tenant_id uuid,p_membership_id uuid,p_expected_version bigint,
  p_status text,p_request_id text
) RETURNS TABLE(membership_id uuid,tenant_id uuid,principal_id uuid,status text,row_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_target uuid; v_membership access.membership%ROWTYPE; v_roles text[]; v_owner boolean;
BEGIN
  IF p_status NOT IN ('ACTIVE','SUSPENDED','REVOKED') THEN
    RAISE EXCEPTION 'membership status is invalid' USING ERRCODE='22023';
  END IF;
  SELECT m.principal_id INTO v_target FROM access.membership m
   WHERE m.tenant_id=p_tenant_id AND m.id=p_membership_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'membership is unavailable' USING ERRCODE='P0002'; END IF;
  PERFORM access.lock_outbox_recovery_principal_change(p_tenant_id,p_actor_id,v_target);
  SELECT m.* INTO v_membership FROM access.membership m
   WHERE m.tenant_id=p_tenant_id AND m.id=p_membership_id FOR UPDATE;
  IF NOT FOUND OR v_membership.principal_id IS DISTINCT FROM v_target THEN
    RAISE EXCEPTION 'membership changed during authorization' USING ERRCODE='PT412';
  END IF;
  IF v_membership.row_version<>p_expected_version THEN
    RAISE EXCEPTION 'membership version is stale' USING ERRCODE='PT412';
  END IF;
  IF v_membership.status=p_status THEN
    RETURN QUERY SELECT v_membership.id,v_membership.tenant_id,v_membership.principal_id,
      v_membership.status,v_membership.row_version;
    RETURN;
  END IF;
  SELECT COALESCE(array_agg(mr.role_key ORDER BY mr.role_key),ARRAY[]::text[])
    INTO v_roles FROM access.membership_role mr
   WHERE mr.tenant_id=p_tenant_id AND mr.membership_id=p_membership_id AND mr.revoked_at IS NULL;
  v_owner:='tenant_owner'=ANY(v_roles);
  IF v_owner AND p_status<>'ACTIVE' THEN
    PERFORM access.lock_tenant_access_guard(p_tenant_id);
    IF (SELECT count(DISTINCT m.id) FROM access.membership m
        JOIN access.membership_role mr ON mr.tenant_id=m.tenant_id AND mr.membership_id=m.id
       WHERE m.tenant_id=p_tenant_id AND m.status='ACTIVE' AND mr.role_key='tenant_owner'
         AND mr.revoked_at IS NULL)<=1 THEN
      RAISE EXCEPTION 'last active tenant owner cannot be removed' USING ERRCODE='23514';
    END IF;
  END IF;
  UPDATE access.membership AS m SET status=p_status,row_version=m.row_version+1,updated_at=pg_catalog.now()
   WHERE m.tenant_id=p_tenant_id AND m.id=p_membership_id RETURNING m.* INTO v_membership;
  IF p_status='REVOKED' THEN
    UPDATE access.membership_role AS mr SET revoked_at=pg_catalog.now(),revoked_by_ref=p_actor_id
     WHERE mr.tenant_id=p_tenant_id AND mr.membership_id=p_membership_id AND mr.revoked_at IS NULL;
  END IF;
  PERFORM access._record_membership_change(p_tenant_id,p_actor_id,p_request_id,v_membership.id,
    v_membership.row_version,CASE WHEN p_status='REVOKED' THEN 'membership.revoked'
      ELSE 'membership.status.changed' END,ARRAY['status'],
    jsonb_build_object('membershipId',v_membership.id,'status',v_membership.status));
  RETURN QUERY SELECT v_membership.id,v_membership.tenant_id,v_membership.principal_id,
    v_membership.status,v_membership.row_version;
END $$;

CREATE FUNCTION access.replace_membership_roles_controlled(
  p_actor_id uuid,p_tenant_id uuid,p_membership_id uuid,p_expected_version bigint,
  p_role_keys text[],p_request_id text
) RETURNS TABLE(membership_id uuid,tenant_id uuid,principal_id uuid,status text,row_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_target uuid; v_membership access.membership%ROWTYPE; v_current text[]; v_actor_roles text[];
  v_recovery_role boolean;
BEGIN
  IF p_role_keys IS NULL OR cardinality(p_role_keys)=0 OR
     cardinality(p_role_keys)<>(SELECT count(DISTINCT r) FROM unnest(p_role_keys) r) OR
     EXISTS(SELECT 1 FROM unnest(p_role_keys) r WHERE r NOT IN
       ('tenant_owner','tenant_admin','tenant_editor','tenant_viewer','audit_reader',
        'tenant_outbox_recovery_requester','tenant_outbox_recovery_approver')) THEN
    RAISE EXCEPTION 'role keys are invalid' USING ERRCODE='22023';
  END IF;
  SELECT m.principal_id INTO v_target FROM access.membership m
   WHERE m.tenant_id=p_tenant_id AND m.id=p_membership_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'membership is unavailable' USING ERRCODE='P0002'; END IF;
  PERFORM access.lock_outbox_recovery_principal_change(p_tenant_id,p_actor_id,v_target);
  SELECT m.* INTO v_membership FROM access.membership m
   WHERE m.tenant_id=p_tenant_id AND m.id=p_membership_id FOR UPDATE;
  IF NOT FOUND OR v_membership.principal_id IS DISTINCT FROM v_target THEN
    RAISE EXCEPTION 'membership changed during authorization' USING ERRCODE='PT412';
  END IF;
  IF v_membership.row_version<>p_expected_version THEN
    RAISE EXCEPTION 'membership version is stale' USING ERRCODE='PT412';
  END IF;
  IF v_membership.status<>'ACTIVE' THEN
    RAISE EXCEPTION 'only active memberships can be assigned roles' USING ERRCODE='23514';
  END IF;
  SELECT COALESCE(array_agg(mr.role_key ORDER BY mr.role_key),ARRAY[]::text[])
    INTO v_current FROM access.membership_role mr
   WHERE mr.tenant_id=p_tenant_id AND mr.membership_id=p_membership_id AND mr.revoked_at IS NULL;
  SELECT COALESCE(array_agg(mr.role_key ORDER BY mr.role_key),ARRAY[]::text[])
    INTO v_actor_roles FROM access.membership m JOIN access.membership_role mr
      ON mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.revoked_at IS NULL
   WHERE m.tenant_id=p_tenant_id AND m.principal_id=p_actor_id AND m.status='ACTIVE';
  IF NOT ('tenant_owner'=ANY(v_actor_roles)) AND EXISTS(SELECT 1 FROM unnest(p_role_keys) r
       WHERE r NOT IN ('tenant_editor','tenant_viewer','audit_reader')) THEN
    RAISE EXCEPTION 'role grant is not permitted' USING ERRCODE='42501';
  END IF;
  IF NOT ('tenant_owner'=ANY(v_actor_roles)) AND 'tenant_owner'=ANY(v_current) THEN
    RAISE EXCEPTION 'role grant is not permitted' USING ERRCODE='42501';
  END IF;
  v_recovery_role:=p_role_keys && ARRAY['tenant_outbox_recovery_requester','tenant_outbox_recovery_approver'];
  IF v_recovery_role AND (NOT ('tenant_owner'=ANY(v_actor_roles)) OR p_actor_id=v_target) THEN
    RAISE EXCEPTION 'recovery operator roles require explicit assignment to another principal by a tenant owner' USING ERRCODE='42501';
  END IF;
  IF v_current @> p_role_keys AND p_role_keys @> v_current THEN
    RETURN QUERY SELECT v_membership.id,v_membership.tenant_id,v_membership.principal_id,
      v_membership.status,v_membership.row_version;
    RETURN;
  END IF;
  IF 'tenant_owner'=ANY(v_current) OR 'tenant_owner'=ANY(p_role_keys) THEN
    PERFORM access.lock_tenant_access_guard(p_tenant_id);
    IF 'tenant_owner'=ANY(v_current) AND NOT ('tenant_owner'=ANY(p_role_keys)) AND
      (SELECT count(DISTINCT m.id) FROM access.membership m
        JOIN access.membership_role mr ON mr.tenant_id=m.tenant_id AND mr.membership_id=m.id
       WHERE m.tenant_id=p_tenant_id AND m.status='ACTIVE' AND mr.role_key='tenant_owner'
         AND mr.revoked_at IS NULL)<=1 THEN
      RAISE EXCEPTION 'last active tenant owner cannot be removed' USING ERRCODE='23514';
    END IF;
  END IF;
  UPDATE access.membership_role AS mr SET revoked_at=pg_catalog.now(),revoked_by_ref=p_actor_id
   WHERE mr.tenant_id=p_tenant_id AND mr.membership_id=p_membership_id AND mr.revoked_at IS NULL
     AND NOT(mr.role_key=ANY(p_role_keys));
  INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
    SELECT p_tenant_id,p_membership_id,r,p_actor_id FROM unnest(p_role_keys) r
     WHERE NOT(r=ANY(v_current));
  UPDATE access.membership AS m SET row_version=m.row_version+1,updated_at=pg_catalog.now()
   WHERE m.tenant_id=p_tenant_id AND m.id=p_membership_id RETURNING m.* INTO v_membership;
  PERFORM access._record_membership_change(p_tenant_id,p_actor_id,p_request_id,v_membership.id,
    v_membership.row_version,'membership.role.changed',ARRAY['roleKeys'],
    jsonb_build_object('membershipId',v_membership.id,'roleKeys',to_jsonb(p_role_keys)));
  RETURN QUERY SELECT v_membership.id,v_membership.tenant_id,v_membership.principal_id,
    v_membership.status,v_membership.row_version;
END $$;

CREATE FUNCTION access.set_platform_outbox_recovery_role(
  p_platform_scope_id uuid,p_actor_id uuid,p_target_principal_id uuid,
  p_role_key text,p_grant boolean,p_request_id text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $$
DECLARE v_changed boolean:=false; v_rows integer:=0; v_event_type text; v_payload jsonb;
BEGIN
  IF p_role_key NOT IN ('platform_outbox_recovery_requester','platform_outbox_recovery_approver') OR
     p_actor_id IS NULL OR p_target_principal_id IS NULL OR p_actor_id=p_target_principal_id OR
     p_request_id IS NULL OR p_grant IS NULL OR
     NULLIF(pg_catalog.current_setting('app.platform_scope_id',true),'')::uuid IS DISTINCT FROM p_platform_scope_id OR
     NULLIF(pg_catalog.current_setting('app.tenant_id',true),'') IS NOT NULL OR
     NULLIF(pg_catalog.current_setting('app.principal_id',true),'')::uuid IS DISTINCT FROM p_actor_id THEN
    RAISE EXCEPTION 'platform recovery-role request is invalid' USING ERRCODE='22023';
  END IF;
  PERFORM access.lock_outbox_recovery_platform_grant_change(
    p_platform_scope_id,p_actor_id,p_target_principal_id);
  IF p_grant THEN
    INSERT INTO access.access_grant(scope_id,principal_id,role_key,granted_by_ref)
      VALUES(p_platform_scope_id,p_target_principal_id,p_role_key,p_actor_id)
      ON CONFLICT (scope_id,principal_id,role_key) WHERE revoked_at IS NULL DO NOTHING;
    GET DIAGNOSTICS v_rows=ROW_COUNT;
    v_changed:=v_rows>0;
  ELSE
    UPDATE access.access_grant
       SET revoked_at=pg_catalog.clock_timestamp(),revoked_by_ref=p_actor_id,
           row_version=row_version+1
     WHERE scope_id=p_platform_scope_id AND principal_id=p_target_principal_id
       AND role_key=p_role_key AND revoked_at IS NULL;
    GET DIAGNOSTICS v_rows=ROW_COUNT;
    v_changed:=v_rows>0;
  END IF;
  IF v_changed THEN
    v_event_type:=CASE WHEN p_grant THEN 'platform.outbox_recovery_role.granted'
      ELSE 'platform.outbox_recovery_role.revoked' END;
    v_payload:=jsonb_build_object('actorRef',p_actor_id,'eventType',v_event_type,
      'objectRef',p_target_principal_id,'roleKey',p_role_key,'schemaVersion',1,
      'requestId',p_request_id);
    PERFORM audit.append_event('PLATFORM',p_platform_scope_id,v_event_type,1,
      p_actor_id::text,p_target_principal_id::text,p_request_id,
      pg_catalog.convert_to(v_payload::text,'UTF8'));
  END IF;
  RETURN v_changed;
END $$;

ALTER FUNCTION access._record_membership_change(uuid,uuid,text,uuid,bigint,text,text[],jsonb)
  OWNER TO fm_d02_bootstrap_owner;
ALTER FUNCTION access.create_membership_with_roles(uuid,uuid,uuid,text[],text)
  OWNER TO fm_d02_bootstrap_owner;
ALTER FUNCTION access.update_membership_status_controlled(uuid,uuid,uuid,bigint,text,text)
  OWNER TO fm_d02_bootstrap_owner;
ALTER FUNCTION access.replace_membership_roles_controlled(uuid,uuid,uuid,bigint,text[],text)
  OWNER TO fm_d02_bootstrap_owner;
ALTER FUNCTION access.set_platform_outbox_recovery_role(uuid,uuid,uuid,text,boolean,text)
  OWNER TO fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access._record_membership_change(uuid,uuid,text,uuid,bigint,text,text[],jsonb)
  FROM PUBLIC,fm_api_login,fm_d02_runtime,fm_worker_login;
REVOKE ALL ON FUNCTION access.create_membership_with_roles(uuid,uuid,uuid,text[],text),
  access.update_membership_status_controlled(uuid,uuid,uuid,bigint,text,text),
  access.replace_membership_roles_controlled(uuid,uuid,uuid,bigint,text[],text),
  access.set_platform_outbox_recovery_role(uuid,uuid,uuid,text,boolean,text)
  FROM PUBLIC,fm_api_login,fm_worker_login;
GRANT EXECUTE ON FUNCTION access.create_membership_with_roles(uuid,uuid,uuid,text[],text),
  access.update_membership_status_controlled(uuid,uuid,uuid,bigint,text,text),
  access.replace_membership_roles_controlled(uuid,uuid,uuid,bigint,text[],text)
  TO fm_d02_runtime;
GRANT EXECUTE ON FUNCTION access.set_platform_outbox_recovery_role(uuid,uuid,uuid,text,boolean,text)
  TO fm_d02_bootstrap_owner,fm_d02_runtime;
RESET ROLE;

-- Runtime SQL can read permission-managed tables, but mutations must pass through the guarded D02 owner contracts.
SET LOCAL ROLE fm_schema_owner;
REVOKE INSERT,UPDATE,DELETE ON access.membership,access.membership_role
  FROM PUBLIC,fm_api_login,fm_d02_runtime;
RESET ROLE;

SET LOCAL ROLE fm_infra_recovery_owner;
ALTER FUNCTION infra._pin_outbox_recovery_actors(text,uuid,uuid,jsonb) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra._outbox_recovery_route(text,uuid,uuid,text) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra._reserve_outbox_recovery_idempotency(text,uuid,uuid,text,text,bytea) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra._outbox_recovery_case_response(uuid,boolean) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra._append_outbox_recovery_history(infra.outbox_recovery_case,text,uuid,jsonb,text,bytea,bigint,integer,integer,jsonb,jsonb)
  OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra._append_outbox_recovery_audit(text,uuid,text,uuid,uuid,text,uuid,uuid,text,text,text,text,text,bytea,jsonb)
  OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra.diagnose_outbox_recovery(text,uuid,uuid,uuid) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra.decide_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text,text) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra.execute_outbox_recovery(text,uuid,uuid,uuid,bigint,text) OWNER TO fm_infra_recovery_owner;
ALTER FUNCTION infra.revoke_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text) OWNER TO fm_infra_recovery_owner;
REVOKE ALL ON FUNCTION infra._pin_outbox_recovery_actors(text,uuid,uuid,jsonb),
  infra._outbox_recovery_route(text,uuid,uuid,text),
  infra._reserve_outbox_recovery_idempotency(text,uuid,uuid,text,text,bytea),
  infra._outbox_recovery_case_response(uuid,boolean),
  infra._append_outbox_recovery_history(infra.outbox_recovery_case,text,uuid,jsonb,text,bytea,bigint,integer,integer,jsonb,jsonb),
  infra._append_outbox_recovery_audit(text,uuid,text,uuid,uuid,text,uuid,uuid,text,text,text,text,text,bytea,jsonb),
  infra._expire_outbox_recovery_case(infra.outbox_recovery_case,infra.outbox_event,uuid,jsonb,bytea,text,text),
  infra._stale_outbox_recovery_case(infra.outbox_recovery_case,infra.outbox_event,uuid,jsonb,bytea,text,text,text)
  FROM PUBLIC,fm_api_login,fm_infra_recovery_runtime,fm_worker_login;
REVOKE ALL ON FUNCTION infra.diagnose_outbox_recovery(text,uuid,uuid,uuid),
  infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text),
  infra.decide_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text,text),
  infra.execute_outbox_recovery(text,uuid,uuid,uuid,bigint,text),
  infra.revoke_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text)
  FROM PUBLIC,fm_api_login,fm_worker_login;
GRANT EXECUTE ON FUNCTION infra.diagnose_outbox_recovery(text,uuid,uuid,uuid),
  infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text),
  infra.decide_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text,text),
  infra.execute_outbox_recovery(text,uuid,uuid,uuid,bigint,text),
  infra.revoke_outbox_recovery(text,uuid,uuid,uuid,bigint,text,text)
  TO fm_infra_recovery_runtime;
RESET ROLE;

SET LOCAL ROLE fm_schema_owner;
REVOKE CREATE ON SCHEMA identity FROM fm_d01_read_owner;
REVOKE CREATE ON SCHEMA access FROM fm_d02_authz_owner;
REVOKE CREATE ON SCHEMA infra FROM fm_infra_recovery_owner;
REVOKE ALL ON infra.outbox_recovery_case,infra.outbox_recovery_history
  FROM PUBLIC,fm_api_login,fm_infra_recovery_runtime,fm_worker_login;
REVOKE UPDATE ON infra.outbox_recovery_history FROM fm_infra_recovery_owner;
RESET ROLE;
