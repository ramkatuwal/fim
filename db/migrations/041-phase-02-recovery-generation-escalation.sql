-- Up Migration
-- Persist the approved R2 escalation handoff after replay generation exhaustion.
SET LOCAL ROLE fm_schema_owner;
GRANT CREATE ON SCHEMA infra TO fm_infra_recovery_owner;
CREATE TABLE infra.outbox_recovery_escalation (
  escalation_id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  event_id uuid NOT NULL REFERENCES infra.outbox_event(event_id) ON DELETE RESTRICT,
  authorization_scope_kind text NOT NULL CHECK (authorization_scope_kind IN ('TENANT','PLATFORM')),
  authorization_scope_id uuid NOT NULL,
  event_scope_kind text NOT NULL CHECK (event_scope_kind IN ('TENANT','PLATFORM')),
  event_scope_id uuid NOT NULL,
  owner_ref text NOT NULL CHECK (owner_ref='infrastructure-operations'),
  recovery_generation integer NOT NULL CHECK (recovery_generation=3),
  lifetime_attempts bigint NOT NULL CHECK (lifetime_attempts>=0),
  generation_attempts integer NOT NULL CHECK (generation_attempts=8),
  payload_digest bytea NOT NULL CHECK (octet_length(payload_digest)=32),
  error_category text NOT NULL CHECK (error_category='RETRY_LIMIT_REACHED'),
  escalation_state text NOT NULL DEFAULT 'OPEN' CHECK (escalation_state='OPEN'),
  audit_reference jsonb NOT NULL CHECK (jsonb_typeof(audit_reference)='array'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE(event_id,recovery_generation)
);
ALTER TABLE infra.outbox_recovery_escalation ENABLE ROW LEVEL SECURITY;
ALTER TABLE infra.outbox_recovery_escalation FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_recovery_escalation_scope ON infra.outbox_recovery_escalation
  USING (
    (authorization_scope_kind='TENANT' AND
      authorization_scope_id=NULLIF(current_setting('app.tenant_id',true),'')::uuid) OR
    (authorization_scope_kind='PLATFORM' AND
      NULLIF(current_setting('app.tenant_id',true),'') IS NULL AND
      authorization_scope_id=NULLIF(current_setting('app.platform_scope_id',true),'')::uuid)
  )
  WITH CHECK (
    (authorization_scope_kind='TENANT' AND
      authorization_scope_id=NULLIF(current_setting('app.tenant_id',true),'')::uuid) OR
    (authorization_scope_kind='PLATFORM' AND
      NULLIF(current_setting('app.tenant_id',true),'') IS NULL AND
      authorization_scope_id=NULLIF(current_setting('app.platform_scope_id',true),'')::uuid)
  );
REVOKE ALL ON infra.outbox_recovery_escalation
  FROM PUBLIC,fm_api_login,fm_infra_recovery_runtime,fm_worker_login,fm_d05_runtime,fm_d02_runtime;
GRANT SELECT,INSERT ON infra.outbox_recovery_escalation TO fm_infra_recovery_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_recovery_owner;
CREATE FUNCTION infra._outbox_recovery_escalation_response(
  p_escalation_id uuid,p_replayed boolean
) RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT jsonb_build_object(
    'outcome','ESCALATED','errorCode','RECOVERY_GENERATION_LIMIT',
    'escalationId',e.escalation_id,'eventId',e.event_id,
    'authorizationScopeKind',e.authorization_scope_kind,
    'authorizationScopeId',e.authorization_scope_id,
    'eventScopeKind',e.event_scope_kind,'eventScopeId',e.event_scope_id,
    'ownerRef',e.owner_ref,'recoveryGeneration',e.recovery_generation,
    'attempts',e.lifetime_attempts,'generationAttempts',e.generation_attempts,
    'payloadDigest',encode(e.payload_digest,'hex'),'errorCategory',e.error_category,
    'escalationState',e.escalation_state,'auditReference',e.audit_reference,
    'replayed',p_replayed)
    FROM infra.outbox_recovery_escalation e WHERE e.escalation_id=p_escalation_id
$$;
ALTER FUNCTION infra._outbox_recovery_escalation_response(uuid,boolean)
  OWNER TO fm_infra_recovery_owner;
REVOKE ALL ON FUNCTION infra._outbox_recovery_escalation_response(uuid,boolean)
  FROM PUBLIC,fm_api_login,fm_infra_recovery_runtime,fm_worker_login;

CREATE OR REPLACE FUNCTION infra.request_outbox_recovery(
  p_scope_kind text,p_scope_id uuid,p_event_id uuid,p_actor_id uuid,
  p_reason text,p_remediation_reference text,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_route text; v_action jsonb; v_digest bytea; v_existing uuid; v_proof jsonb;
  v_event infra.outbox_event%ROWTYPE; v_case infra.outbox_recovery_case%ROWTYPE;
  v_escalation infra.outbox_recovery_escalation%ROWTYPE; v_escalation_id uuid; v_audit jsonb;
  v_sequence bigint; v_audit_request_id text;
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
  IF v_existing IS NOT NULL THEN
    SELECT * INTO v_escalation FROM infra.outbox_recovery_escalation e
     WHERE e.escalation_id=v_existing AND e.authorization_scope_kind=p_scope_kind
       AND e.authorization_scope_id=p_scope_id;
    IF FOUND THEN RETURN infra._outbox_recovery_escalation_response(v_escalation.escalation_id,true); END IF;
    RETURN infra._outbox_recovery_case_response(v_existing,true);
  END IF;
  SELECT * INTO v_event FROM infra.outbox_event o WHERE o.event_id=p_event_id
    AND (p_scope_kind='PLATFORM' OR (o.scope_kind='TENANT' AND o.scope_id=p_scope_id)) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  IF v_event.status<>'DEAD' OR v_event.lease_owner IS NOT NULL OR v_event.lease_until IS NOT NULL THEN
    RAISE EXCEPTION 'outbox event is not eligible for recovery' USING ERRCODE='PT409';
  END IF;
  IF v_event.recovery_generation>=3 THEN
    SELECT * INTO v_escalation FROM infra.outbox_recovery_escalation e
     WHERE e.event_id=v_event.event_id AND e.recovery_generation=v_event.recovery_generation;
    IF NOT FOUND THEN
      v_escalation_id:=extensions.gen_random_uuid();
      v_audit_request_id:=COALESCE(NULLIF(pg_catalog.current_setting('app.operation_id',true),''),
        p_idempotency_key);
      v_audit:=infra._append_outbox_recovery_audit(p_scope_kind,p_scope_id,
        v_event.scope_kind,v_event.scope_id,p_actor_id,v_audit_request_id,NULL,v_event.event_id,
        'ESCALATE',NULL,'OPEN','DEAD','DEAD',
        extensions.digest(v_event.canonical_payload,'sha256'),
        jsonb_build_object('escalationId',v_escalation_id,
          'ownerRef','infrastructure-operations','recoveryGeneration',v_event.recovery_generation,
          'lifetimeAttempts',v_event.attempts,'generationAttempts',v_event.generation_attempts,
          'errorCategory','RETRY_LIMIT_REACHED'));
      INSERT INTO infra.outbox_recovery_escalation(
        escalation_id,event_id,authorization_scope_kind,authorization_scope_id,
        event_scope_kind,event_scope_id,owner_ref,recovery_generation,lifetime_attempts,
        generation_attempts,payload_digest,error_category,audit_reference)
      VALUES(v_escalation_id,v_event.event_id,p_scope_kind,p_scope_id,v_event.scope_kind,v_event.scope_id,
        'infrastructure-operations',v_event.recovery_generation,v_event.attempts,
        v_event.generation_attempts,extensions.digest(v_event.canonical_payload,'sha256'),
        'RETRY_LIMIT_REACHED',v_audit)
      RETURNING * INTO v_escalation;
    END IF;
    PERFORM infra.complete_idempotency(p_scope_kind,p_scope_id,p_actor_id,v_route,
      p_idempotency_key,409,v_escalation.escalation_id);
    RETURN infra._outbox_recovery_escalation_response(v_escalation.escalation_id,false);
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
    p_actor_id,v_audit_request_id,v_case.case_id,p_event_id,'REQUEST',NULL,'REQUESTED','DEAD','DEAD',
    extensions.digest(v_event.canonical_payload,'sha256'),
    jsonb_build_object('reason',btrim(p_reason),'remediationReference',btrim(p_remediation_reference)));
  UPDATE infra.outbox_recovery_case SET audit_reference=jsonb_build_object('REQUEST',v_audit),
    updated_at=clock_timestamp() WHERE case_id=v_case.case_id RETURNING * INTO v_case;
  PERFORM infra.complete_idempotency(p_scope_kind,p_scope_id,p_actor_id,v_route,p_idempotency_key,201,v_case.case_id);
  RETURN infra._outbox_recovery_case_response(v_case.case_id,false);
END $$;
ALTER FUNCTION infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text)
  OWNER TO fm_infra_recovery_owner;

REVOKE ALL ON FUNCTION infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text),
  infra._outbox_recovery_escalation_response(uuid,boolean)
  FROM PUBLIC,fm_api_login,fm_worker_login;
GRANT EXECUTE ON FUNCTION infra.request_outbox_recovery(text,uuid,uuid,uuid,text,text,text)
  TO fm_infra_recovery_runtime;
RESET ROLE;

SET LOCAL ROLE fm_schema_owner;
REVOKE CREATE ON SCHEMA infra FROM fm_infra_recovery_owner;
RESET ROLE;

-- Forward-only: exhaustion is durably handed to infrastructure operations; the event remains DEAD and FIFO-blocking.
