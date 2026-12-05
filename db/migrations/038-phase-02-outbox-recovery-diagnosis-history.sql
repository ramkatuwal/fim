-- Up Migration
-- Return a minimal, scope-bound recovery history summary from authorized diagnosis.
-- Do not expose free-text redacted_detail, actor proof tuples, or D11 payloads here.
SET LOCAL ROLE fm_schema_owner;
GRANT CREATE ON SCHEMA infra TO fm_infra_recovery_owner;
RESET ROLE;

SET LOCAL ROLE fm_infra_recovery_owner;
CREATE OR REPLACE FUNCTION infra.diagnose_outbox_recovery(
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
            (prior.created_at<o.created_at OR
              (prior.created_at=o.created_at AND prior.event_id<o.event_id))))),
    'successorCount',(SELECT count(*) FROM infra.outbox_event later
      WHERE later.producer_domain='D05' AND o.producer_domain='D05'
        AND later.scope_kind=o.scope_kind AND later.scope_id=o.scope_id
        AND later.aggregate_ref=o.aggregate_ref AND later.status<>'DELIVERED'
        AND (later.aggregate_version>o.aggregate_version OR
          (later.aggregate_version=o.aggregate_version AND
            (later.created_at>o.created_at OR
              (later.created_at=o.created_at AND later.event_id>o.event_id))))),
    'recoveryCases',COALESCE((SELECT jsonb_agg(
        infra._outbox_recovery_case_response(c.case_id,false) || jsonb_build_object(
          'history',COALESCE((SELECT jsonb_agg(jsonb_build_object(
              'sequence',h.history_sequence,'action',h.action,'caseState',h.case_state,
              'eventAttempts',h.event_attempts,'recoveryGeneration',h.event_generation,
              'generationAttempts',h.generation_attempts,'occurredAt',h.occurred_at)
              ORDER BY h.history_sequence)
            FROM infra.outbox_recovery_history h
           WHERE h.case_id=c.case_id AND h.authorization_scope_kind=p_scope_kind
             AND h.authorization_scope_id=p_scope_id),'[]'::jsonb))
        ORDER BY c.created_at DESC,c.case_id)
       FROM infra.outbox_recovery_case c
      WHERE c.event_id=o.event_id AND c.authorization_scope_kind=p_scope_kind
        AND c.authorization_scope_id=p_scope_id),'[]'::jsonb),
    'authorizationProof',v_proof)
    INTO v_result
    FROM infra.outbox_event o
   WHERE o.event_id=p_event_id AND (p_scope_kind='PLATFORM' OR
     (o.scope_kind='TENANT' AND o.scope_id=p_scope_id));
  IF v_result IS NULL THEN RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404'; END IF;
  RETURN v_result;
END $$;
RESET ROLE;

SET LOCAL ROLE fm_schema_owner;
REVOKE CREATE ON SCHEMA infra FROM fm_infra_recovery_owner;
RESET ROLE;

-- Forward-only migration: diagnosis history is an additive response field; recovery state is unchanged.
