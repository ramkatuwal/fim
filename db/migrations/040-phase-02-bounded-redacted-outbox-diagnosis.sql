-- Up Migration
-- Bound and minimize ordinary outbox-recovery diagnosis output.
-- Keep the existing function signature and return type for API compatibility.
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
  SELECT jsonb_build_object(
    'eventId',o.event_id,'scopeKind',o.scope_kind,'scopeId',o.scope_id,
    'producerDomain',left(o.producer_domain,64),'aggregateId',o.aggregate_ref,
    'aggregateVersion',o.aggregate_version,'createdAt',o.created_at,
    'eventType',left(o.event_type,128),'schemaVersion',o.schema_version,
    'payloadDigest',encode(extensions.digest(o.canonical_payload,'sha256'),'hex'),
    'payloadLength',octet_length(o.canonical_payload),'status',o.status,'attempts',o.attempts,
    'recoveryGeneration',o.recovery_generation,'generationAttempts',o.generation_attempts,
    'availableAt',o.available_at,'leaseUntil',o.lease_until,
    'errorCategory',CASE
      WHEN o.status='DEAD' THEN 'RETRY_LIMIT_REACHED'
      WHEN o.last_error IS NOT NULL THEN 'DELIVERY_FAILED'
      ELSE NULL END,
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
    'recoveryCasesTruncated',EXISTS(
      SELECT 1 FROM infra.outbox_recovery_case c
       WHERE c.event_id=o.event_id AND c.authorization_scope_kind=p_scope_kind
         AND c.authorization_scope_id=p_scope_id
       ORDER BY c.created_at DESC,c.case_id OFFSET 10 LIMIT 1),
    'recoveryCases',COALESCE((
      SELECT jsonb_agg(bounded.response ORDER BY bounded.created_at DESC,bounded.case_id)
      FROM (
        SELECT c.created_at,c.case_id,
          jsonb_build_object(
            'caseId',c.case_id,
            'caseState',CASE
              WHEN c.case_state='REQUESTED' AND c.request_expires_at<=statement_timestamp() THEN 'EXPIRED'
              WHEN c.case_state='APPROVED' AND c.approval_expires_at<=statement_timestamp() THEN 'EXPIRED'
              ELSE c.case_state END,
            'caseVersion',c.case_version,'action',c.action,
            'authorizationScopeKind',c.authorization_scope_kind,
            'authorizationScopeId',c.authorization_scope_id,
            'eventScopeKind',c.event_scope_kind,'eventScopeId',c.event_scope_id,
            'producerDomain',left(c.producer_domain,64),'aggregateId',c.aggregate_ref,
            'aggregateVersion',c.aggregate_version,'eventType',left(c.event_type,128),
            'schemaVersion',c.schema_version,'payloadDigest',encode(c.payload_digest,'hex'),
            'eventStatus',o.status,'attempts',o.attempts,
            'recoveryGeneration',o.recovery_generation,'generationAttempts',o.generation_attempts,
            'requestExpiresAt',c.request_expires_at,'approvalExpiresAt',c.approval_expires_at,
            'historyTruncated',EXISTS(
              SELECT 1 FROM infra.outbox_recovery_history h
               WHERE h.case_id=c.case_id AND h.authorization_scope_kind=p_scope_kind
                 AND h.authorization_scope_id=p_scope_id
               ORDER BY h.history_sequence DESC OFFSET 20 LIMIT 1),
            'history',COALESCE((
              SELECT jsonb_agg(recent.item ORDER BY recent.history_sequence)
              FROM (
                SELECT h.history_sequence,
                  jsonb_build_object('sequence',h.history_sequence,'action',h.action,
                    'caseState',h.case_state,'eventAttempts',h.event_attempts,
                    'recoveryGeneration',h.event_generation,
                    'generationAttempts',h.generation_attempts,'occurredAt',h.occurred_at) AS item
                  FROM infra.outbox_recovery_history h
                 WHERE h.case_id=c.case_id AND h.authorization_scope_kind=p_scope_kind
                   AND h.authorization_scope_id=p_scope_id
                 ORDER BY h.history_sequence DESC LIMIT 20
              ) recent), '[]'::jsonb)
          ) AS response
        FROM infra.outbox_recovery_case c
       WHERE c.event_id=o.event_id AND c.authorization_scope_kind=p_scope_kind
         AND c.authorization_scope_id=p_scope_id
       ORDER BY c.created_at DESC,c.case_id
       LIMIT 10
      ) bounded
    ),'[]'::jsonb)
  ) INTO v_result
  FROM infra.outbox_event o
  WHERE o.event_id=p_event_id AND (p_scope_kind='PLATFORM' OR
    (o.scope_kind='TENANT' AND o.scope_id=p_scope_id));

  IF v_result IS NULL THEN
    RAISE EXCEPTION 'outbox event is unavailable' USING ERRCODE='PT404';
  END IF;
  IF octet_length(convert_to(v_result::text,'UTF8'))>65536 THEN
    RAISE EXCEPTION 'outbox diagnosis response exceeds the 64 KiB limit' USING ERRCODE='54000';
  END IF;
  RETURN v_result;
END $$;
RESET ROLE;

SET LOCAL ROLE fm_schema_owner;
REVOKE CREATE ON SCHEMA infra FROM fm_infra_recovery_owner;
RESET ROLE;

-- Forward-only: diagnosis remains read-only; output is capped at 10 cases and 20 history rows per case.
