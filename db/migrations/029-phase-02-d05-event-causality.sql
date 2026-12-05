-- Up Migration
-- Publish operation and aggregate identity consistently on every D05 envelope.
SET LOCAL ROLE fm_d05_command_owner;
CREATE FUNCTION fiber._current_operation_id() RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_operation_id uuid;
BEGIN
  v_operation_id:=NULLIF(current_setting('app.operation_id',true),'')::uuid;
  IF v_operation_id IS NULL THEN
    v_operation_id:=extensions.gen_random_uuid();
    PERFORM set_config('app.operation_id',v_operation_id::text,true);
  END IF;
  RETURN v_operation_id;
END
$$;

ALTER FUNCTION fiber._current_operation_id() OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber._current_operation_id() FROM PUBLIC;

CREATE OR REPLACE FUNCTION fiber._record_change(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_object_id uuid,
  p_version bigint,p_audit_event text,p_outbox_event text,p_changed_fields text[],p_payload jsonb
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_event_id uuid:=extensions.gen_random_uuid(); v_operation_id uuid:=fiber._current_operation_id();
        v_audit jsonb; v_outbox jsonb;
BEGIN
  v_audit:=jsonb_build_object('actorRef',p_principal_id,'changedFields',to_jsonb(p_changed_fields),
    'eventType',p_audit_event,'objectRef',p_object_id,'requestId',p_request_id,'schemaVersion',1);
  PERFORM audit.append_event('TENANT',p_tenant_id,p_audit_event,1,p_principal_id::text,
    p_object_id::text,p_request_id,convert_to(v_audit::text,'UTF8'));
  v_outbox:=jsonb_build_object('eventId',v_event_id,'eventType',p_outbox_event,
    'tenantId',p_tenant_id,'aggregateId',p_object_id,'aggregateVersion',p_version,
     'operationId',v_operation_id,'requestId',p_request_id,
     'correlationId',p_request_id,'causationId',v_operation_id,'actorRef',p_principal_id,
    'payload',p_payload||jsonb_build_object('auditEventType',p_audit_event,
      'changedFields',to_jsonb(p_changed_fields),'rowVersion',p_version),'schemaVersion',1);
  PERFORM infra.enqueue_outbox_event(v_event_id,'D05',p_object_id,p_version,
    p_outbox_event,1,'TENANT',p_tenant_id,convert_to(v_outbox::text,'UTF8'));
END
$$;

CREATE OR REPLACE FUNCTION fiber._enqueue_active_port_connection_event(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_port_id uuid,
  p_endpoint_id uuid,p_endpoint_version bigint,p_claim_id uuid,p_claim_status text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_event_id uuid:=extensions.gen_random_uuid(); v_operation_id uuid:=fiber._current_operation_id();
        v_payload jsonb; v_event_type text:='active_port.connection.changed.v1';
BEGIN
  IF p_port_id IS NULL OR p_endpoint_id IS NULL OR p_endpoint_version IS NULL OR
     p_endpoint_version<1 OR p_claim_status NOT IN ('ACTIVE','CLOSED','RETIRED') THEN
    RAISE EXCEPTION 'active port event is invalid' USING ERRCODE='22023';
  END IF;
  v_payload:=jsonb_build_object('tenantId',p_tenant_id,'portId',p_port_id,
    'endpointId',p_endpoint_id,'claimId',p_claim_id,'claimStatus',p_claim_status,
     'requestId',p_request_id,'correlationId',p_request_id,'causationId',v_operation_id,
    'changedAt',clock_timestamp());
  PERFORM infra.enqueue_outbox_event(v_event_id,'D05',p_port_id,p_endpoint_version,
    v_event_type,1,'TENANT',p_tenant_id,
    convert_to(jsonb_build_object('eventId',v_event_id,'eventType',v_event_type,
      'tenantId',p_tenant_id,'aggregateId',p_port_id,'aggregateVersion',p_endpoint_version,
       'operationId',v_operation_id,'requestId',p_request_id,'correlationId',p_request_id,
       'causationId',v_operation_id,'actorRef',p_principal_id,'payload',v_payload,
      'schemaVersion',1)::text,'UTF8'));
END
$$;

RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
