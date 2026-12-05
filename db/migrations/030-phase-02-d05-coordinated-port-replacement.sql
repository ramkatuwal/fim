-- Up Migration
-- Replace a connected D04 port only through the D05 lifecycle/history coordinator.
SET LOCAL ROLE fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.coordinated_port_replacement(
  uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,text,bytea,uuid,text,text,text,text,text,text,
  integer,integer,text,text
) TO fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d05_command_owner;
CREATE FUNCTION fiber.replace_port_with_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_port_id uuid,
  p_expected_version bigint,p_idempotency_key text,p_request_hash bytea,
  p_port_key text,p_label text,p_port_type text,p_connector text,p_direction text,
  p_fiber_mode text,p_wavelength_nm integer,p_reach_m integer,
  p_optical_provenance text,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/ports/'||p_port_id||'/replace';
  v_existing uuid; v_old_port jsonb; v_retirement jsonb; v_retired_version bigint;
  v_successor jsonb; v_successor_id uuid; v_clearance uuid; v_operation_id uuid;
  v_affected_hash bytea; v_d04_key text; v_d04_hash bytea;
  v_snapshot fiber.d04_reference_snapshot; v_snapshot_time timestamptz;
  v_snapshot_payload jsonb; v_snapshot_hash bytea; v_equipment jsonb; v_endpoint uuid;
  v_endpoint_version bigint; v_closed_claims jsonb; v_closed_groups jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.connect');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 8 AND 128 OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'coordinated port replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,p_request_hash,201);
  IF v_existing IS NOT NULL THEN
    v_successor:=physical.get_port(p_tenant_id,p_principal_id,v_existing);
    IF v_successor IS NULL THEN RAISE EXCEPTION 'replacement port is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN jsonb_build_object('predecessorPortId',p_port_id,'successor',v_successor,'replayed',true);
  END IF;

  v_old_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_old_port IS NULL OR (v_old_port->>'rowVersion')::bigint<>p_expected_version OR
     v_old_port->>'lifecycle'<>'ACTIVE' OR v_old_port->>'connectivityState'<>'REFERENCEABLE' THEN
    RAISE EXCEPTION 'physical port is unavailable for coordinated replacement' USING ERRCODE='40001';
  END IF;
  v_operation_id:=fiber._current_operation_id();
  v_d04_key:='p02-port-replace-d04-'||replace(v_operation_id::text,'-','');
  v_d04_hash:=extensions.digest(convert_to(jsonb_build_object(
    'portId',p_port_id,'expectedVersion',p_expected_version,'portKey',p_port_key,
    'label',p_label,'portType',p_port_type,'connector',p_connector,
    'direction',p_direction,'fiberMode',p_fiber_mode,'wavelengthNm',p_wavelength_nm,
    'reachM',p_reach_m,'opticalProvenance',p_optical_provenance,'reason',p_reason,
    'operationId',v_operation_id)::text,'UTF8'),'sha256');

  -- Reuse the port lifecycle coordinator as an internal sub-operation. It
  -- closes D05 claims/assignments and captures the retirement snapshot before
  -- D04 creates the successor identity. All writes remain in this transaction.
  v_retirement:=fiber.retire_port_with_connectivity(p_tenant_id,p_principal_id,p_request_id,
    p_port_id,p_expected_version,'p02-port-replace-retire-'||replace(v_operation_id::text,'-',''),
    extensions.digest(convert_to(jsonb_build_object('operationId',v_operation_id,
      'portId',p_port_id,'purpose','REPLACE')::text,'UTF8'),'sha256'));
  v_retired_version:=(v_retirement->'port'->>'rowVersion')::bigint;
  v_closed_claims:=COALESCE(v_retirement->'closedClaimIds','[]'::jsonb);
  v_closed_groups:=COALESCE(v_retirement->'closedSplitterGroupIds','[]'::jsonb);

  SELECT * INTO v_snapshot FROM fiber.d04_reference_snapshot s
   WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=p_port_id AND s.valid_to IS NULL
   ORDER BY s.valid_from DESC LIMIT 1 FOR UPDATE;
  IF NOT FOUND OR v_snapshot.d04_port_row_version<>v_retired_version OR
     v_snapshot.snapshot_hash IS DISTINCT FROM extensions.digest(
       convert_to(v_snapshot.snapshot_payload::text,'UTF8'),'sha256') THEN
    RAISE EXCEPTION 'post-retirement port snapshot is unavailable or corrupt' USING ERRCODE='23503';
  END IF;
  v_affected_hash:=extensions.digest(convert_to(jsonb_build_object(
    'tenantId',p_tenant_id,'targetKind','PORT','targetId',p_port_id,
    'expectedVersion',v_retired_version,'operation','REPLACE','operationId',v_operation_id,
    'closedClaimIds',v_closed_claims,'closedSplitterGroupIds',v_closed_groups,
    'successorPortKey',p_port_key)::text,'UTF8'),'sha256');
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'PORT',p_port_id,'REPLACE',v_retired_version,v_operation_id,v_affected_hash,
    clock_timestamp()+interval '30 seconds');
  v_successor:=physical.coordinated_port_replacement(p_tenant_id,p_principal_id,p_request_id,
    p_port_id,v_retired_version,v_clearance,v_operation_id,v_affected_hash,v_d04_key,v_d04_hash,
    (v_old_port->>'equipmentId')::uuid,p_port_key,p_label,p_port_type,p_connector,p_direction,
    p_fiber_mode,p_wavelength_nm,p_reach_m,p_optical_provenance,p_reason);
  v_successor_id:=(v_successor->>'portId')::uuid;
  IF v_successor_id IS NULL OR v_successor_id=p_port_id THEN
    RAISE EXCEPTION 'D04 replacement contract returned an invalid successor' USING ERRCODE='23514';
  END IF;

  -- Keep a distinct post-replacement owner-version snapshot on the stable
  -- predecessor port identity. The successor is not implicitly referenced.
  v_old_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,(v_old_port->>'equipmentId')::uuid);
  IF v_old_port IS NULL OR v_equipment IS NULL THEN
    RAISE EXCEPTION 'post-replacement D04 snapshot is unavailable' USING ERRCODE='23503';
  END IF;
  v_snapshot_time:=greatest(clock_timestamp(),v_snapshot.valid_from+interval '1 microsecond');
  UPDATE fiber.d04_reference_snapshot SET valid_to=v_snapshot_time
   WHERE tenant_id=p_tenant_id AND id=v_snapshot.id AND valid_to IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'post-retirement snapshot changed' USING ERRCODE='PT412'; END IF;
  v_snapshot_payload:=jsonb_build_object('port',v_old_port,'equipment',v_equipment);
  v_snapshot_hash:=extensions.digest(convert_to(v_snapshot_payload::text,'UTF8'),'sha256');
  INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
      d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
      captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
    VALUES(p_tenant_id,p_port_id,(v_old_port->>'rowVersion')::bigint,
      (v_equipment->>'equipmentId')::uuid,(v_equipment->>'rowVersion')::bigint,
      v_equipment->>'equipmentTypeKey',(v_equipment->>'equipmentTypeVersion')::bigint,
      v_snapshot_time,v_snapshot_time,v_snapshot_payload,v_snapshot_hash,v_operation_id);

  SELECT endpoint_id INTO v_endpoint FROM fiber.endpoint_port_ref
   WHERE tenant_id=p_tenant_id AND physical_port_id=p_port_id;
  IF v_endpoint IS NOT NULL THEN
    UPDATE fiber.connection_endpoint SET row_version=row_version+1
     WHERE tenant_id=p_tenant_id AND id=v_endpoint RETURNING row_version INTO v_endpoint_version;
    PERFORM fiber.bump_topology_revisions(p_tenant_id,ARRAY[v_endpoint]);
  ELSE
    v_endpoint_version:=(v_old_port->>'rowVersion')::bigint;
  END IF;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_port_id,
    v_endpoint_version,'fiber.port.replaced_with_connectivity','connectivity.claim.changed.v1',
    ARRAY['portReplacement','d04Snapshot'],jsonb_build_object('predecessorPortId',p_port_id,
      'successorPortId',v_successor_id,'closedClaimIds',v_closed_claims,
      'closedSplitterGroupIds',v_closed_groups,'d04SnapshotHash',encode(v_snapshot_hash,'hex')));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,201,v_successor_id);
  RETURN jsonb_build_object('predecessorPortId',p_port_id,'successor',v_successor,
    'closedClaimIds',v_closed_claims,'closedSplitterGroupIds',v_closed_groups,
    'replacedAt',v_snapshot_time,'replayed',false);
END
$$;

ALTER FUNCTION fiber.replace_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,
  text,text,text,text,text,text,integer,integer,text,text) OWNER TO fm_d05_command_owner;
SET LOCAL ROLE fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.replace_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,
  text,text,text,text,text,text,integer,integer,text,text) FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.replace_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,
  text,text,text,text,text,text,integer,integer,text,text) TO fm_d05_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
