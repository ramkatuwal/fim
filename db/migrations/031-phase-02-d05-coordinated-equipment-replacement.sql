-- Up Migration
-- Coordinate referenced splitter equipment replacement with D05 history closure.
SET LOCAL ROLE fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.coordinated_equipment_replacement(
  uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text
) TO fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d05_command_owner;
CREATE FUNCTION fiber.replace_splitter_equipment_with_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_equipment_id uuid,
  p_expected_version bigint,p_idempotency_key text,p_request_hash bytea,
  p_successor_type text,p_successor_name text,p_manufacturer text,p_model text,
  p_serial_number text,p_asset_tag text,p_parent_equipment_id uuid,
  p_specifications jsonb,p_copy_ports boolean,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/splitter-equipment/'||p_equipment_id||'/replace';
  v_equipment jsonb; v_locked jsonb; v_ports jsonb; v_port jsonb;
  v_initial_group_ids uuid[]:=ARRAY[]::uuid[]; v_locked_group_ids uuid[]:=ARRAY[]::uuid[];
  v_port_ids uuid[]:=ARRAY[]::uuid[]; v_referenced_port_ids uuid[]:=ARRAY[]::uuid[];
  v_retired_port_ids uuid[]:=ARRAY[]::uuid[]; v_closed_claim_ids uuid[]:=ARRAY[]::uuid[];
  v_closed_group_ids uuid[]:=ARRAY[]::uuid[]; v_port_result jsonb; v_successor jsonb;
  v_successor_id uuid; v_existing uuid; v_status integer:=201;
  v_operation_id uuid:=extensions.gen_random_uuid(); v_equipment_version bigint;
  v_clearance uuid; v_affected_hash bytea; v_retire_hash bytea; v_inner_key text;
  v_remove_result jsonb; v_snapshot fiber.d04_reference_snapshot;
  v_snapshot_time timestamptz; v_snapshot_port_id uuid; v_port_snapshot jsonb;
  v_snapshot_payload jsonb; v_snapshot_hash bytea;
  v_preflight_claim_ids uuid[]:=ARRAY[]::uuid[]; v_after_claim_ids uuid[];
  v_preflight_assignment_ids uuid[]:=ARRAY[]::uuid[]; v_after_assignment_ids uuid[];
  v_preflight_endpoints uuid[]:=ARRAY[]::uuid[]; v_after_endpoints uuid[];
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.connect');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     p_expected_version IS NULL OR p_expected_version<1 OR p_successor_type<>'SPLITTER' OR
     p_successor_name IS NULL OR length(btrim(p_successor_name)) NOT BETWEEN 1 AND 200 OR
     p_copy_ports IS NULL OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'coordinated splitter equipment replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,p_request_hash,201);
  IF v_existing IS NOT NULL THEN
    v_successor:=physical.get_equipment(p_tenant_id,p_principal_id,v_existing);
    IF v_successor IS NULL THEN RAISE EXCEPTION 'replacement equipment is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN jsonb_build_object('predecessorEquipmentId',p_equipment_id,
      'successor',v_successor,'retiredPortIds','[]'::jsonb,
      'closedClaimIds','[]'::jsonb,'closedSplitterGroupIds','[]'::jsonb,'replayed',true);
  END IF;

  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
  IF v_equipment IS NULL OR v_equipment->>'equipmentTypeKey'<>'SPLITTER' THEN
    RAISE EXCEPTION 'referenced splitter equipment is unavailable' USING ERRCODE='P0002';
  END IF;
  IF (v_equipment->>'rowVersion')::bigint<>p_expected_version THEN
    RAISE EXCEPTION 'splitter equipment version is stale' USING ERRCODE='40001';
  END IF;
  IF v_equipment->>'lifecycle'<>'INSTALLED' THEN
    RAISE EXCEPTION 'splitter equipment must be installed before coordinated replacement'
      USING ERRCODE='23514';
  END IF;
  SELECT COALESCE(jsonb_agg(port ORDER BY port->>'portId'),'[]'::jsonb)
    INTO v_ports FROM physical.list_ports(p_tenant_id,p_principal_id,p_equipment_id) port;
  SELECT COALESCE(array_agg((item->>'portId')::uuid ORDER BY (item->>'portId')::uuid),ARRAY[]::uuid[])
    INTO v_port_ids FROM jsonb_array_elements(v_ports) item;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_initial_group_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=ANY(v_port_ids) AND a.valid_to IS NULL;

  -- L1: lock every affected splitter aggregate in canonical UUID order.
  PERFORM 1 FROM fiber.splitter_map_group g
   WHERE g.tenant_id=p_tenant_id AND g.id=ANY(v_initial_group_ids)
   ORDER BY g.id FOR UPDATE OF g;
  -- L2: D04 locks equipment and its complete port set before D05 endpoint locks.
  v_locked:=physical.lock_equipment_for_connectivity(p_tenant_id,p_principal_id,
    p_equipment_id,p_expected_version);
  IF v_locked->'ports' IS DISTINCT FROM v_ports THEN
    RAISE EXCEPTION 'splitter equipment port set changed during preflight' USING ERRCODE='PT412';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_locked_group_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=ANY(v_port_ids) AND a.valid_to IS NULL;
  IF v_initial_group_ids IS DISTINCT FROM v_locked_group_ids THEN
    RAISE EXCEPTION 'splitter equipment mapping set changed during preflight' USING ERRCODE='PT412';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT pr.physical_port_id ORDER BY pr.physical_port_id),ARRAY[]::uuid[])
    INTO v_referenced_port_ids FROM fiber.endpoint_port_ref pr
   WHERE pr.tenant_id=p_tenant_id AND pr.physical_port_id=ANY(v_port_ids);
  IF cardinality(v_referenced_port_ids)=0 AND cardinality(v_initial_group_ids)=0 THEN
    RAISE EXCEPTION 'splitter equipment has no D05 connectivity reference' USING ERRCODE='P0002';
  END IF;

  -- Expand and lock the complete connected impact set before any state changes.
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT ce.endpoint_id ORDER BY ce.endpoint_id),ARRAY[]::uuid[])
    INTO v_preflight_claim_ids,v_preflight_endpoints
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND pr.physical_port_id=ANY(v_referenced_port_ids);
  SELECT COALESCE(array_agg(DISTINCT a.id ORDER BY a.id),ARRAY[]::uuid[])
    INTO v_preflight_assignment_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_initial_group_ids) AND a.valid_to IS NULL;
  SELECT ARRAY(SELECT DISTINCT endpoint_id FROM (
      SELECT ce.endpoint_id FROM fiber.connection_claim_endpoint ce
       WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=ANY(v_preflight_claim_ids)
      UNION SELECT a.endpoint_id FROM fiber.splitter_port_assignment a
       WHERE a.tenant_id=p_tenant_id AND a.id=ANY(v_preflight_assignment_ids)
      UNION SELECT pr.endpoint_id FROM fiber.endpoint_port_ref pr
       WHERE pr.tenant_id=p_tenant_id AND pr.physical_port_id=ANY(v_referenced_port_ids)
    ) affected ORDER BY endpoint_id) INTO v_preflight_endpoints;
  PERFORM 1 FROM fiber.connection_endpoint e
    WHERE e.tenant_id=p_tenant_id AND e.id=ANY(v_preflight_endpoints) ORDER BY e.id FOR UPDATE;
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,shard_id,0 FROM (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
        FROM unnest(v_preflight_endpoints) x(id)
    ) affected ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  PERFORM 1 FROM fiber.topology_revision_shard r
   WHERE r.tenant_id=p_tenant_id AND r.shard_id IN (
     SELECT DISTINCT fiber.endpoint_revision_shard(id) FROM unnest(v_preflight_endpoints) x(id))
   ORDER BY r.shard_id FOR UPDATE;
  PERFORM 1 FROM fiber.connection_claim c JOIN unnest(v_preflight_claim_ids) x(id) ON x.id=c.id
   WHERE c.tenant_id=p_tenant_id ORDER BY c.id FOR UPDATE OF c;
  PERFORM 1 FROM fiber.splitter_port_assignment a
    JOIN unnest(v_preflight_assignment_ids) x(id) ON x.id=a.id
   WHERE a.tenant_id=p_tenant_id ORDER BY a.id FOR UPDATE OF a;
  PERFORM 1 FROM fiber.d04_reference_snapshot s
   WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=ANY(v_referenced_port_ids)
     AND s.valid_to IS NULL ORDER BY s.physical_port_id FOR UPDATE OF s;

  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[])
    INTO v_after_claim_ids FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND pr.physical_port_id=ANY(v_referenced_port_ids);
  SELECT COALESCE(array_agg(DISTINCT a.id ORDER BY a.id),ARRAY[]::uuid[])
    INTO v_after_assignment_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_initial_group_ids) AND a.valid_to IS NULL;
  SELECT ARRAY(SELECT DISTINCT endpoint_id FROM (
      SELECT ce.endpoint_id FROM fiber.connection_claim_endpoint ce
       WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=ANY(v_after_claim_ids)
      UNION SELECT a.endpoint_id FROM fiber.splitter_port_assignment a
       WHERE a.tenant_id=p_tenant_id AND a.id=ANY(v_after_assignment_ids)
      UNION SELECT pr.endpoint_id FROM fiber.endpoint_port_ref pr
       WHERE pr.tenant_id=p_tenant_id AND pr.physical_port_id=ANY(v_referenced_port_ids)
    ) affected ORDER BY endpoint_id) INTO v_after_endpoints;
  IF v_preflight_claim_ids IS DISTINCT FROM v_after_claim_ids OR
     v_preflight_assignment_ids IS DISTINCT FROM v_after_assignment_ids OR
     v_preflight_endpoints IS DISTINCT FROM v_after_endpoints THEN
    RAISE EXCEPTION 'splitter equipment affected set changed during replacement preflight' USING ERRCODE='PT412';
  END IF;

  -- Retire every referenced active port, which closes its local and shared D05 claims/mappings.
  FOR v_port IN
    SELECT item FROM jsonb_array_elements(v_ports) item
     WHERE (item->>'portId')::uuid=ANY(v_referenced_port_ids) AND item->>'lifecycle'='ACTIVE'
     ORDER BY (item->>'portId')::uuid
  LOOP
    v_inner_key:='fiber-eqreplace-'||replace(v_operation_id::text,'-','')||'-'||
      replace((v_port->>'portId')::text,'-','');
    v_port_result:=fiber.retire_port_with_connectivity(p_tenant_id,p_principal_id,p_request_id,
      (v_port->>'portId')::uuid,(v_port->>'rowVersion')::bigint,v_inner_key,
      extensions.digest(convert_to(jsonb_build_object('operationId',v_operation_id,
        'portId',v_port->>'portId','rowVersion',v_port->>'rowVersion','purpose','REPLACE')::text,'UTF8'),'sha256'));
    v_retired_port_ids:=array_append(v_retired_port_ids,(v_port->>'portId')::uuid);
    SELECT COALESCE(array_agg(DISTINCT x.id ORDER BY x.id),ARRAY[]::uuid[])
      INTO v_closed_claim_ids FROM unnest(v_closed_claim_ids||
        ARRAY(SELECT jsonb_array_elements_text(v_port_result->'closedClaimIds')::uuid)) x(id);
    SELECT COALESCE(array_agg(DISTINCT x.id ORDER BY x.id),ARRAY[]::uuid[])
      INTO v_closed_group_ids FROM unnest(v_closed_group_ids||
        ARRAY(SELECT jsonb_array_elements_text(v_port_result->'closedSplitterGroupIds')::uuid)) x(id);
  END LOOP;

  v_equipment_version:=(v_equipment->>'rowVersion')::bigint;
  v_affected_hash:=extensions.digest(convert_to(jsonb_build_object('targetKind','EQUIPMENT',
    'targetId',p_equipment_id,'equipmentVersion',v_equipment_version,
    'retiredPortIds',to_jsonb(v_retired_port_ids),'closedClaimIds',to_jsonb(v_closed_claim_ids),
    'closedSplitterGroupIds',to_jsonb(v_closed_group_ids),'operation','REMOVE')::text,'UTF8'),'sha256');
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'EQUIPMENT',p_equipment_id,'REMOVE',v_equipment_version,v_operation_id,v_affected_hash,
    clock_timestamp()+interval '30 seconds');
  v_inner_key:='fiber-eqreplace-remove-'||replace(v_operation_id::text,'-','');
  v_remove_result:=physical.coordinated_equipment_installation(p_tenant_id,p_principal_id,
    p_request_id,p_equipment_id,v_equipment_version,v_clearance,'REMOVE',v_operation_id,
    v_affected_hash,v_inner_key,extensions.digest(convert_to(jsonb_build_object(
      'reason',btrim(p_reason),'operationId',v_operation_id)::text,'UTF8'),'sha256'),
    NULL,NULL,'D05 coordinated splitter replacement');
  v_equipment_version:=(v_remove_result->>'rowVersion')::bigint;
  v_affected_hash:=extensions.digest(convert_to(jsonb_build_object('targetKind','EQUIPMENT',
    'targetId',p_equipment_id,'equipmentVersion',v_equipment_version,
    'operation','REPLACE','operationId',v_operation_id,'retiredPortIds',to_jsonb(v_retired_port_ids),
    'successorType',p_successor_type,'copyPorts',p_copy_ports)::text,'UTF8'),'sha256');
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'EQUIPMENT',p_equipment_id,'REPLACE',v_equipment_version,v_operation_id,v_affected_hash,
    clock_timestamp()+interval '30 seconds');
  v_inner_key:='fiber-eqreplace-d04-'||replace(v_operation_id::text,'-','');
  v_successor:=physical.coordinated_equipment_replacement(p_tenant_id,p_principal_id,p_request_id,
    p_equipment_id,v_equipment_version,v_clearance,v_operation_id,v_affected_hash,v_inner_key,
    p_request_hash,p_successor_type,p_successor_name,p_manufacturer,p_model,p_serial_number,
    p_asset_tag,p_parent_equipment_id,p_specifications,p_copy_ports,btrim(p_reason));
  v_successor_id:=(v_successor->>'equipmentId')::uuid;
  IF v_successor_id IS NULL OR v_successor_id=p_equipment_id THEN
    RAISE EXCEPTION 'D04 equipment replacement returned an invalid successor' USING ERRCODE='23514';
  END IF;

  SELECT COALESCE(max(s.valid_from),'-infinity'::timestamptz)
    INTO v_snapshot_time FROM fiber.d04_reference_snapshot s
   WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=ANY(v_referenced_port_ids) AND s.valid_to IS NULL;
  v_snapshot_time:=greatest(clock_timestamp(),v_snapshot_time+interval '1 microsecond');
  FOR v_snapshot IN SELECT s.* FROM fiber.d04_reference_snapshot s
     WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=ANY(v_referenced_port_ids)
       AND s.valid_to IS NULL ORDER BY s.physical_port_id FOR UPDATE
  LOOP
    IF v_snapshot.snapshot_hash IS DISTINCT FROM extensions.digest(
        convert_to(v_snapshot.snapshot_payload::text,'UTF8'),'sha256') THEN
      RAISE EXCEPTION 'equipment replacement historical snapshot is corrupt' USING ERRCODE='23514';
    END IF;
  END LOOP;
  UPDATE fiber.d04_reference_snapshot SET valid_to=v_snapshot_time
   WHERE tenant_id=p_tenant_id AND physical_port_id=ANY(v_referenced_port_ids) AND valid_to IS NULL;
  FOR v_snapshot_port_id IN SELECT x.id FROM unnest(v_referenced_port_ids) x(id) ORDER BY x.id
  LOOP
    v_port_snapshot:=physical.get_port(p_tenant_id,p_principal_id,v_snapshot_port_id);
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
    IF v_port_snapshot IS NULL OR v_equipment IS NULL THEN
      RAISE EXCEPTION 'post-replacement D04 snapshot is unavailable' USING ERRCODE='23503';
    END IF;
    v_snapshot_payload:=jsonb_build_object('port',v_port_snapshot,'equipment',v_equipment);
    v_snapshot_hash:=extensions.digest(convert_to(v_snapshot_payload::text,'UTF8'),'sha256');
    INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
        d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
        captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
      VALUES(p_tenant_id,v_snapshot_port_id,(v_port_snapshot->>'rowVersion')::bigint,
        p_equipment_id,(v_equipment->>'rowVersion')::bigint,v_equipment->>'equipmentTypeKey',
        (v_equipment->>'equipmentTypeVersion')::bigint,v_snapshot_time,v_snapshot_time,
        v_snapshot_payload,v_snapshot_hash,v_operation_id);
  END LOOP;
  PERFORM 1 FROM fiber.connection_endpoint e JOIN unnest(v_preflight_endpoints) x(id) ON x.id=e.id
   WHERE e.tenant_id=p_tenant_id ORDER BY e.id FOR UPDATE OF e;
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=ANY(v_preflight_endpoints);
  PERFORM fiber.bump_topology_revisions(p_tenant_id,v_preflight_endpoints);
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_equipment_id,
    (v_equipment->>'rowVersion')::bigint,'fiber.splitter_equipment.replaced',
    'plant.changed.v1',ARRAY['equipmentReplacement','ports','claims','splitterAssignments'],
    jsonb_build_object('predecessorEquipmentId',p_equipment_id,'successorEquipmentId',v_successor_id,
      'retiredPortIds',to_jsonb(v_retired_port_ids),'closedClaimIds',to_jsonb(v_closed_claim_ids),
      'closedSplitterGroupIds',to_jsonb(v_closed_group_ids)));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,201,v_successor_id);
  RETURN jsonb_build_object('predecessorEquipmentId',p_equipment_id,'successor',v_successor,
    'retiredPortIds',to_jsonb(v_retired_port_ids),'closedClaimIds',to_jsonb(v_closed_claim_ids),
    'closedSplitterGroupIds',to_jsonb(v_closed_group_ids),'replacedAt',v_snapshot_time,'replayed',false);
END
$$;

ALTER FUNCTION fiber.replace_splitter_equipment_with_connectivity(
  uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text
) OWNER TO fm_d05_command_owner;
SET LOCAL ROLE fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.replace_splitter_equipment_with_connectivity(
  uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text
) FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.replace_splitter_equipment_with_connectivity(
  uuid,uuid,text,uuid,bigint,text,bytea,text,text,text,text,text,text,uuid,jsonb,boolean,text
) TO fm_d05_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
