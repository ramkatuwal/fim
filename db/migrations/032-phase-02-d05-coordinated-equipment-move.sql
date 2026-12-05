-- Up Migration
-- Coordinate an installed, referenced splitter move through D05. Claims are
-- ended; splitter mapping history remains attached to stable port IDs and its
-- equipment owner-version is rebased. Physical port lifecycle is unchanged.
SET LOCAL ROLE fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.coordinated_equipment_installation(
  uuid,uuid,text,uuid,bigint,uuid,text,uuid,bytea,text,bytea,uuid,timestamptz,text
) TO fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d05_command_owner;
CREATE FUNCTION fiber.move_splitter_equipment_with_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_equipment_id uuid,
  p_expected_version bigint,p_idempotency_key text,p_request_hash bytea,
  p_location_id uuid,p_installed_at timestamptz,p_reason text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/splitter-equipment/'||p_equipment_id||'/move';
  v_equipment jsonb; v_locked jsonb; v_ports jsonb; v_existing uuid;
  v_port_ids uuid[]:=ARRAY[]::uuid[]; v_port_ids_locked uuid[];
  v_groups uuid[]:=ARRAY[]::uuid[]; v_groups_locked uuid[];
  v_ports_ref uuid[]:=ARRAY[]::uuid[];
  v_claims uuid[]:=ARRAY[]::uuid[]; v_claims_after uuid[];
  v_assignments uuid[]:=ARRAY[]::uuid[]; v_assignments_after uuid[];
  v_endpoints uuid[]:=ARRAY[]::uuid[]; v_endpoints_after uuid[];
  v_operation_id uuid:=extensions.gen_random_uuid(); v_clearance uuid;
  v_hash bytea; v_result jsonb; v_closed_at timestamptz; v_snapshot_time timestamptz;
  v_snapshot fiber.d04_reference_snapshot; v_port jsonb; v_payload jsonb;
  v_old_version bigint; v_endpoint uuid; v_port_id uuid; v_endpoint_version bigint;
  v_group record;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.connect');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     p_expected_version IS NULL OR p_expected_version<1 OR p_location_id IS NULL OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'coordinated splitter move request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,p_request_hash,200);
  IF v_existing IS NOT NULL THEN
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,v_existing);
    IF v_equipment IS NULL THEN RAISE EXCEPTION 'splitter equipment is unavailable' USING ERRCODE='P0002'; END IF;
    SELECT COALESCE(array_agg(g.id ORDER BY g.id),ARRAY[]::uuid[]) INTO v_groups
      FROM fiber.splitter_map_group g WHERE g.tenant_id=p_tenant_id
       AND g.splitter_equipment_id=p_equipment_id AND g.current_version_id IS NOT NULL;
    RETURN jsonb_build_object('equipment',v_equipment,'closedClaimIds','[]'::jsonb,
      'closedSplitterGroupIds','[]'::jsonb,'retainedSplitterGroupIds',to_jsonb(v_groups),
      'replayed',true);
  END IF;
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
  IF v_equipment IS NULL OR v_equipment->>'equipmentTypeKey'<>'SPLITTER' OR
     v_equipment->>'lifecycle'<>'INSTALLED' THEN
    RAISE EXCEPTION 'installed splitter equipment is unavailable' USING ERRCODE='P0002';
  END IF;
  IF (v_equipment->>'rowVersion')::bigint<>p_expected_version THEN
    RAISE EXCEPTION 'splitter equipment version is stale' USING ERRCODE='40001';
  END IF;
  SELECT COALESCE(jsonb_agg(port ORDER BY port->>'portId'),'[]'::jsonb)
    INTO v_ports FROM physical.list_ports(p_tenant_id,p_principal_id,p_equipment_id) port;
  SELECT COALESCE(array_agg((x->>'portId')::uuid ORDER BY (x->>'portId')::uuid),ARRAY[]::uuid[])
    INTO v_port_ids FROM jsonb_array_elements(v_ports) x;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_groups FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=ANY(v_port_ids) AND a.valid_to IS NULL;
  PERFORM 1 FROM fiber.splitter_map_group g WHERE g.tenant_id=p_tenant_id AND g.id=ANY(v_groups)
    ORDER BY g.id FOR UPDATE OF g;
  v_locked:=physical.lock_equipment_for_connectivity(p_tenant_id,p_principal_id,
    p_equipment_id,p_expected_version);
  IF v_locked->'ports' IS DISTINCT FROM v_ports THEN
    RAISE EXCEPTION 'splitter equipment port set changed during move preflight' USING ERRCODE='PT412';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_groups_locked FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=ANY(v_port_ids) AND a.valid_to IS NULL;
  IF v_groups IS DISTINCT FROM v_groups_locked THEN
    RAISE EXCEPTION 'splitter mapping set changed during move preflight' USING ERRCODE='PT412';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT pr.physical_port_id ORDER BY pr.physical_port_id),ARRAY[]::uuid[])
    INTO v_ports_ref FROM fiber.endpoint_port_ref pr
   WHERE pr.tenant_id=p_tenant_id AND pr.physical_port_id=ANY(v_port_ids);
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[])
    INTO v_claims FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND pr.physical_port_id=ANY(v_ports_ref);
  SELECT COALESCE(array_agg(DISTINCT a.id ORDER BY a.id),ARRAY[]::uuid[])
    INTO v_assignments FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_groups) AND a.valid_to IS NULL;
  SELECT ARRAY(SELECT DISTINCT endpoint_id FROM (
      SELECT ce.endpoint_id FROM fiber.connection_claim_endpoint ce
       WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=ANY(v_claims)
      UNION SELECT a.endpoint_id FROM fiber.splitter_port_assignment a
       WHERE a.tenant_id=p_tenant_id AND a.id=ANY(v_assignments)
      UNION SELECT pr.endpoint_id FROM fiber.endpoint_port_ref pr
       WHERE pr.tenant_id=p_tenant_id AND pr.physical_port_id=ANY(v_ports_ref)
    ) x ORDER BY endpoint_id) INTO v_endpoints;
  PERFORM 1 FROM fiber.connection_endpoint e WHERE e.tenant_id=p_tenant_id AND e.id=ANY(v_endpoints)
    ORDER BY e.id FOR UPDATE;
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,fiber.endpoint_revision_shard(endpoint_id),0
      FROM unnest(v_endpoints) AS endpoints(endpoint_id)
    ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  PERFORM 1 FROM fiber.topology_revision_shard r WHERE r.tenant_id=p_tenant_id AND r.shard_id IN
    (SELECT DISTINCT fiber.endpoint_revision_shard(endpoint_id)
       FROM unnest(v_endpoints) AS endpoints(endpoint_id))
    ORDER BY r.shard_id FOR UPDATE;
  PERFORM 1 FROM fiber.connection_claim c WHERE c.tenant_id=p_tenant_id AND c.id=ANY(v_claims)
    ORDER BY c.id FOR UPDATE;
  PERFORM 1 FROM fiber.splitter_port_assignment a WHERE a.tenant_id=p_tenant_id AND a.id=ANY(v_assignments)
    ORDER BY a.id FOR UPDATE;
  PERFORM 1 FROM fiber.d04_reference_snapshot s WHERE s.tenant_id=p_tenant_id
    AND s.physical_port_id=ANY(v_ports_ref) AND s.valid_to IS NULL ORDER BY s.physical_port_id FOR UPDATE;
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[])
    INTO v_claims_after FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND pr.physical_port_id=ANY(v_ports_ref);
  SELECT COALESCE(array_agg(DISTINCT a.id ORDER BY a.id),ARRAY[]::uuid[])
    INTO v_assignments_after FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_groups) AND a.valid_to IS NULL;
  IF v_claims IS DISTINCT FROM v_claims_after OR v_assignments IS DISTINCT FROM v_assignments_after THEN
    RAISE EXCEPTION 'splitter equipment affected set changed during move' USING ERRCODE='PT412';
  END IF;
  v_hash:=extensions.digest(convert_to(jsonb_build_object('tenantId',p_tenant_id,
    'targetId',p_equipment_id,'equipmentVersion',p_expected_version,'operation','MOVE',
    'portIds',to_jsonb(v_ports_ref),'claimIds',to_jsonb(v_claims),
    'assignmentIds',to_jsonb(v_assignments),'groupIds',to_jsonb(v_groups),
    'endpointIds',to_jsonb(v_endpoints))::text,'UTF8'),'sha256');
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'EQUIPMENT',p_equipment_id,'MOVE',p_expected_version,v_operation_id,v_hash,
    clock_timestamp()+interval '30 seconds');
  v_closed_at:=clock_timestamp();
  SELECT greatest(v_closed_at,COALESCE(max(c.valid_from)+interval '1 microsecond',v_closed_at))
    INTO v_closed_at FROM fiber.connection_claim c WHERE c.tenant_id=p_tenant_id AND c.id=ANY(v_claims);
  UPDATE fiber.connection_claim SET status='CLOSED',version=version+1,valid_to=v_closed_at,closed_at=v_closed_at
    WHERE tenant_id=p_tenant_id AND id=ANY(v_claims) AND status='ACTIVE';
  UPDATE fiber.connection_claim_endpoint SET claim_valid_to=v_closed_at,valid_to=v_closed_at
    WHERE tenant_id=p_tenant_id AND claim_id=ANY(v_claims) AND valid_to IS NULL;
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
    WHERE tenant_id=p_tenant_id AND id=ANY(v_endpoints);
  PERFORM fiber.bump_topology_revisions(p_tenant_id,v_endpoints);
  FOR v_endpoint,v_port_id,v_endpoint_version IN
    SELECT DISTINCT pr.endpoint_id,pr.physical_port_id,e.row_version
      FROM fiber.endpoint_port_ref pr JOIN fiber.connection_endpoint e
        ON e.tenant_id=pr.tenant_id AND e.id=pr.endpoint_id
     WHERE pr.tenant_id=p_tenant_id AND
       (pr.physical_port_id=ANY(v_ports_ref) OR pr.endpoint_id=ANY(v_endpoints))
     ORDER BY pr.physical_port_id
  LOOP
    PERFORM fiber._enqueue_active_port_connection_event(p_tenant_id,p_principal_id,p_request_id,
      v_port_id,v_endpoint,v_endpoint_version,NULL,'CLOSED');
  END LOOP;
  v_result:=physical.coordinated_equipment_installation(p_tenant_id,p_principal_id,p_request_id,
    p_equipment_id,p_expected_version,v_clearance,'MOVE',v_operation_id,v_hash,
    'fiber-move-'||replace(v_operation_id::text,'-',''),
    extensions.digest(convert_to(jsonb_build_object('operationId',v_operation_id,'reason',btrim(p_reason))::text,'UTF8'),'sha256'),
    p_location_id,p_installed_at,btrim(p_reason));
  -- The splitter mapping remains attached to stable D04 port identities across
  -- relocation. Rebase its equipment owner-version after D04 commits the move.
  UPDATE fiber.splitter_map_group SET
    splitter_equipment_row_version=(v_result->>'rowVersion')::bigint,
    row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=ANY(v_groups);
  FOR v_group IN SELECT g.id,g.row_version FROM fiber.splitter_map_group g
    WHERE g.tenant_id=p_tenant_id AND g.id=ANY(v_groups) ORDER BY g.id
  LOOP
    PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_group.id,
      v_group.row_version,'fiber.splitter_mapping.equipment_moved','splitter.mapping.changed.v1',
      ARRAY['splitterEquipmentVersion'],jsonb_build_object('groupId',v_group.id,
        'equipmentId',p_equipment_id,'equipmentRowVersion',(v_result->>'rowVersion')::bigint,
        'operationId',v_operation_id));
  END LOOP;
  SELECT greatest(clock_timestamp(),COALESCE(max(s.valid_from)+interval '1 microsecond',clock_timestamp()))
    INTO v_snapshot_time FROM fiber.d04_reference_snapshot s
   WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=ANY(v_ports_ref) AND s.valid_to IS NULL;
  FOR v_snapshot IN SELECT s.* FROM fiber.d04_reference_snapshot s WHERE s.tenant_id=p_tenant_id
    AND s.physical_port_id=ANY(v_ports_ref) AND s.valid_to IS NULL ORDER BY s.physical_port_id FOR UPDATE
  LOOP
    IF v_snapshot.snapshot_hash IS DISTINCT FROM extensions.digest(convert_to(v_snapshot.snapshot_payload::text,'UTF8'),'sha256') THEN
      RAISE EXCEPTION 'splitter move snapshot is corrupt' USING ERRCODE='23514';
    END IF;
  END LOOP;
  UPDATE fiber.d04_reference_snapshot SET valid_to=v_snapshot_time WHERE tenant_id=p_tenant_id
    AND physical_port_id=ANY(v_ports_ref) AND valid_to IS NULL;
  FOR v_port_id IN SELECT port_id FROM unnest(v_ports_ref) AS ports(port_id) ORDER BY port_id LOOP
    v_port:=physical.get_port(p_tenant_id,p_principal_id,v_port_id);
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
    IF v_port IS NULL OR v_equipment IS NULL THEN RAISE EXCEPTION 'post-move D04 snapshot unavailable' USING ERRCODE='23503'; END IF;
    v_payload:=jsonb_build_object('port',v_port,'equipment',v_equipment);
    INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
      d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
      captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
    VALUES(p_tenant_id,v_port_id,(v_port->>'rowVersion')::bigint,p_equipment_id,
      (v_equipment->>'rowVersion')::bigint,v_equipment->>'equipmentTypeKey',
      (v_equipment->>'equipmentTypeVersion')::bigint,v_snapshot_time,v_snapshot_time,v_payload,
      extensions.digest(convert_to(v_payload::text,'UTF8'),'sha256'),v_operation_id);
  END LOOP;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_equipment_id,
    (v_result->>'rowVersion')::bigint,'fiber.splitter_equipment.moved','plant.changed.v1',
    ARRAY['equipmentLocation','claims','splitterEquipmentVersion','snapshots'],
    jsonb_build_object('equipmentId',p_equipment_id,'closedClaimIds',to_jsonb(v_claims),
      'retainedSplitterGroupIds',to_jsonb(v_groups),'movedAt',v_snapshot_time));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_idempotency_key,200,p_equipment_id);
  RETURN jsonb_build_object('equipment',v_result,'closedClaimIds',to_jsonb(v_claims),
    'closedSplitterGroupIds','[]'::jsonb,'retainedSplitterGroupIds',to_jsonb(v_groups),
    'movedAt',v_snapshot_time,'replayed',false);
END $$;
ALTER FUNCTION fiber.move_splitter_equipment_with_connectivity(
  uuid,uuid,text,uuid,bigint,text,bytea,uuid,timestamptz,text
) OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.move_splitter_equipment_with_connectivity(
  uuid,uuid,text,uuid,bigint,text,bytea,uuid,timestamptz,text
) FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.move_splitter_equipment_with_connectivity(
  uuid,uuid,text,uuid,bigint,text,bytea,uuid,timestamptz,text
) TO fm_d05_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
