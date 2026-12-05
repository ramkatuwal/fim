-- Up Migration
-- Close active D05 claims before retiring/replacing cable inventory identities.
SET LOCAL ROLE fm_d05_command_owner;

CREATE FUNCTION fiber._close_active_claims_for_strands(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_strand_ids uuid[],
  p_operation_id uuid,p_inventory_object_id uuid
) RETURNS uuid[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_claim_ids_after uuid[];
  v_endpoint_ids uuid[]:=ARRAY[]::uuid[]; v_endpoint_ids_after uuid[];
  v_closed_at timestamptz; v_claim fiber.connection_claim;
  v_endpoint uuid; v_port_id uuid; v_endpoint_version bigint;
BEGIN
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         ARRAY(SELECT DISTINCT endpoint_id FROM (
           SELECT ce.endpoint_id FROM fiber.connection_claim c2
           JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c2.tenant_id AND ce.claim_id=c2.id
           JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
          WHERE c2.tenant_id=p_tenant_id AND c2.status='ACTIVE' AND ce.valid_to IS NULL
            AND sr.strand_id=ANY(p_strand_ids)
         ) affected ORDER BY endpoint_id)
    INTO v_claim_ids,v_endpoint_ids
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND sr.strand_id=ANY(p_strand_ids);
  IF cardinality(v_claim_ids)=0 THEN RETURN v_claim_ids; END IF;

  PERFORM 1 FROM fiber.connection_endpoint e WHERE e.tenant_id=p_tenant_id
    AND e.id=ANY(v_endpoint_ids) ORDER BY e.id FOR UPDATE;
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,fiber.endpoint_revision_shard(endpoint_id),0
      FROM unnest(v_endpoint_ids) AS endpoints(endpoint_id)
    ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  PERFORM 1 FROM fiber.topology_revision_shard r WHERE r.tenant_id=p_tenant_id
    AND r.shard_id IN (SELECT DISTINCT fiber.endpoint_revision_shard(endpoint_id)
      FROM unnest(v_endpoint_ids) AS endpoints(endpoint_id))
    ORDER BY r.shard_id FOR UPDATE;
  PERFORM 1 FROM fiber.connection_claim c WHERE c.tenant_id=p_tenant_id
    AND c.id=ANY(v_claim_ids) ORDER BY c.id FOR UPDATE;

  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         ARRAY(SELECT DISTINCT endpoint_id FROM (
           SELECT ce.endpoint_id FROM fiber.connection_claim c2
           JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c2.tenant_id AND ce.claim_id=c2.id
           JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
          WHERE c2.tenant_id=p_tenant_id AND c2.status='ACTIVE' AND ce.valid_to IS NULL
            AND sr.strand_id=ANY(p_strand_ids)
         ) affected ORDER BY endpoint_id)
    INTO v_claim_ids_after,v_endpoint_ids_after
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND sr.strand_id=ANY(p_strand_ids);
  IF v_claim_ids IS DISTINCT FROM v_claim_ids_after OR
     v_endpoint_ids IS DISTINCT FROM v_endpoint_ids_after THEN
    RAISE EXCEPTION 'strand inventory affected claim set changed during lifecycle preflight'
      USING ERRCODE='PT412';
  END IF;

  v_closed_at:=clock_timestamp();
  SELECT greatest(v_closed_at,COALESCE(max(c.valid_from)+interval '1 microsecond',v_closed_at))
    INTO v_closed_at FROM fiber.connection_claim c
   WHERE c.tenant_id=p_tenant_id AND c.id=ANY(v_claim_ids);
  UPDATE fiber.connection_claim SET status='CLOSED',version=version+1,
      valid_to=v_closed_at,closed_at=v_closed_at
   WHERE tenant_id=p_tenant_id AND id=ANY(v_claim_ids) AND status='ACTIVE';
  UPDATE fiber.connection_claim_endpoint SET claim_valid_to=v_closed_at,valid_to=v_closed_at
   WHERE tenant_id=p_tenant_id AND claim_id=ANY(v_claim_ids) AND valid_to IS NULL;
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=ANY(v_endpoint_ids);
  PERFORM fiber.bump_topology_revisions(p_tenant_id,v_endpoint_ids);
  FOR v_claim IN SELECT c.* FROM fiber.connection_claim c WHERE c.tenant_id=p_tenant_id
      AND c.id=ANY(v_claim_ids) ORDER BY c.id
  LOOP
    PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_claim.id,v_claim.version,
      'fiber.claim.closed_for_inventory_lifecycle','connectivity.claim.changed.v1',
      ARRAY['status','validTo'],jsonb_build_object('claimId',v_claim.id,
        'inventoryObjectId',p_inventory_object_id,'operationId',p_operation_id,
        'closedAt',v_closed_at));
  END LOOP;
  FOR v_endpoint,v_port_id,v_endpoint_version IN
    SELECT DISTINCT pr.endpoint_id,pr.physical_port_id,e.row_version
      FROM fiber.endpoint_port_ref pr JOIN fiber.connection_endpoint e
        ON e.tenant_id=pr.tenant_id AND e.id=pr.endpoint_id
     WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id=ANY(v_endpoint_ids)
     ORDER BY pr.physical_port_id
  LOOP
    PERFORM fiber._enqueue_active_port_connection_event(p_tenant_id,p_principal_id,p_request_id,
      v_port_id,v_endpoint,v_endpoint_version,NULL,'CLOSED');
  END LOOP;
  RETURN v_claim_ids;
END $$;
REVOKE ALL ON FUNCTION fiber._close_active_claims_for_strands(uuid,uuid,text,uuid[],uuid,uuid)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber._close_active_claims_for_strands(uuid,uuid,text,uuid[],uuid,uuid)
  TO fm_d05_command_owner;

CREATE OR REPLACE FUNCTION fiber.retire_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_reason text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_row fiber.cable; v_replay uuid; v_replayed boolean:=false;
  v_operation_id uuid:=extensions.gen_random_uuid(); v_claim_ids uuid[]:=ARRAY[]::uuid[];
  v_strand_ids uuid[]:=ARRAY[]::uuid[];
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/retire';
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,200);
  IF v_replay IS NOT NULL THEN
    SELECT c.* INTO v_row FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=v_replay;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent cable missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
    SELECT c.* INTO v_row FROM fiber.cable c
     WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
    IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'cable is already retired' USING ERRCODE='23514'; END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
      RAISE EXCEPTION 'retirement reason is required' USING ERRCODE='22023';
    END IF;
    SELECT COALESCE(array_agg(s.id ORDER BY s.id),ARRAY[]::uuid[]) INTO v_strand_ids
      FROM fiber.strand s WHERE s.tenant_id=p_tenant_id AND s.cable_id=p_cable_id;
    v_claim_ids:=fiber._close_active_claims_for_strands(p_tenant_id,p_principal_id,p_request_id,
      v_strand_ids,v_operation_id,p_cable_id);
    UPDATE fiber.cable SET status='RETIRED',retired_at=pg_catalog.clock_timestamp(),
      retirement_reason=btrim(p_reason),row_version=row_version+1,
      updated_by_ref=p_principal_id,updated_at=pg_catalog.clock_timestamp()
     WHERE tenant_id=p_tenant_id AND id=p_cable_id RETURNING * INTO v_row;
    PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
      'fiber.cable.retired','plant.changed.v1',ARRAY['status','retiredAt','retirementReason','claims'],
      jsonb_build_object('cableId',v_row.id,'status',v_row.status,'reason',v_row.retirement_reason,
        'closedClaimIds',to_jsonb(v_claim_ids),'operationId',v_operation_id));
    PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,200,v_row.id);
  END IF;
  RETURN fiber._cable_json(p_tenant_id,v_row.id)||jsonb_build_object('replayed',v_replayed,
    'closedClaimIds',to_jsonb(v_claim_ids));
END $$;
ALTER FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)
  OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text)
  TO fm_d05_runtime;

CREATE OR REPLACE FUNCTION fiber.replace_strand(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_strand_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_tube_id uuid,p_strand_number text,p_color text,p_fiber_type text,
  p_provenance jsonb,p_reason text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_old fiber.strand; v_new fiber.strand; v_operation uuid:=extensions.gen_random_uuid();
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/strands/'||p_strand_id||'/replace';
  v_replay uuid; v_claim_ids uuid[]:=ARRAY[]::uuid[];
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    RETURN jsonb_build_object('strand',fiber.get_strand(p_tenant_id,p_principal_id,v_replay),
      'predecessorStrandId',p_strand_id,'closedClaimIds','[]'::jsonb,'replayed',true);
  END IF;
  SELECT s.* INTO v_old FROM fiber.strand s
   WHERE s.tenant_id=p_tenant_id AND s.id=p_strand_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_old.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_old.status<>'ACTIVE' OR EXISTS(SELECT 1 FROM fiber.strand_replacement r
    WHERE r.tenant_id=p_tenant_id AND r.predecessor_strand_id=p_strand_id) THEN
    RAISE EXCEPTION 'strand is already retired or replaced' USING ERRCODE='23514';
  END IF;
  PERFORM 1 FROM fiber.tube t JOIN fiber.cable c
    ON c.tenant_id=t.tenant_id AND c.id=t.cable_id
   WHERE t.tenant_id=p_tenant_id AND t.id=p_tube_id AND t.cable_id=v_old.cable_id
     AND c.status<>'RETIRED' FOR UPDATE OF c;
  IF NOT FOUND THEN RAISE EXCEPTION 'replacement tube is unavailable' USING ERRCODE='23503'; END IF;
  IF p_strand_number IS NULL OR length(btrim(p_strand_number)) NOT BETWEEN 1 AND 64 OR
     lower(btrim(p_strand_number)) !~ '^[a-z0-9][a-z0-9._-]{0,63}$' OR
     (p_color IS NOT NULL AND length(btrim(p_color))>32) OR
     p_fiber_type NOT IN ('SINGLE_MODE','MULTI_MODE','UNKNOWN') OR
     jsonb_typeof(COALESCE(p_provenance,'{}'::jsonb))<>'object' OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'strand replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_claim_ids:=fiber._close_active_claims_for_strands(p_tenant_id,p_principal_id,p_request_id,
    ARRAY[p_strand_id],v_operation,p_strand_id);
  INSERT INTO fiber.strand(tenant_id,cable_id,tube_id,strand_number,strand_number_key,color,fiber_type,provenance)
  VALUES(p_tenant_id,v_old.cable_id,p_tube_id,btrim(p_strand_number),lower(btrim(p_strand_number)),
    NULLIF(btrim(p_color),''),p_fiber_type,COALESCE(p_provenance,'{}'::jsonb)) RETURNING * INTO v_new;
  UPDATE fiber.strand SET status='RETIRED',row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=p_strand_id RETURNING * INTO v_old;
  INSERT INTO fiber.strand_replacement(tenant_id,predecessor_strand_id,successor_strand_id,
    reason,operation_id,actor_ref)
  VALUES(p_tenant_id,p_strand_id,v_new.id,btrim(p_reason),v_operation,p_principal_id);
  UPDATE fiber.cable SET row_version=row_version+1,updated_by_ref=p_principal_id,
    updated_at=pg_catalog.clock_timestamp() WHERE tenant_id=p_tenant_id AND id=v_old.cable_id;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_old.id,v_old.row_version,
    'fiber.strand.replaced','plant.changed.v1',ARRAY['status','successorStrandId','claims'],
    jsonb_build_object('strandId',p_strand_id,'successorStrandId',v_new.id,
      'closedClaimIds',to_jsonb(v_claim_ids),'operationId',v_operation));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,v_new.id);
  RETURN jsonb_build_object('strand',fiber.get_strand(p_tenant_id,p_principal_id,v_new.id),
    'predecessorStrandId',p_strand_id,'operationId',v_operation,
    'closedClaimIds',to_jsonb(v_claim_ids),'replayed',false);
END $$;
ALTER FUNCTION fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)
  OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)
  TO fm_d05_runtime;

CREATE OR REPLACE FUNCTION fiber.replace_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_successor jsonb,p_reason text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_old fiber.cable; v_new fiber.cable; v_new_id uuid; v_operation uuid:=extensions.gen_random_uuid();
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/replace';
  v_replay uuid; v_code text; v_name text; v_type text; v_inventory jsonb;
  v_route_json jsonb; v_place_id uuid; v_support_id uuid; v_specs jsonb; v_provenance jsonb;
  v_strand_ids uuid[]:=ARRAY[]::uuid[]; v_claim_ids uuid[]:=ARRAY[]::uuid[];
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_successor IS NULL OR jsonb_typeof(p_successor)<>'object' OR EXISTS(
      SELECT 1 FROM jsonb_object_keys(p_successor) k WHERE k NOT IN
        ('cableCode','name','cableType','route','placeId','supportAssetId','specifications','provenance','inventory')) OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'cable replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_replay),
      'closedClaimIds','[]'::jsonb,'replayed',true);
  END IF;
  SELECT c.* INTO v_old FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_old.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF EXISTS(SELECT 1 FROM fiber.cable_replacement r WHERE r.tenant_id=p_tenant_id
      AND r.predecessor_cable_id=p_cable_id) THEN
    RAISE EXCEPTION 'cable already has a successor' USING ERRCODE='23514';
  END IF;
  SELECT COALESCE(array_agg(s.id ORDER BY s.id),ARRAY[]::uuid[]) INTO v_strand_ids
    FROM fiber.strand s WHERE s.tenant_id=p_tenant_id AND s.cable_id=p_cable_id;
  v_claim_ids:=fiber._close_active_claims_for_strands(p_tenant_id,p_principal_id,p_request_id,
    v_strand_ids,v_operation,p_cable_id);
  v_code:=p_successor->>'cableCode'; v_name:=p_successor->>'name'; v_type:=p_successor->>'cableType';
  v_route_json:=p_successor->'route'; v_place_id:=NULLIF(p_successor->>'placeId','')::uuid;
  v_support_id:=NULLIF(p_successor->>'supportAssetId','')::uuid;
  v_specs:=COALESCE(p_successor->'specifications','{}'::jsonb);
  v_provenance:=COALESCE(p_successor->'provenance','{}'::jsonb);
  v_new:=fiber._insert_cable_row(p_tenant_id,p_principal_id,p_request_id,v_code,v_name,v_type,
    v_route_json,v_place_id,v_support_id,v_specs,v_provenance);
  v_new_id:=v_new.id;
  IF p_successor ? 'inventory' THEN
    v_inventory:=fiber._insert_cable_inventory_rows(p_tenant_id,v_new_id,p_successor->'inventory');
    UPDATE fiber.cable SET row_version=row_version+1,updated_by_ref=p_principal_id,
      updated_at=pg_catalog.clock_timestamp() WHERE tenant_id=p_tenant_id AND id=v_new_id RETURNING * INTO v_new;
  END IF;
  INSERT INTO fiber.cable_replacement(tenant_id,predecessor_cable_id,successor_cable_id,
    reason,operation_id,actor_ref) VALUES(p_tenant_id,p_cable_id,v_new_id,btrim(p_reason),v_operation,p_principal_id);
  v_old:=fiber._retire_replaced_cable(p_tenant_id,p_principal_id,p_cable_id,btrim(p_reason),v_operation,p_request_id);
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_cable_id,v_old.row_version,
    'fiber.cable.replaced','plant.changed.v1',ARRAY['status','successorCableId','claims'],
    jsonb_build_object('cableId',p_cable_id,'successorCableId',v_new_id,
      'closedClaimIds',to_jsonb(v_claim_ids),'operationId',v_operation));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,v_new_id);
  RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_new_id),
    'predecessorCableId',p_cable_id,'operationId',v_operation,
    'closedClaimIds',to_jsonb(v_claim_ids),
    'inventory',COALESCE(v_inventory->'tubes','[]'::jsonb),'replayed',false);
END $$;
ALTER FUNCTION fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)
  OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)
  TO fm_d05_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
