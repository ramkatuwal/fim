-- Up Migration
-- M2 typed D03/D04 owner commands. Runtime roles receive EXECUTE only on the
-- public contracts; table access and mutation remain behind non-login owners.
GRANT CREATE ON SCHEMA geospatial TO fm_d03_command_owner;
GRANT CREATE ON SCHEMA physical TO fm_d04_command_owner;

CREATE FUNCTION geospatial._record_change(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_request_id text,
  p_object_id uuid,
  p_version bigint,
  p_event_type text,
  p_changed_fields text[],
  p_payload jsonb
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_event_id uuid := extensions.gen_random_uuid();
  v_audit jsonb;
  v_outbox jsonb;
BEGIN
  v_audit := jsonb_build_object(
    'actorRef', p_principal_id, 'changedFields', to_jsonb(p_changed_fields),
    'eventType', p_event_type, 'objectRef', p_object_id,
    'requestId', p_request_id, 'schemaVersion', 1
  );
  PERFORM audit.append_event('TENANT', p_tenant_id, p_event_type, 1,
    p_principal_id::text, p_object_id::text, p_request_id,
    convert_to(v_audit::text, 'UTF8'));
  v_outbox := jsonb_build_object(
    'eventId', v_event_id, 'eventType', p_event_type,
    'payload', p_payload || jsonb_build_object('changedFields', to_jsonb(p_changed_fields),
      'rowVersion', p_version), 'schemaVersion', 1
  );
  PERFORM infra.enqueue_outbox_event(v_event_id, 'D03', p_object_id, p_version,
    p_event_type, 1, 'TENANT', p_tenant_id,
    convert_to(v_outbox::text, 'UTF8'));
END
$$;
ALTER FUNCTION geospatial._record_change(uuid, uuid, text, uuid, bigint, text, text[], jsonb)
  OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial._reserve_command(
  p_tenant_id uuid,p_principal_id uuid,p_route text,p_key text,p_hash bytea,p_status integer
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_resource_id uuid;
BEGIN
  IF infra.reserve_idempotency('TENANT',p_tenant_id,p_principal_id,p_route,p_key,p_hash,now()+interval '24 hours') THEN
    RETURN NULL;
  END IF;
  SELECT resource_ref INTO v_resource_id FROM infra.read_idempotency(
    'TENANT',p_tenant_id,p_principal_id,p_route,p_key)
   WHERE request_hash=p_hash AND response_status=p_status;
  IF v_resource_id IS NULL THEN RAISE EXCEPTION 'idempotency conflict' USING ERRCODE='23505'; END IF;
  RETURN v_resource_id;
END
$$;
ALTER FUNCTION geospatial._reserve_command(uuid,uuid,text,text,bytea,integer) OWNER TO fm_d03_command_owner;

CREATE FUNCTION physical._record_change(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_request_id text,
  p_object_id uuid,
  p_version bigint,
  p_event_type text,
  p_changed_fields text[],
  p_payload jsonb
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_event_id uuid := extensions.gen_random_uuid();
  v_audit jsonb;
  v_outbox jsonb;
BEGIN
  v_audit := jsonb_build_object(
    'actorRef', p_principal_id, 'changedFields', to_jsonb(p_changed_fields),
    'eventType', p_event_type, 'objectRef', p_object_id,
    'requestId', p_request_id, 'schemaVersion', 1
  );
  PERFORM audit.append_event('TENANT', p_tenant_id, p_event_type, 1,
    p_principal_id::text, p_object_id::text, p_request_id,
    convert_to(v_audit::text, 'UTF8'));
  v_outbox := jsonb_build_object(
    'eventId', v_event_id, 'eventType', p_event_type,
    'payload', p_payload || jsonb_build_object('changedFields', to_jsonb(p_changed_fields),
      'rowVersion', p_version), 'schemaVersion', 1
  );
  PERFORM infra.enqueue_outbox_event(v_event_id, 'D04', p_object_id, p_version,
    p_event_type, 1, 'TENANT', p_tenant_id,
    convert_to(v_outbox::text, 'UTF8'));
END
$$;
ALTER FUNCTION physical._record_change(uuid, uuid, text, uuid, bigint, text, text[], jsonb)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical._reserve_command(
  p_tenant_id uuid,p_principal_id uuid,p_route text,p_key text,p_hash bytea,p_status integer
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_resource_id uuid;
BEGIN
  IF infra.reserve_idempotency('TENANT',p_tenant_id,p_principal_id,p_route,p_key,p_hash,now()+interval '24 hours') THEN
    RETURN NULL;
  END IF;
  SELECT resource_ref INTO v_resource_id FROM infra.read_idempotency(
    'TENANT',p_tenant_id,p_principal_id,p_route,p_key)
   WHERE request_hash=p_hash AND response_status=p_status;
  IF v_resource_id IS NULL THEN RAISE EXCEPTION 'idempotency conflict' USING ERRCODE='23505'; END IF;
  RETURN v_resource_id;
END
$$;
ALTER FUNCTION physical._reserve_command(uuid,uuid,text,text,bytea,integer) OWNER TO fm_d04_command_owner;

CREATE FUNCTION geospatial._place_json(p geospatial.place)
RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object(
    'placeId', (p).id, 'tenantId', (p).tenant_id, 'parentPlaceId', (p).parent_place_id,
    'code', (p).code, 'name', (p).name, 'kind', (p).kind,
    'address', CASE WHEN (p).address_line1 IS NULL AND (p).address_line2 IS NULL
      AND (p).locality IS NULL AND (p).region IS NULL AND (p).postal_code IS NULL
      AND (p).country_code IS NULL THEN NULL ELSE jsonb_strip_nulls(jsonb_build_object(
        'line1', (p).address_line1, 'line2', (p).address_line2, 'locality', (p).locality,
        'region', (p).region, 'postalCode', (p).postal_code, 'countryCode', (p).country_code
      )) END,
    'centroid', CASE WHEN (p).centroid IS NULL THEN NULL ELSE jsonb_build_object(
      'latitude', public.ST_Y((p).centroid::public.geometry),
      'longitude', public.ST_X((p).centroid::public.geometry)) END,
    'boundary', CASE WHEN (p).boundary IS NULL THEN NULL
      ELSE public.ST_AsGeoJSON((p).boundary::public.geometry)::jsonb END,
    'source', (p).source, 'status', (p).status, 'rowVersion', (p).row_version,
    'createdAt', (p).created_at, 'updatedAt', (p).updated_at
  ))
$$;
ALTER FUNCTION geospatial._place_json(geospatial.place) OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial.place_is_active(p_tenant_id uuid, p_place_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
  SELECT EXISTS (SELECT 1 FROM geospatial.place p
    WHERE p.tenant_id = p_tenant_id AND p.id = p_place_id AND p.status = 'ACTIVE')
$$;
ALTER FUNCTION geospatial.place_is_active(uuid, uuid) OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial.list_places(
  p_tenant_id uuid, p_principal_id uuid, p_query text, p_kind text,
  p_parent_id uuid, p_status text, p_west double precision, p_south double precision,
  p_east double precision, p_north double precision, p_limit integer, p_after uuid
) RETURNS TABLE(resource jsonb, last_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM geospatial._assert_authorized(p_tenant_id, p_principal_id, 'place.read');
  IF p_limit < 1 OR p_limit > 100 THEN RAISE EXCEPTION 'invalid page limit' USING ERRCODE = '22023'; END IF;
  RETURN QUERY
  SELECT geospatial._place_json(p), p.id
    FROM geospatial.place p
   WHERE p.tenant_id = p_tenant_id
     AND (p_query IS NULL OR p.name ILIKE '%' || p_query || '%' OR p.code ILIKE '%' || p_query || '%')
     AND (p_kind IS NULL OR p.kind = p_kind)
     AND (p_parent_id IS NULL OR p.parent_place_id = p_parent_id)
     AND (p_status IS NULL OR p.status = p_status)
     AND (p_after IS NULL OR p.id > p_after)
     AND (p_west IS NULL OR
       (p.boundary IS NOT NULL AND public.ST_Intersects(p.boundary,public.ST_MakeEnvelope(
         p_west,p_south,p_east,p_north,4326)::public.geography)) OR
        (p.centroid IS NOT NULL AND public.ST_Intersects(p.centroid,public.ST_MakeEnvelope(
          p_west,p_south,p_east,p_north,4326)::public.geography)))
   ORDER BY p.id LIMIT p_limit + 1;
END
$$;
ALTER FUNCTION geospatial.list_places(uuid, uuid, text, text, uuid, text, double precision,
  double precision, double precision, double precision, integer, uuid)
  OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial.get_place(p_tenant_id uuid, p_principal_id uuid, p_place_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_result jsonb;
BEGIN
  PERFORM geospatial._assert_authorized(p_tenant_id, p_principal_id, 'place.read');
  SELECT geospatial._place_json(p) INTO v_result FROM geospatial.place p
   WHERE p.tenant_id = p_tenant_id AND p.id = p_place_id;
  RETURN v_result;
END
$$;
ALTER FUNCTION geospatial.get_place(uuid, uuid, uuid) OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial.create_place(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text,
  p_key text, p_hash bytea, p_name text, p_code text, p_kind text,
  p_parent_id uuid, p_address jsonb, p_centroid jsonb, p_boundary jsonb, p_source text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_id uuid; v_row geospatial.place; v_replayed boolean := false;
BEGIN
  PERFORM geospatial._assert_authorized(p_tenant_id, p_principal_id, 'place.create');
  IF NOT infra.reserve_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/places', p_key, p_hash, now() + interval '24 hours') THEN
    SELECT resource_ref INTO v_id FROM infra.read_idempotency('TENANT', p_tenant_id,
      p_principal_id, 'POST:/api/v1/tenants/' || p_tenant_id || '/places', p_key)
     WHERE request_hash = p_hash AND response_status = 201;
    IF v_id IS NULL THEN RAISE EXCEPTION 'idempotency conflict' USING ERRCODE = '23505'; END IF;
    SELECT p.* INTO v_row FROM geospatial.place p WHERE p.tenant_id = p_tenant_id AND p.id = v_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    INSERT INTO geospatial.place(tenant_id, name, name_key, code, code_key, kind,
      parent_place_id, address_line1, address_line2, locality, region, postal_code,
      country_code, centroid, boundary, source)
    VALUES (p_tenant_id, p_name, lower(p_name), p_code, CASE WHEN p_code IS NULL THEN NULL ELSE lower(p_code) END,
      p_kind, p_parent_id, p_address->>'line1', p_address->>'line2', p_address->>'locality',
      p_address->>'region', p_address->>'postalCode', p_address->>'countryCode',
      CASE WHEN p_centroid IS NULL THEN NULL ELSE public.ST_SetSRID(public.ST_MakePoint(
        (p_centroid->>'longitude')::float8, (p_centroid->>'latitude')::float8), 4326)::public.geography END,
      CASE WHEN p_boundary IS NULL THEN NULL ELSE public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text))::public.geography END,
      p_source)
    RETURNING * INTO v_row;
    PERFORM geospatial._record_change(p_tenant_id, p_principal_id, p_request_id, v_row.id,
      v_row.row_version, 'place.created', ARRAY['name','code','kind','parentPlaceId','address','centroid','boundary','source'],
      jsonb_build_object('tenantId', p_tenant_id, 'placeId', v_row.id, 'name', v_row.name, 'kind', v_row.kind));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/places', p_key, 201, v_row.id);
  END IF;
  RETURN geospatial._place_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION geospatial.create_place(uuid, uuid, text, text, bytea, text, text, text,
  uuid, jsonb, jsonb, jsonb, text) OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial.update_place(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_name text, p_code text, p_kind text,
  p_parent_id uuid, p_address jsonb, p_centroid jsonb, p_boundary jsonb, p_source text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row geospatial.place;
BEGIN
  PERFORM geospatial._assert_authorized(p_tenant_id, p_principal_id, 'place.update');
  SELECT p.* INTO v_row FROM geospatial.place p
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version <> p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE = '40001'; END IF;
  IF v_row.status = 'RETIRED' THEN RAISE EXCEPTION 'retired places are immutable' USING ERRCODE = '23514'; END IF;
  UPDATE geospatial.place p SET name = p_name, name_key = lower(p_name), code = p_code,
    code_key = CASE WHEN p_code IS NULL THEN NULL ELSE lower(p_code) END, kind = p_kind,
    parent_place_id = p_parent_id, address_line1 = p_address->>'line1',
    address_line2 = p_address->>'line2', locality = p_address->>'locality', region = p_address->>'region',
    postal_code = p_address->>'postalCode', country_code = p_address->>'countryCode',
    centroid = CASE WHEN p_centroid IS NULL THEN NULL ELSE public.ST_SetSRID(public.ST_MakePoint(
      (p_centroid->>'longitude')::float8, (p_centroid->>'latitude')::float8), 4326)::public.geography END,
    boundary = CASE WHEN p_boundary IS NULL THEN NULL ELSE public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text))::public.geography END,
    source = p_source, row_version = row_version + 1, updated_at = now()
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id RETURNING p.* INTO v_row;
  PERFORM geospatial._record_change(p_tenant_id, p_principal_id, p_request_id, p_id,
    v_row.row_version, 'place.updated', ARRAY['name','code','kind','parentPlaceId','address','centroid','boundary','source'],
    jsonb_build_object('tenantId', p_tenant_id, 'placeId', p_id));
  RETURN geospatial._place_json(v_row);
END
$$;
ALTER FUNCTION geospatial.update_place(uuid, uuid, text, uuid, bigint, text, text, text,
  uuid, jsonb, jsonb, jsonb, text) OWNER TO fm_d03_command_owner;

CREATE FUNCTION geospatial.change_place_lifecycle(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_status text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row geospatial.place; v_replay_id uuid; v_replayed boolean:=false;
BEGIN
  PERFORM geospatial._assert_authorized(p_tenant_id, p_principal_id, 'place.lifecycle');
  IF p_status NOT IN ('ACTIVE','RESTRICTED','RETIRED') THEN RAISE EXCEPTION 'invalid place status' USING ERRCODE = '23514'; END IF;
  v_replay_id:=geospatial._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/places/'||p_id||'/lifecycle',p_key,p_hash,200);
  IF v_replay_id IS NOT NULL THEN
    SELECT p.* INTO v_row FROM geospatial.place p WHERE p.tenant_id=p_tenant_id AND p.id=v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  SELECT p.* INTO v_row FROM geospatial.place p WHERE p.tenant_id = p_tenant_id AND p.id = p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE='P0002'; END IF;
  IF v_row.row_version <> p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE = '40001'; END IF;
  IF v_row.status = 'RETIRED' OR NOT (
    (v_row.status = 'ACTIVE' AND p_status IN ('RESTRICTED','RETIRED')) OR
    (v_row.status = 'RESTRICTED' AND p_status IN ('ACTIVE','RETIRED'))
  ) THEN
    RAISE EXCEPTION 'invalid lifecycle transition' USING ERRCODE = '23514';
  END IF;
  UPDATE geospatial.place p SET status = p_status, row_version = row_version + 1, updated_at = now()
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id RETURNING p.* INTO v_row;
  PERFORM geospatial._record_change(p_tenant_id, p_principal_id, p_request_id, p_id,
    v_row.row_version, 'place.lifecycle.changed', ARRAY['status'],
    jsonb_build_object('tenantId', p_tenant_id, 'placeId', p_id, 'status', p_status));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/places/'||p_id||'/lifecycle',p_key,200,v_row.id);
  END IF;
  RETURN geospatial._place_json(v_row)||jsonb_build_object('replayed',v_replayed);
END
$$;
ALTER FUNCTION geospatial.change_place_lifecycle(uuid, uuid, text, uuid, bigint, text, bytea, text)
  OWNER TO fm_d03_command_owner;

-- Table row serialization is deliberately restricted to owner functions.
CREATE FUNCTION physical._site_json(p physical.site)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object('siteId',(p).id,'tenantId',(p).tenant_id,
    'placeId',(p).place_id,'siteCode',(p).site_code,'name',(p).name,'timezone',(p).timezone,
    'boundary',CASE WHEN (p).boundary IS NULL THEN NULL ELSE public.ST_AsGeoJSON((p).boundary::public.geometry)::jsonb END,
    'status',(p).status,'connectivityState',(p).connectivity_state,'rowVersion',(p).row_version,
    'createdAt',(p).created_at,'updatedAt',(p).updated_at))
$$;
ALTER FUNCTION physical._site_json(physical.site) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_sites(p_tenant_id uuid,p_principal_id uuid,p_query text,p_status text,p_limit integer,p_after uuid)
RETURNS TABLE(resource jsonb,last_id uuid) LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'site.read');
  IF p_limit < 1 OR p_limit > 100 THEN RAISE EXCEPTION 'invalid page limit' USING ERRCODE='22023'; END IF;
  RETURN QUERY SELECT physical._site_json(s),s.id FROM physical.site s
   WHERE s.tenant_id=p_tenant_id AND (p_query IS NULL OR s.name ILIKE '%'||p_query||'%' OR s.site_code ILIKE '%'||p_query||'%')
     AND (p_status IS NULL OR s.status=p_status) AND (p_after IS NULL OR s.id>p_after)
   ORDER BY s.id LIMIT p_limit+1;
END $$;
ALTER FUNCTION physical.list_sites(uuid,uuid,text,text,integer,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.get_site(p_tenant_id uuid,p_principal_id uuid,p_id uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_result jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'site.read');
  SELECT physical._site_json(s) INTO v_result FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=p_id;
  RETURN v_result;
END $$;
ALTER FUNCTION physical.get_site(uuid,uuid,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.create_site(p_tenant_id uuid,p_principal_id uuid,p_request_id text,
  p_key text,p_hash bytea,p_place_id uuid,p_code text,p_name text,p_timezone text,p_boundary jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.site; v_id uuid; v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'site.create');
  IF p_place_id IS NOT NULL AND NOT geospatial.place_is_active(p_tenant_id,p_place_id) THEN
    RAISE EXCEPTION 'place reference unavailable' USING ERRCODE='23503';
  END IF;
  IF NOT infra.reserve_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites',p_key,p_hash,now()+interval '24 hours') THEN
    SELECT resource_ref INTO v_id FROM infra.read_idempotency('TENANT',p_tenant_id,p_principal_id,
      'POST:/api/v1/tenants/'||p_tenant_id||'/sites',p_key)
      WHERE request_hash=p_hash AND response_status=201;
    IF v_id IS NULL THEN RAISE EXCEPTION 'idempotency conflict' USING ERRCODE='23505'; END IF;
    SELECT s.* INTO v_row FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=v_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
    INSERT INTO physical.site(tenant_id,place_id,site_code,site_code_key,name,name_key,timezone,boundary)
    VALUES(p_tenant_id,p_place_id,p_code,lower(p_code),p_name,lower(p_name),p_timezone,
      CASE WHEN p_boundary IS NULL THEN NULL ELSE public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text))::public.geography END)
    RETURNING * INTO v_row;
    PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
      'site.created',ARRAY['placeId','siteCode','name','timezone','boundary'],
      jsonb_build_object('tenantId',p_tenant_id,'siteId',v_row.id,'siteCode',v_row.site_code,'name',v_row.name));
    PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
      'POST:/api/v1/tenants/'||p_tenant_id||'/sites',p_key,201,v_row.id);
  END IF;
  RETURN physical._site_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.create_site(uuid,uuid,text,text,bytea,uuid,text,text,text,jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.update_site(p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_id uuid,
  p_expected_version bigint,p_place_id uuid,p_code text,p_name text,p_timezone text,p_boundary jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.site;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'site.update');
  SELECT s.* INTO v_row FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'retired site is immutable' USING ERRCODE='23514'; END IF;
  IF v_row.connectivity_state='REFERENCEABLE' AND
     (p_place_id IS DISTINCT FROM v_row.place_id OR
      ((p_boundary IS NULL) <> (v_row.boundary IS NULL)) OR
      (p_boundary IS NOT NULL AND v_row.boundary IS NOT NULL AND NOT public.ST_Equals(
        public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text)),v_row.boundary::public.geometry))) THEN
    RAISE EXCEPTION 'referenced site geometry or place change requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  IF p_place_id IS DISTINCT FROM v_row.place_id AND p_place_id IS NOT NULL
     AND NOT geospatial.place_is_active(p_tenant_id,p_place_id) THEN RAISE EXCEPTION 'place reference unavailable' USING ERRCODE='23503'; END IF;
  UPDATE physical.site s SET place_id=p_place_id,site_code=p_code,site_code_key=lower(p_code),
    name=p_name,name_key=lower(p_name),timezone=p_timezone,
    boundary=CASE WHEN p_boundary IS NULL THEN NULL ELSE public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text))::public.geography END,
    row_version=row_version+1,updated_at=now()
   WHERE s.tenant_id=p_tenant_id AND s.id=p_id RETURNING s.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'site.updated',ARRAY['placeId','siteCode','name','timezone','boundary'],jsonb_build_object('tenantId',p_tenant_id,'siteId',p_id));
  RETURN physical._site_json(v_row);
END $$;
ALTER FUNCTION physical.update_site(uuid,uuid,text,uuid,bigint,uuid,text,text,text,jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.change_site_lifecycle(p_tenant_id uuid,p_principal_id uuid,p_request_id text,
  p_id uuid,p_expected_version bigint,p_key text,p_hash bytea,p_status text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.site;v_replay_id uuid;v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'site.lifecycle');
  IF p_status NOT IN ('ACTIVE','RESTRICTED','RETIRED') THEN RAISE EXCEPTION 'invalid site status' USING ERRCODE='23514'; END IF;
  v_replay_id:=physical._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites/'||p_id||'/lifecycle',p_key,p_hash,200);
  IF v_replay_id IS NOT NULL THEN
    SELECT s.* INTO v_row FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  SELECT s.* INTO v_row FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE='P0002'; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.connectivity_state='REFERENCEABLE' AND p_status IS DISTINCT FROM v_row.status THEN
    RAISE EXCEPTION 'referenced site transition requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  IF NOT ((v_row.status='ACTIVE' AND p_status IN ('RESTRICTED','RETIRED')) OR
          (v_row.status='RESTRICTED' AND p_status IN ('ACTIVE','RETIRED'))) THEN
    RAISE EXCEPTION 'invalid site lifecycle transition' USING ERRCODE='23514';
  END IF;
  IF v_row.status='RETIRED' OR (p_status='RETIRED' AND (
    EXISTS(SELECT 1 FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.site_id=p_id AND l.status<>'RETIRED') OR
    EXISTS(SELECT 1 FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id AND a.site_id=p_id AND a.status<>'RETIRED') OR
    EXISTS(SELECT 1 FROM physical.equipment_installation i JOIN physical.location l
      ON l.tenant_id=i.tenant_id AND l.id=i.location_id
      WHERE i.tenant_id=p_tenant_id AND l.site_id=p_id AND i.removed_at IS NULL))) THEN
    RAISE EXCEPTION 'site has active children or cannot transition' USING ERRCODE='23514';
  END IF;
  UPDATE physical.site s SET status=p_status,row_version=row_version+1,updated_at=now()
   WHERE s.tenant_id=p_tenant_id AND s.id=p_id RETURNING s.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'site.lifecycle.changed',ARRAY['status'],jsonb_build_object('tenantId',p_tenant_id,'siteId',p_id,'status',p_status));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites/'||p_id||'/lifecycle',p_key,200,v_row.id);
  END IF;
  RETURN physical._site_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.change_site_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical._location_json(p physical.location)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object('locationId',(p).id,'tenantId',(p).tenant_id,
    'siteId',(p).site_id,'parentLocationId',(p).parent_location_id,'locationCode',(p).location_code,
    'name',(p).name,'kind',(p).kind,'centroid',CASE WHEN (p).centroid IS NULL THEN NULL ELSE jsonb_build_object(
    'latitude',public.ST_Y((p).centroid::public.geometry),'longitude',public.ST_X((p).centroid::public.geometry)) END,
    'boundary',CASE WHEN (p).boundary IS NULL THEN NULL ELSE public.ST_AsGeoJSON((p).boundary::public.geometry)::jsonb END,
    'status',(p).status,'connectivityState',(p).connectivity_state,'rowVersion',(p).row_version,
    'createdAt',(p).created_at,'updatedAt',(p).updated_at))
$$;
ALTER FUNCTION physical._location_json(physical.location) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_locations(p_tenant_id uuid,p_principal_id uuid,p_site_id uuid)
RETURNS SETOF jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'location.read');
  RETURN QUERY SELECT physical._location_json(l) FROM physical.location l
   WHERE l.tenant_id=p_tenant_id AND l.site_id=p_site_id ORDER BY l.parent_location_id NULLS FIRST,l.location_code_key,l.id;
END $$;
ALTER FUNCTION physical.list_locations(uuid,uuid,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.get_location(p_tenant_id uuid,p_principal_id uuid,p_id uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_result jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'location.read');
  SELECT physical._location_json(l) INTO v_result FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=p_id;
  RETURN v_result;
END $$;
ALTER FUNCTION physical.get_location(uuid,uuid,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.create_location(p_tenant_id uuid,p_principal_id uuid,p_request_id text,
  p_site_id uuid,p_key text,p_hash bytea,p_parent_id uuid,p_code text,p_name text,p_kind text,p_centroid jsonb,p_boundary jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.location; v_id uuid; v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'location.create');
  v_id:=physical._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites/'||p_site_id||'/locations',p_key,p_hash,201);
  IF v_id IS NOT NULL THEN
    SELECT l.* INTO v_row FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=v_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  PERFORM 1 FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=p_site_id AND s.status='ACTIVE' FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'site unavailable' USING ERRCODE='23503'; END IF;
  IF p_parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM physical.location l WHERE l.tenant_id=p_tenant_id
      AND l.id=p_parent_id AND l.site_id=p_site_id AND l.status='ACTIVE') THEN
    RAISE EXCEPTION 'parent location unavailable' USING ERRCODE='23503'; END IF;
  INSERT INTO physical.location(tenant_id,site_id,parent_location_id,location_code,location_code_key,
    name,name_key,kind,centroid,boundary)
  VALUES(p_tenant_id,p_site_id,p_parent_id,p_code,lower(p_code),p_name,lower(p_name),p_kind,
    CASE WHEN p_centroid IS NULL THEN NULL ELSE public.ST_SetSRID(public.ST_MakePoint(
      (p_centroid->>'longitude')::float8,(p_centroid->>'latitude')::float8),4326)::public.geography END,
    CASE WHEN p_boundary IS NULL THEN NULL ELSE public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text))::public.geography END)
  RETURNING * INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
    'location.created',ARRAY['siteId','parentLocationId','locationCode','name','kind','centroid','boundary'],
    jsonb_build_object('tenantId',p_tenant_id,'locationId',v_row.id,'siteId',p_site_id,'name',p_name));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites/'||p_site_id||'/locations',p_key,201,v_row.id);
  END IF;
  RETURN physical._location_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.create_location(uuid,uuid,text,uuid,text,bytea,uuid,text,text,text,jsonb,jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.update_location(p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_id uuid,
  p_expected_version bigint,p_code text,p_name text,p_kind text,p_centroid jsonb,p_boundary jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.location;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'location.update');
  SELECT l.* INTO v_row FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'retired location is immutable' USING ERRCODE='23514'; END IF;
  IF v_row.connectivity_state='REFERENCEABLE' AND
     (((p_centroid IS NULL) <> (v_row.centroid IS NULL)) OR
      (p_centroid IS NOT NULL AND v_row.centroid IS NOT NULL AND NOT public.ST_Equals(
        public.ST_SetSRID(public.ST_MakePoint((p_centroid->>'longitude')::float8,
          (p_centroid->>'latitude')::float8),4326),v_row.centroid::public.geometry)) OR
      ((p_boundary IS NULL) <> (v_row.boundary IS NULL)) OR
      (p_boundary IS NOT NULL AND v_row.boundary IS NOT NULL AND NOT public.ST_Equals(
        public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text)),v_row.boundary::public.geometry))) THEN
    RAISE EXCEPTION 'referenced location geometry change requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  UPDATE physical.location l SET location_code=p_code,location_code_key=lower(p_code),name=p_name,name_key=lower(p_name),kind=p_kind,
    centroid=CASE WHEN p_centroid IS NULL THEN NULL ELSE public.ST_SetSRID(public.ST_MakePoint(
      (p_centroid->>'longitude')::float8,(p_centroid->>'latitude')::float8),4326)::public.geography END,
    boundary=CASE WHEN p_boundary IS NULL THEN NULL ELSE public.ST_Multi(public.ST_GeomFromGeoJSON(p_boundary::text))::public.geography END,
    row_version=row_version+1,updated_at=now()
   WHERE l.tenant_id=p_tenant_id AND l.id=p_id RETURNING l.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'location.updated',ARRAY['locationCode','name','kind','centroid','boundary'],jsonb_build_object('tenantId',p_tenant_id,'locationId',p_id));
  RETURN physical._location_json(v_row);
END $$;
ALTER FUNCTION physical.update_location(uuid,uuid,text,uuid,bigint,text,text,text,jsonb,jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.move_location(p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_id uuid,
  p_expected_version bigint,p_key text,p_hash bytea,p_parent_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.location;v_replay_id uuid;v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'location.update');
  v_replay_id:=physical._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/locations/'||p_id||'/move',p_key,p_hash,200);
  IF v_replay_id IS NOT NULL THEN
    SELECT l.* INTO v_row FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  SELECT l.* INTO v_row FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE='P0002'; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'retired location is immutable' USING ERRCODE='23514'; END IF;
  IF v_row.connectivity_state='REFERENCEABLE' THEN
    RAISE EXCEPTION 'referenced location move requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  IF p_parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM physical.location l WHERE l.tenant_id=p_tenant_id
    AND l.id=p_parent_id AND l.site_id=v_row.site_id AND l.status='ACTIVE') THEN
    RAISE EXCEPTION 'parent location unavailable' USING ERRCODE='23503'; END IF;
  UPDATE physical.location l SET parent_location_id=p_parent_id,row_version=row_version+1,updated_at=now()
   WHERE l.tenant_id=p_tenant_id AND l.id=p_id RETURNING l.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'location.moved',ARRAY['parentLocationId'],jsonb_build_object('tenantId',p_tenant_id,'locationId',p_id,'parentLocationId',p_parent_id));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/locations/'||p_id||'/move',p_key,200,v_row.id);
  END IF;
  RETURN physical._location_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.move_location(uuid,uuid,text,uuid,bigint,text,bytea,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.change_location_lifecycle(p_tenant_id uuid,p_principal_id uuid,p_request_id text,
  p_id uuid,p_expected_version bigint,p_key text,p_hash bytea,p_status text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.location;v_replay_id uuid;v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'location.lifecycle');
  IF p_status NOT IN ('ACTIVE','RESTRICTED','RETIRED') THEN RAISE EXCEPTION 'invalid location status' USING ERRCODE='23514'; END IF;
  v_replay_id:=physical._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/locations/'||p_id||'/lifecycle',p_key,p_hash,200);
  IF v_replay_id IS NOT NULL THEN
    SELECT l.* INTO v_row FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  SELECT l.* INTO v_row FROM physical.location l WHERE l.tenant_id=p_tenant_id AND l.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE='P0002'; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' OR (p_status='RETIRED' AND (
    EXISTS(SELECT 1 FROM physical.location c WHERE c.tenant_id=p_tenant_id AND c.parent_location_id=p_id AND c.status<>'RETIRED') OR
    EXISTS(SELECT 1 FROM physical.equipment_installation i WHERE i.tenant_id=p_tenant_id AND i.location_id=p_id AND i.removed_at IS NULL))) THEN
    RAISE EXCEPTION 'location has active children or cannot transition' USING ERRCODE='23514';
  END IF;
  IF v_row.connectivity_state='REFERENCEABLE' AND p_status IS DISTINCT FROM v_row.status THEN
    RAISE EXCEPTION 'referenced location transition requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  IF NOT ((v_row.status='ACTIVE' AND p_status IN ('RESTRICTED','RETIRED')) OR
          (v_row.status='RESTRICTED' AND p_status IN ('ACTIVE','RETIRED'))) THEN
    RAISE EXCEPTION 'invalid location lifecycle transition' USING ERRCODE='23514';
  END IF;
  UPDATE physical.location l SET status=p_status,row_version=row_version+1,updated_at=now()
   WHERE l.tenant_id=p_tenant_id AND l.id=p_id RETURNING l.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'location.lifecycle.changed',ARRAY['status'],jsonb_build_object('tenantId',p_tenant_id,'locationId',p_id,'status',p_status));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/locations/'||p_id||'/lifecycle',p_key,200,v_row.id);
  END IF;
  RETURN physical._location_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.change_location_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical._support_asset_json(p physical.support_asset)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object('supportAssetId',(p).id,'tenantId',(p).tenant_id,
    'siteId',(p).site_id,'parentSupportAssetId',(p).parent_support_asset_id,'assetCode',(p).asset_code,
    'name',(p).name,'kind',(p).support_type,'geometry',CASE WHEN (p).geometry IS NULL THEN NULL ELSE
    public.ST_AsGeoJSON((p).geometry::public.geometry)::jsonb END,'status',(p).status,
    'connectivityState',(p).connectivity_state,'rowVersion',(p).row_version,'createdAt',(p).created_at,'updatedAt',(p).updated_at))
$$;
ALTER FUNCTION physical._support_asset_json(physical.support_asset) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_support_assets(p_tenant_id uuid,p_principal_id uuid,p_site_id uuid)
RETURNS SETOF jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'support_asset.read');
  RETURN QUERY SELECT physical._support_asset_json(a) FROM physical.support_asset a
   WHERE a.tenant_id=p_tenant_id AND a.site_id=p_site_id ORDER BY a.asset_code_key,a.id;
END $$;
ALTER FUNCTION physical.list_support_assets(uuid,uuid,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.get_support_asset(p_tenant_id uuid,p_principal_id uuid,p_id uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_result jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'support_asset.read');
  SELECT physical._support_asset_json(a) INTO v_result FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id AND a.id=p_id;
  RETURN v_result;
END $$;
ALTER FUNCTION physical.get_support_asset(uuid,uuid,uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.create_support_asset(p_tenant_id uuid,p_principal_id uuid,p_request_id text,
  p_site_id uuid,p_key text,p_hash bytea,p_parent_id uuid,p_kind text,p_code text,p_name text,p_geometry jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.support_asset; v_id uuid; v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'support_asset.create');
  v_id:=physical._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites/'||p_site_id||'/support-assets',p_key,p_hash,201);
  IF v_id IS NOT NULL THEN
    SELECT a.* INTO v_row FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id AND a.id=v_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  PERFORM 1 FROM physical.site s WHERE s.tenant_id=p_tenant_id AND s.id=p_site_id AND s.status='ACTIVE' FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'site unavailable' USING ERRCODE='23503'; END IF;
  IF p_parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id
    AND a.id=p_parent_id AND a.site_id=p_site_id AND a.status='ACTIVE') THEN
    RAISE EXCEPTION 'parent support asset unavailable' USING ERRCODE='23503'; END IF;
  INSERT INTO physical.support_asset(tenant_id,site_id,parent_support_asset_id,support_type,asset_code,asset_code_key,name,name_key,geometry)
  VALUES(p_tenant_id,p_site_id,p_parent_id,p_kind,p_code,lower(p_code),p_name,lower(p_name),
    CASE WHEN p_geometry IS NULL THEN NULL ELSE public.ST_GeomFromGeoJSON(p_geometry::text)::public.geography END)
  RETURNING * INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
    'support_asset.created',ARRAY['siteId','parentSupportAssetId','kind','assetCode','name','geometry'],
    jsonb_build_object('tenantId',p_tenant_id,'supportAssetId',v_row.id,'siteId',p_site_id,'kind',p_kind,'assetCode',p_code));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/sites/'||p_site_id||'/support-assets',p_key,201,v_row.id);
  END IF;
  RETURN physical._support_asset_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.create_support_asset(uuid,uuid,text,uuid,text,bytea,uuid,text,text,text,jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.update_support_asset(p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_id uuid,
  p_expected_version bigint,p_parent_id uuid,p_kind text,p_code text,p_name text,p_geometry jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.support_asset;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'support_asset.update');
  SELECT a.* INTO v_row FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id AND a.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'retired support asset is immutable' USING ERRCODE='23514'; END IF;
  IF v_row.connectivity_state='REFERENCEABLE' AND
     (p_parent_id IS DISTINCT FROM v_row.parent_support_asset_id OR p_kind IS DISTINCT FROM v_row.support_type OR
      ((p_geometry IS NULL) <> (v_row.geometry IS NULL)) OR
      (p_geometry IS NOT NULL AND v_row.geometry IS NOT NULL AND NOT public.ST_Equals(
        public.ST_GeomFromGeoJSON(p_geometry::text),v_row.geometry::public.geometry))) THEN
    RAISE EXCEPTION 'referenced support-asset change requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  IF p_parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id
    AND a.id=p_parent_id AND a.site_id=v_row.site_id AND a.status='ACTIVE') THEN
    RAISE EXCEPTION 'parent support asset unavailable' USING ERRCODE='23503'; END IF;
  UPDATE physical.support_asset a SET parent_support_asset_id=p_parent_id,support_type=p_kind,
    asset_code=p_code,asset_code_key=lower(p_code),name=p_name,name_key=lower(p_name),
    geometry=CASE WHEN p_geometry IS NULL THEN NULL ELSE public.ST_GeomFromGeoJSON(p_geometry::text)::public.geography END,
    row_version=row_version+1,updated_at=now()
   WHERE a.tenant_id=p_tenant_id AND a.id=p_id RETURNING a.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'support_asset.updated',ARRAY['parentSupportAssetId','kind','assetCode','name','geometry'],jsonb_build_object('tenantId',p_tenant_id,'supportAssetId',p_id));
  RETURN physical._support_asset_json(v_row);
END $$;
ALTER FUNCTION physical.update_support_asset(uuid,uuid,text,uuid,bigint,uuid,text,text,text,jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.change_support_asset_lifecycle(p_tenant_id uuid,p_principal_id uuid,p_request_id text,
  p_id uuid,p_expected_version bigint,p_key text,p_hash bytea,p_status text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE v_row physical.support_asset;v_replay_id uuid;v_replayed boolean:=false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'support_asset.lifecycle');
  IF p_status NOT IN ('ACTIVE','RESTRICTED','RETIRED') THEN RAISE EXCEPTION 'invalid support asset status' USING ERRCODE='23514'; END IF;
  v_replay_id:=physical._reserve_command(p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/support-assets/'||p_id||'/lifecycle',p_key,p_hash,200);
  IF v_replay_id IS NOT NULL THEN
    SELECT a.* INTO v_row FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id AND a.id=v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
  SELECT a.* INTO v_row FROM physical.support_asset a WHERE a.tenant_id=p_tenant_id AND a.id=p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE='P0002'; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' OR (p_status='RETIRED' AND EXISTS(SELECT 1 FROM physical.support_asset c
    WHERE c.tenant_id=p_tenant_id AND c.parent_support_asset_id=p_id AND c.status<>'RETIRED')) THEN
    RAISE EXCEPTION 'support asset has active children or cannot transition' USING ERRCODE='23514';
  END IF;
  IF v_row.connectivity_state='REFERENCEABLE' AND p_status IS DISTINCT FROM v_row.status THEN
    RAISE EXCEPTION 'referenced support-asset transition requires a D05 clearance' USING ERRCODE='42501';
  END IF;
  IF NOT ((v_row.status='ACTIVE' AND p_status IN ('RESTRICTED','RETIRED')) OR
          (v_row.status='RESTRICTED' AND p_status IN ('ACTIVE','RETIRED'))) THEN
    RAISE EXCEPTION 'invalid support-asset lifecycle transition' USING ERRCODE='23514';
  END IF;
  UPDATE physical.support_asset a SET status=p_status,row_version=row_version+1,updated_at=now()
   WHERE a.tenant_id=p_tenant_id AND a.id=p_id RETURNING a.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id,p_principal_id,p_request_id,p_id,v_row.row_version,
    'support_asset.lifecycle.changed',ARRAY['status'],jsonb_build_object('tenantId',p_tenant_id,'supportAssetId',p_id,'status',p_status));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/api/v1/tenants/'||p_tenant_id||'/support-assets/'||p_id||'/lifecycle',p_key,200,v_row.id);
  END IF;
  RETURN physical._support_asset_json(v_row)||jsonb_build_object('replayed',v_replayed);
END $$;
ALTER FUNCTION physical.change_support_asset_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text) OWNER TO fm_d04_command_owner;

-- Private helpers and D03-to-D04 place validation are never runtime-callable.
SET LOCAL ROLE fm_d03_command_owner;
REVOKE ALL ON FUNCTION geospatial._record_change(uuid,uuid,text,uuid,bigint,text,text[],jsonb),
  geospatial._place_json(geospatial.place), geospatial._assert_authorized(uuid,uuid,text),
  geospatial._reserve_command(uuid,uuid,text,text,bytea,integer)
  FROM PUBLIC, fm_d03_runtime, fm_d04_runtime, fm_api_login;
REVOKE ALL ON FUNCTION geospatial.place_is_active(uuid,uuid) FROM PUBLIC, fm_d03_runtime, fm_api_login;
GRANT EXECUTE ON FUNCTION geospatial.place_is_active(uuid,uuid) TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION geospatial._record_change(uuid,uuid,text,uuid,bigint,text,text[],jsonb)
  TO fm_d03_command_owner;
GRANT EXECUTE ON FUNCTION geospatial._reserve_command(uuid,uuid,text,text,bytea,integer)
  TO fm_d03_command_owner;
GRANT EXECUTE ON FUNCTION geospatial._place_json(geospatial.place) TO fm_d03_command_owner;
GRANT EXECUTE ON FUNCTION geospatial.list_places(uuid,uuid,text,text,uuid,text,double precision,double precision,double precision,double precision,integer,uuid),
  geospatial.get_place(uuid,uuid,uuid),
  geospatial.create_place(uuid,uuid,text,text,bytea,text,text,text,uuid,jsonb,jsonb,jsonb,text),
  geospatial.update_place(uuid,uuid,text,uuid,bigint,text,text,text,uuid,jsonb,jsonb,jsonb,text),
  geospatial.change_place_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text) TO fm_d03_runtime;
RESET ROLE;

SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical._record_change(uuid,uuid,text,uuid,bigint,text,text[],jsonb),
  physical._site_json(physical.site), physical._location_json(physical.location),
  physical._support_asset_json(physical.support_asset), physical._assert_authorized(uuid,uuid,text),
  physical._reserve_command(uuid,uuid,text,text,bytea,integer),
  geospatial.place_is_active(uuid,uuid)
  FROM PUBLIC, fm_d04_runtime, fm_d03_runtime, fm_api_login;
GRANT EXECUTE ON FUNCTION physical._record_change(uuid,uuid,text,uuid,bigint,text,text[],jsonb)
  TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical._reserve_command(uuid,uuid,text,text,bytea,integer)
  TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical._site_json(physical.site) TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical._location_json(physical.location) TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical._support_asset_json(physical.support_asset) TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.list_sites(uuid,uuid,text,text,integer,uuid),
  physical.get_site(uuid,uuid,uuid),physical.create_site(uuid,uuid,text,text,bytea,uuid,text,text,text,jsonb),
  physical.update_site(uuid,uuid,text,uuid,bigint,uuid,text,text,text,jsonb),
  physical.change_site_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text),
  physical.list_locations(uuid,uuid,uuid),physical.get_location(uuid,uuid,uuid),
  physical.create_location(uuid,uuid,text,uuid,text,bytea,uuid,text,text,text,jsonb,jsonb),
  physical.update_location(uuid,uuid,text,uuid,bigint,text,text,text,jsonb,jsonb),
  physical.move_location(uuid,uuid,text,uuid,bigint,text,bytea,uuid),
  physical.change_location_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text),
  physical.list_support_assets(uuid,uuid,uuid),physical.get_support_asset(uuid,uuid,uuid),
  physical.create_support_asset(uuid,uuid,text,uuid,text,bytea,uuid,text,text,text,jsonb),
  physical.update_support_asset(uuid,uuid,text,uuid,bigint,uuid,text,text,text,jsonb),
  physical.change_support_asset_lifecycle(uuid,uuid,text,uuid,bigint,text,bytea,text)
  TO fm_d04_runtime;
RESET ROLE;

-- D04 command-owner functions may validate a D03 place, but D03 never calls D04.
GRANT USAGE ON SCHEMA geospatial TO fm_d04_command_owner;

REVOKE CREATE ON SCHEMA geospatial FROM fm_d03_command_owner;
REVOKE CREATE ON SCHEMA physical FROM fm_d04_command_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
