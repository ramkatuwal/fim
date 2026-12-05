-- Up Migration
-- P02-M2 D05 cable, tube, strand and stable strand-end inventory.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d05_runtime') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d05_command_owner') THEN
    RAISE EXCEPTION 'Phase 02 D05 roles are missing; run the controlled role bootstrap first';
  END IF;
END
$$;

GRANT CREATE ON SCHEMA fiber TO fm_d05_command_owner;
GRANT USAGE ON SCHEMA geospatial, physical TO fm_d05_command_owner;
GRANT USAGE ON SCHEMA public TO fm_d05_command_owner;
GRANT EXECUTE ON FUNCTION extensions.digest(bytea,text) TO fm_d05_command_owner;
SET LOCAL ROLE fm_d03_command_owner;
GRANT EXECUTE ON FUNCTION geospatial.get_place(uuid,uuid,uuid) TO fm_d05_command_owner;
RESET ROLE;
SET LOCAL ROLE fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.get_support_asset(uuid,uuid,uuid),
  physical.mark_connectivity_reference(uuid,uuid,text,uuid,bigint,text)
  TO fm_d05_command_owner;
RESET ROLE;
GRANT EXECUTE ON FUNCTION public.st_geomfromgeojson(text),
  public.st_setsrid(public.geometry,integer), public.st_geometrytype(public.geometry),
  public.st_isvalid(public.geometry), public.st_npoints(public.geometry),
  public.st_asgeojson(public.geometry,integer,integer),
  public.st_intersects(public.geography,public.geography),
  public.st_makeenvelope(double precision,double precision,double precision,double precision,integer)
  TO fm_d05_command_owner;

SET LOCAL ROLE fm_d03_command_owner;
GRANT EXECUTE ON FUNCTION geospatial.get_place(uuid,uuid,uuid) TO fm_d05_command_owner;
RESET ROLE;

SET LOCAL ROLE fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.get_support_asset(uuid,uuid,uuid),
  physical.mark_connectivity_reference(uuid,uuid,text,uuid,bigint,text)
  TO fm_d05_command_owner;
RESET ROLE;

CREATE TABLE fiber.plant_location_reference (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  place_id uuid NOT NULL,
  place_row_version bigint NOT NULL CHECK (place_row_version > 0),
  place_snapshot jsonb NOT NULL CHECK (jsonb_typeof(place_snapshot) = 'object'),
  captured_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id, place_id),
  FOREIGN KEY (tenant_id, place_id)
    REFERENCES geospatial.place(tenant_id, id) ON DELETE RESTRICT
);

CREATE TABLE fiber.cable (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  cable_code text NOT NULL CHECK (length(cable_code) BETWEEN 1 AND 64),
  cable_code_key text NOT NULL CHECK (cable_code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  cable_type text NOT NULL CHECK (cable_type IN
    ('OUTSIDE_PLANT','INSIDE_PLANT','DROP','FEEDER','DISTRIBUTION','PATCH_CORD','OTHER')),
  route public.geography(MultiLineString,4326),
  place_reference_id uuid,
  place_id uuid,
  support_asset_id uuid,
  support_asset_row_version bigint,
  specifications jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(specifications) = 'object' AND octet_length(specifications::text) <= 8192),
  provenance jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(provenance) = 'object' AND octet_length(provenance::text) <= 8192),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','RESTRICTED','RETIRED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_by_ref uuid NOT NULL,
  updated_by_ref uuid NOT NULL,
  retired_at timestamptz,
  retirement_reason text CHECK (retirement_reason IS NULL OR length(retirement_reason) <= 1000),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id, cable_type),
  UNIQUE (tenant_id, cable_code_key),
  FOREIGN KEY (tenant_id, place_reference_id, place_id)
    REFERENCES fiber.plant_location_reference(tenant_id, id, place_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, support_asset_id)
    REFERENCES physical.support_asset(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((place_reference_id IS NULL) = (place_id IS NULL)),
  CHECK ((support_asset_id IS NULL) = (support_asset_row_version IS NULL)),
  CHECK ((status = 'RETIRED') = (retired_at IS NOT NULL)),
  CHECK (route IS NULL OR
    (public.ST_GeometryType(route::public.geometry) = 'ST_MultiLineString'
     AND public.ST_IsValid(route::public.geometry)
     AND public.ST_NPoints(route::public.geometry) BETWEEN 2 AND 10000))
);

CREATE TABLE fiber.tube (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  cable_id uuid NOT NULL,
  tube_number text NOT NULL CHECK (length(tube_number) BETWEEN 1 AND 64),
  tube_number_key text NOT NULL CHECK (tube_number_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  color text CHECK (color IS NULL OR length(color) <= 32),
  provenance jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(provenance) = 'object'),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id, cable_id),
  UNIQUE (tenant_id, cable_id, tube_number_key),
  FOREIGN KEY (tenant_id, cable_id) REFERENCES fiber.cable(tenant_id, id) ON DELETE RESTRICT
);

CREATE TABLE fiber.strand (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  cable_id uuid NOT NULL,
  tube_id uuid NOT NULL,
  strand_number text NOT NULL CHECK (length(strand_number) BETWEEN 1 AND 64),
  strand_number_key text NOT NULL CHECK (strand_number_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  color text CHECK (color IS NULL OR length(color) <= 32),
  fiber_type text NOT NULL DEFAULT 'UNKNOWN'
    CHECK (fiber_type IN ('SINGLE_MODE','MULTI_MODE','UNKNOWN')),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','RETIRED')),
  provenance jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(provenance) = 'object'),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, id, cable_id, tube_id),
  UNIQUE (tenant_id, tube_id, strand_number_key),
  FOREIGN KEY (tenant_id, tube_id, cable_id)
    REFERENCES fiber.tube(tenant_id, id, cable_id) ON DELETE RESTRICT
);

CREATE TABLE fiber.strand_end (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  cable_id uuid NOT NULL,
  tube_id uuid NOT NULL,
  strand_id uuid NOT NULL,
  end_code text NOT NULL CHECK (end_code IN ('A','B')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, strand_id, end_code),
  UNIQUE (tenant_id, id, strand_id),
  FOREIGN KEY (tenant_id, strand_id, cable_id, tube_id)
    REFERENCES fiber.strand(tenant_id, id, cable_id, tube_id) ON DELETE RESTRICT
);

CREATE TABLE fiber.cable_replacement (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  predecessor_cable_id uuid NOT NULL,
  successor_cable_id uuid NOT NULL,
  replaced_at timestamptz NOT NULL DEFAULT now(),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  operation_id uuid NOT NULL,
  actor_ref uuid NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, predecessor_cable_id),
  UNIQUE (tenant_id, successor_cable_id),
  FOREIGN KEY (tenant_id, predecessor_cable_id) REFERENCES fiber.cable(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, successor_cable_id) REFERENCES fiber.cable(tenant_id, id) ON DELETE RESTRICT,
  CHECK (predecessor_cable_id <> successor_cable_id)
);

CREATE TABLE fiber.strand_replacement (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  predecessor_strand_id uuid NOT NULL,
  successor_strand_id uuid NOT NULL,
  replaced_at timestamptz NOT NULL DEFAULT now(),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  operation_id uuid NOT NULL,
  actor_ref uuid NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, predecessor_strand_id),
  UNIQUE (tenant_id, successor_strand_id),
  FOREIGN KEY (tenant_id, predecessor_strand_id) REFERENCES fiber.strand(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, successor_strand_id) REFERENCES fiber.strand(tenant_id, id) ON DELETE RESTRICT,
  CHECK (predecessor_strand_id <> successor_strand_id)
);

CREATE INDEX cable_tenant_status_id_idx ON fiber.cable(tenant_id,status,id);
CREATE INDEX cable_tenant_place_id_idx ON fiber.cable(tenant_id,place_id,id);
CREATE INDEX cable_tenant_support_id_idx ON fiber.cable(tenant_id,support_asset_id,id);
CREATE INDEX cable_route_gist_idx ON fiber.cable USING gist(route);
CREATE INDEX tube_cable_position_idx ON fiber.tube(tenant_id,cable_id,tube_number_key,id);
CREATE INDEX strand_tube_position_idx ON fiber.strand(tenant_id,tube_id,strand_number_key,id);
CREATE INDEX strand_cable_idx ON fiber.strand(tenant_id,cable_id,id);
CREATE INDEX strand_end_strand_idx ON fiber.strand_end(tenant_id,strand_id,end_code);

DO $$
DECLARE v_table text;
BEGIN
  FOREACH v_table IN ARRAY ARRAY[
    'plant_location_reference','cable','tube','strand','strand_end',
    'cable_replacement','strand_replacement'
  ] LOOP
    EXECUTE format('ALTER TABLE fiber.%I ENABLE ROW LEVEL SECURITY',v_table);
    EXECUTE format('ALTER TABLE fiber.%I FORCE ROW LEVEL SECURITY',v_table);
    EXECUTE format(
      'CREATE POLICY %I ON fiber.%I USING (tenant_id=NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid) WITH CHECK (tenant_id=NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid)',
      v_table || '_tenant_policy',v_table);
    EXECUTE format('REVOKE ALL ON fiber.%I FROM PUBLIC,fm_api_login,fm_d05_runtime',v_table);
  END LOOP;
END
$$;

GRANT SELECT,INSERT ON fiber.plant_location_reference,fiber.tube,fiber.strand,
  fiber.strand_end,fiber.cable_replacement,fiber.strand_replacement TO fm_d05_command_owner;
GRANT UPDATE ON fiber.strand TO fm_d05_command_owner;
GRANT SELECT,INSERT,UPDATE ON fiber.cable TO fm_d05_command_owner;

CREATE FUNCTION fiber._assert_geojson_route(p_route jsonb)
RETURNS public.geography
LANGUAGE plpgsql IMMUTABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_geometry public.geometry;
BEGIN
  IF p_route IS NULL THEN RETURN NULL; END IF;
  IF jsonb_typeof(p_route) <> 'object' OR p_route->>'type' <> 'MultiLineString' OR
     NOT (p_route ? 'coordinates') OR octet_length(p_route::text) > 1048576 THEN
    RAISE EXCEPTION 'cable route geometry is invalid' USING ERRCODE = '22023';
  END IF;
  v_geometry := public.ST_SetSRID(public.ST_GeomFromGeoJSON(p_route::text),4326);
  IF public.ST_GeometryType(v_geometry) <> 'ST_MultiLineString' OR
     NOT public.ST_IsValid(v_geometry) OR public.ST_NPoints(v_geometry) < 2 OR
     public.ST_NPoints(v_geometry) > 10000 THEN
    RAISE EXCEPTION 'cable route geometry is invalid' USING ERRCODE = '22023';
  END IF;
  RETURN v_geometry::public.geography;
END
$$;

CREATE FUNCTION fiber._cable_json(p_tenant_id uuid,p_cable_id uuid)
RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object(
    'cableId',c.id,'tenantId',c.tenant_id,'cableCode',c.cable_code,'name',c.name,
    'cableType',c.cable_type,'route',CASE WHEN c.route IS NULL THEN NULL ELSE
      public.ST_AsGeoJSON(c.route::public.geometry)::jsonb END,
    'placeId',c.place_id,'placeRowVersion',r.place_row_version,
    'supportAssetId',c.support_asset_id,'supportAssetRowVersion',c.support_asset_row_version,
    'specifications',c.specifications,'provenance',c.provenance,'status',c.status,
    'rowVersion',c.row_version,'createdAt',c.created_at,'updatedAt',c.updated_at,
     'retiredAt',c.retired_at,'retirementReason',c.retirement_reason,
     'predecessorCableId',(SELECT r.predecessor_cable_id FROM fiber.cable_replacement r
       WHERE r.tenant_id=c.tenant_id AND r.successor_cable_id=c.id),
     'successorCableId',(SELECT r.successor_cable_id FROM fiber.cable_replacement r
       WHERE r.tenant_id=c.tenant_id AND r.predecessor_cable_id=c.id),
    'tubeCount',(SELECT count(*)::integer FROM fiber.tube t WHERE t.tenant_id=c.tenant_id AND t.cable_id=c.id),
    'strandCount',(SELECT count(*)::integer FROM fiber.strand s WHERE s.tenant_id=c.tenant_id AND s.cable_id=c.id)
  ))
    FROM fiber.cable c
    LEFT JOIN fiber.plant_location_reference r
      ON r.tenant_id=c.tenant_id AND r.id=c.place_reference_id
   WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id
$$;

CREATE FUNCTION fiber._record_change(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_object_id uuid,
  p_version bigint,p_audit_event text,p_outbox_event text,p_changed_fields text[],p_payload jsonb
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_event_id uuid:=extensions.gen_random_uuid(); v_audit jsonb; v_outbox jsonb;
BEGIN
  v_audit:=jsonb_build_object('actorRef',p_principal_id,'changedFields',to_jsonb(p_changed_fields),
    'eventType',p_audit_event,'objectRef',p_object_id,'requestId',p_request_id,'schemaVersion',1);
  PERFORM audit.append_event('TENANT',p_tenant_id,p_audit_event,1,p_principal_id::text,
    p_object_id::text,p_request_id,convert_to(v_audit::text,'UTF8'));
  v_outbox:=jsonb_build_object('eventId',v_event_id,'eventType',p_outbox_event,
    'payload',p_payload||jsonb_build_object('auditEventType',p_audit_event,
      'changedFields',to_jsonb(p_changed_fields),'rowVersion',p_version),'schemaVersion',1);
  PERFORM infra.enqueue_outbox_event(v_event_id,'D05',p_object_id,p_version,
    p_outbox_event,1,'TENANT',p_tenant_id,convert_to(v_outbox::text,'UTF8'));
END
$$;

CREATE FUNCTION fiber._reserve_command(
  p_tenant_id uuid,p_principal_id uuid,p_route text,p_key text,p_hash bytea,p_status integer
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_resource_id uuid;
BEGIN
  IF infra.reserve_idempotency('TENANT',p_tenant_id,p_principal_id,p_route,p_key,p_hash,
      pg_catalog.now()+interval '24 hours') THEN RETURN NULL; END IF;
  SELECT resource_ref INTO v_resource_id FROM infra.read_idempotency(
    'TENANT',p_tenant_id,p_principal_id,p_route,p_key)
   WHERE request_hash=p_hash AND response_status=p_status;
  IF v_resource_id IS NULL THEN RAISE EXCEPTION 'idempotency conflict' USING ERRCODE='23505'; END IF;
  RETURN v_resource_id;
END
$$;

CREATE FUNCTION fiber._create_place_reference(
  p_tenant_id uuid,p_principal_id uuid,p_place_id uuid
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_place jsonb; v_id uuid;
BEGIN
  IF p_place_id IS NULL THEN RETURN NULL; END IF;
  v_place:=geospatial.get_place(p_tenant_id,p_principal_id,p_place_id);
  IF v_place IS NULL OR v_place->>'status' IS DISTINCT FROM 'ACTIVE' THEN
    RAISE EXCEPTION 'place is unavailable' USING ERRCODE='23503';
  END IF;
  INSERT INTO fiber.plant_location_reference(tenant_id,place_id,place_row_version,place_snapshot)
  VALUES (p_tenant_id,p_place_id,(v_place->>'rowVersion')::bigint,
    jsonb_build_object('placeId',p_place_id,'rowVersion',v_place->>'rowVersion',
      'name',v_place->>'name','kind',v_place->>'kind','status',v_place->>'status'))
  RETURNING id INTO v_id;
  RETURN v_id;
END
$$;

CREATE FUNCTION fiber._validate_support_reference(
  p_tenant_id uuid,p_principal_id uuid,p_support_asset_id uuid,p_request_id text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_asset jsonb; v_version bigint; v_connectivity text;
BEGIN
  IF p_support_asset_id IS NULL THEN RETURN NULL; END IF;
  v_asset:=physical.get_support_asset(p_tenant_id,p_principal_id,p_support_asset_id);
  IF v_asset IS NULL OR v_asset->>'status' IS DISTINCT FROM 'ACTIVE' THEN
    RAISE EXCEPTION 'support asset is unavailable' USING ERRCODE='23503';
  END IF;
  v_version:=(v_asset->>'rowVersion')::bigint;
  v_connectivity:=v_asset->>'connectivityState';
  IF v_connectivity='UNREFERENCED' THEN
    v_version:=physical.mark_connectivity_reference(p_tenant_id,p_principal_id,
      'SUPPORT_ASSET',p_support_asset_id,v_version,p_request_id);
  END IF;
  RETURN v_version;
END
$$;

CREATE FUNCTION fiber.list_cables(
  p_tenant_id uuid,p_principal_id uuid,p_query text,p_status text,p_cable_type text,
  p_place_id uuid,p_support_asset_id uuid,p_west double precision,p_south double precision,
  p_east double precision,p_north double precision,p_limit integer,p_after uuid
) RETURNS TABLE(resource jsonb,last_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.read');
  IF p_limit<1 OR p_limit>200 THEN RAISE EXCEPTION 'invalid page limit' USING ERRCODE='22023'; END IF;
  IF (p_west IS NULL) <> (p_south IS NULL) OR (p_west IS NULL) <> (p_east IS NULL) OR
     (p_west IS NULL) <> (p_north IS NULL) THEN
    RAISE EXCEPTION 'bbox must contain four coordinates' USING ERRCODE='22023';
  END IF;
  IF p_west IS NOT NULL AND (p_west < -180 OR p_west > p_east OR p_east > 180 OR
      p_south < -90 OR p_south > p_north OR p_north > 90) THEN
    RAISE EXCEPTION 'bbox is invalid' USING ERRCODE='22023';
  END IF;
  RETURN QUERY SELECT fiber._cable_json(p_tenant_id,c.id),c.id
    FROM fiber.cable c
   WHERE c.tenant_id=p_tenant_id AND (p_after IS NULL OR c.id>p_after)
     AND (p_status IS NULL OR c.status=p_status)
     AND (p_cable_type IS NULL OR c.cable_type=p_cable_type)
     AND (p_place_id IS NULL OR c.place_id=p_place_id)
     AND (p_support_asset_id IS NULL OR c.support_asset_id=p_support_asset_id)
     AND (p_query IS NULL OR c.cable_code ILIKE '%'||p_query||'%' OR c.name ILIKE '%'||p_query||'%')
     AND (p_west IS NULL OR (c.route IS NOT NULL AND public.ST_Intersects(c.route,
       public.ST_MakeEnvelope(p_west,p_south,p_east,p_north,4326)::public.geography)))
   ORDER BY c.id LIMIT p_limit+1;
END
$$;

CREATE FUNCTION fiber.get_cable(p_tenant_id uuid,p_principal_id uuid,p_cable_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.read');
  RETURN fiber._cable_json(p_tenant_id,p_cable_id);
END
$$;

-- Internal insert primitives are owned by the D05 command role and never
-- reserve idempotency or append events. Public owner commands acquire idempotency
-- before resource locks, then call these helpers in the same caller transaction.
CREATE FUNCTION fiber._insert_cable_row(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_code text,p_name text,
  p_cable_type text,p_route jsonb,p_place_id uuid,p_support_asset_id uuid,
  p_specifications jsonb,p_provenance jsonb
) RETURNS fiber.cable
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row fiber.cable; v_route public.geography; v_place_ref uuid; v_support_version bigint;
BEGIN
  IF p_cable_type IS NULL OR p_cable_type NOT IN
       ('OUTSIDE_PLANT','INSIDE_PLANT','DROP','FEEDER','DISTRIBUTION','PATCH_CORD','OTHER') OR
     p_cable_code IS NULL OR length(btrim(p_cable_code)) NOT BETWEEN 1 AND 64 OR
     p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 200 OR
     jsonb_typeof(COALESCE(p_specifications,'{}'::jsonb))<>'object' OR
     octet_length(COALESCE(p_specifications,'{}'::jsonb)::text)>8192 OR
     jsonb_typeof(COALESCE(p_provenance,'{}'::jsonb))<>'object' OR
     octet_length(COALESCE(p_provenance,'{}'::jsonb)::text)>8192 THEN
    RAISE EXCEPTION 'cable fields are invalid' USING ERRCODE='22023';
  END IF;
  v_route:=fiber._assert_geojson_route(p_route);
  v_place_ref:=fiber._create_place_reference(p_tenant_id,p_principal_id,p_place_id);
  v_support_version:=fiber._validate_support_reference(
    p_tenant_id,p_principal_id,p_support_asset_id,p_request_id);
  INSERT INTO fiber.cable(tenant_id,cable_code,cable_code_key,name,cable_type,route,
    place_reference_id,place_id,support_asset_id,support_asset_row_version,
    specifications,provenance,created_by_ref,updated_by_ref)
  VALUES (p_tenant_id,btrim(p_cable_code),lower(btrim(p_cable_code)),btrim(p_name),p_cable_type,
    v_route,v_place_ref,p_place_id,p_support_asset_id,v_support_version,
    COALESCE(p_specifications,'{}'::jsonb),COALESCE(p_provenance,'{}'::jsonb),
    p_principal_id,p_principal_id)
  RETURNING * INTO v_row;
  RETURN v_row;
END
$$;

CREATE FUNCTION fiber._insert_cable_inventory_rows(
  p_tenant_id uuid,p_cable_id uuid,p_inventory jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_tube jsonb; v_strand jsonb; v_tube_id uuid; v_strand_id uuid;
        v_tube_number text; v_tube_key text; v_strand_number text; v_strand_key text;
        v_tube_color text; v_strand_color text; v_fiber_type text;
        v_tube_count integer:=0; v_strand_count integer:=0;
        v_items jsonb:='[]'::jsonb; v_strands jsonb; v_ends jsonb;
BEGIN
  IF p_inventory IS NULL OR jsonb_typeof(p_inventory)<>'array' OR jsonb_array_length(p_inventory)<1 OR
     jsonb_array_length(p_inventory)>500 THEN
    RAISE EXCEPTION 'inventory batch must contain 1 to 500 tubes' USING ERRCODE='22023';
  END IF;
  FOR v_tube IN SELECT value FROM jsonb_array_elements(p_inventory)
  LOOP
    IF jsonb_typeof(v_tube)<>'object' OR EXISTS(
      SELECT 1 FROM jsonb_object_keys(v_tube) k WHERE k NOT IN ('tubeNumber','color','provenance','strands')) OR
      jsonb_typeof(v_tube->'strands')<>'array' OR jsonb_array_length(v_tube->'strands')<1 THEN
      RAISE EXCEPTION 'tube inventory item is invalid' USING ERRCODE='22023';
    END IF;
    v_tube_number:=btrim(v_tube->>'tubeNumber');
    v_tube_key:=lower(v_tube_number);
    v_tube_color:=NULLIF(btrim(v_tube->>'color'),'');
    IF v_tube_number IS NULL OR length(v_tube_number) NOT BETWEEN 1 AND 64 OR
       v_tube_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$' OR
       (v_tube_color IS NOT NULL AND length(v_tube_color)>32) OR
       jsonb_typeof(COALESCE(v_tube->'provenance','{}'::jsonb))<>'object' THEN
      RAISE EXCEPTION 'tube number, color, or provenance is invalid' USING ERRCODE='22023';
    END IF;
    INSERT INTO fiber.tube(tenant_id,cable_id,tube_number,tube_number_key,color,provenance)
    VALUES(p_tenant_id,p_cable_id,v_tube_number,v_tube_key,v_tube_color,
      COALESCE(v_tube->'provenance','{}'::jsonb))
    RETURNING id INTO v_tube_id;
    v_tube_count:=v_tube_count+1;
    v_strands:='[]'::jsonb;
    FOR v_strand IN SELECT value FROM jsonb_array_elements(v_tube->'strands')
    LOOP
      IF jsonb_typeof(v_strand)<>'object' OR EXISTS(
        SELECT 1 FROM jsonb_object_keys(v_strand) k
         WHERE k NOT IN ('strandNumber','color','fiberType','provenance')) THEN
        RAISE EXCEPTION 'strand inventory item is invalid' USING ERRCODE='22023';
      END IF;
      v_strand_number:=btrim(v_strand->>'strandNumber');
      v_strand_key:=lower(v_strand_number);
      v_strand_color:=NULLIF(btrim(v_strand->>'color'),'');
      v_fiber_type:=COALESCE(v_strand->>'fiberType','UNKNOWN');
      IF v_strand_number IS NULL OR length(v_strand_number) NOT BETWEEN 1 AND 64 OR
         v_strand_key !~ '^[a-z0-9][a-z0-9._-]{0,63}$' OR
         (v_strand_color IS NOT NULL AND length(v_strand_color)>32) OR
         v_fiber_type NOT IN ('SINGLE_MODE','MULTI_MODE','UNKNOWN') OR
         jsonb_typeof(COALESCE(v_strand->'provenance','{}'::jsonb))<>'object' THEN
        RAISE EXCEPTION 'strand number, color, fiber type, or provenance is invalid' USING ERRCODE='22023';
      END IF;
      INSERT INTO fiber.strand(tenant_id,cable_id,tube_id,strand_number,strand_number_key,
        color,fiber_type,provenance)
      VALUES(p_tenant_id,p_cable_id,v_tube_id,v_strand_number,v_strand_key,v_strand_color,
        v_fiber_type,COALESCE(v_strand->'provenance','{}'::jsonb))
      RETURNING id INTO v_strand_id;
      SELECT jsonb_agg(jsonb_build_object('strandEndId',e.id,'endCode',e.end_code) ORDER BY e.end_code)
        INTO v_ends FROM fiber.strand_end e WHERE e.tenant_id=p_tenant_id AND e.strand_id=v_strand_id;
      v_strands:=v_strands||jsonb_build_array(jsonb_build_object('strandId',v_strand_id,
        'strandNumber',v_strand_number,'color',v_strand_color,'fiberType',v_fiber_type,
        'rowVersion',(SELECT s.row_version FROM fiber.strand s WHERE s.tenant_id=p_tenant_id AND s.id=v_strand_id),
        'ends',COALESCE(v_ends,'[]'::jsonb)));
      v_strand_count:=v_strand_count+1;
      IF v_tube_count+v_strand_count>500 THEN
        RAISE EXCEPTION 'inventory batch exceeds 500 total tubes and strands' USING ERRCODE='22023';
      END IF;
    END LOOP;
    v_items:=v_items||jsonb_build_array(jsonb_build_object('tubeId',v_tube_id,
      'tubeNumber',v_tube_number,'color',v_tube_color,'strands',v_strands));
  END LOOP;
  RETURN jsonb_build_object('tubes',v_items,'tubeCount',v_tube_count,'strandCount',v_strand_count);
END
$$;

CREATE FUNCTION fiber.create_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_key text,p_hash bytea,
  p_cable_code text,p_name text,p_cable_type text,p_route jsonb,p_place_id uuid,
  p_support_asset_id uuid,p_specifications jsonb,p_provenance jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_replay uuid; v_row fiber.cable; v_replayed boolean:=false;
        v_route_name text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables';
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.create');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route_name,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    SELECT c.* INTO v_row FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=v_replay;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent cable missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
    v_row:=fiber._insert_cable_row(p_tenant_id,p_principal_id,p_request_id,p_cable_code,
      p_name,p_cable_type,p_route,p_place_id,p_support_asset_id,p_specifications,p_provenance);
    PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
      'fiber.cable.created','plant.changed.v1',ARRAY['cableCode','name','cableType','route','placeId','supportAssetId'],
      jsonb_build_object('cableId',v_row.id,'cableCode',v_row.cable_code,'cableType',v_row.cable_type));
    PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route_name,p_key,201,v_row.id);
  END IF;
  RETURN fiber._cable_json(p_tenant_id,v_row.id)||jsonb_build_object('replayed',v_replayed);
END
$$;

CREATE FUNCTION fiber.update_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_cable_code text,p_name text,p_cable_type text,p_route jsonb,p_place_id uuid,
  p_support_asset_id uuid,p_specifications jsonb,p_provenance jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row fiber.cable; v_route public.geography; v_place_ref uuid; v_support_version bigint;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.update');
  SELECT c.* INTO v_row FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'retired cable is immutable' USING ERRCODE='23514'; END IF;
  IF p_cable_type IS NULL OR p_cable_type NOT IN ('OUTSIDE_PLANT','INSIDE_PLANT','DROP','FEEDER','DISTRIBUTION','PATCH_CORD','OTHER') OR
     p_cable_code IS NULL OR length(btrim(p_cable_code)) NOT BETWEEN 1 AND 64 OR
     p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 200 OR
     jsonb_typeof(COALESCE(p_specifications,'{}'::jsonb))<>'object' OR
     jsonb_typeof(COALESCE(p_provenance,'{}'::jsonb))<>'object' THEN
    RAISE EXCEPTION 'cable fields are invalid' USING ERRCODE='22023';
  END IF;
  v_route:=fiber._assert_geojson_route(p_route);
  IF p_place_id IS NOT NULL AND p_place_id IS NOT DISTINCT FROM v_row.place_id THEN
    v_place_ref:=v_row.place_reference_id;
  ELSE
    v_place_ref:=fiber._create_place_reference(p_tenant_id,p_principal_id,p_place_id);
  END IF;
  IF p_support_asset_id IS NOT NULL AND p_support_asset_id IS NOT DISTINCT FROM v_row.support_asset_id THEN
    v_support_version:=v_row.support_asset_row_version;
  ELSE
    v_support_version:=fiber._validate_support_reference(p_tenant_id,p_principal_id,p_support_asset_id,p_request_id);
  END IF;
  UPDATE fiber.cable SET cable_code=btrim(p_cable_code),cable_code_key=lower(btrim(p_cable_code)),
    name=btrim(p_name),cable_type=p_cable_type,route=v_route,place_reference_id=v_place_ref,
    place_id=p_place_id,support_asset_id=p_support_asset_id,support_asset_row_version=v_support_version,
    specifications=COALESCE(p_specifications,'{}'::jsonb),provenance=COALESCE(p_provenance,'{}'::jsonb),
    row_version=row_version+1,updated_by_ref=p_principal_id,updated_at=pg_catalog.clock_timestamp()
   WHERE tenant_id=p_tenant_id AND id=p_cable_id RETURNING * INTO v_row;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
    'fiber.cable.updated','plant.changed.v1',ARRAY['cableCode','name','cableType','route','placeId','supportAssetId'],
    jsonb_build_object('cableId',v_row.id,'cableCode',v_row.cable_code,'cableType',v_row.cable_type));
  RETURN fiber._cable_json(p_tenant_id,v_row.id);
END
$$;

CREATE FUNCTION fiber.retire_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row fiber.cable; v_replay uuid; v_replayed boolean:=false;
        v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/retire';
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,200);
  IF v_replay IS NOT NULL THEN
    SELECT c.* INTO v_row FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=v_replay;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent cable missing' USING ERRCODE='P0002'; END IF;
    v_replayed:=true;
  ELSE
    SELECT c.* INTO v_row FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF v_row.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
    IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'cable is already retired' USING ERRCODE='23514'; END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
      RAISE EXCEPTION 'retirement reason is required' USING ERRCODE='22023';
    END IF;
    UPDATE fiber.cable SET status='RETIRED',retired_at=pg_catalog.clock_timestamp(),
      retirement_reason=btrim(p_reason),row_version=row_version+1,
      updated_by_ref=p_principal_id,updated_at=pg_catalog.clock_timestamp()
     WHERE tenant_id=p_tenant_id AND id=p_cable_id RETURNING * INTO v_row;
    PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_row.id,v_row.row_version,
      'fiber.cable.retired','plant.changed.v1',ARRAY['status','retiredAt','retirementReason'],
      jsonb_build_object('cableId',v_row.id,'status',v_row.status,'reason',v_row.retirement_reason));
    PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,200,v_row.id);
  END IF;
  RETURN fiber._cable_json(p_tenant_id,v_row.id)||jsonb_build_object('replayed',v_replayed);
END
$$;

CREATE FUNCTION fiber.create_cable_inventory(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_inventory jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_cable fiber.cable; v_inserted jsonb;
        v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/inventory';
        v_replay uuid;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.create');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_replay),'replayed',true);
  END IF;
  SELECT c.* INTO v_cable FROM fiber.cable c
   WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_cable.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_cable.status='RETIRED' THEN RAISE EXCEPTION 'retired cable is immutable' USING ERRCODE='23514'; END IF;
  v_inserted:=fiber._insert_cable_inventory_rows(p_tenant_id,p_cable_id,p_inventory);
  UPDATE fiber.cable SET row_version=row_version+1,updated_by_ref=p_principal_id,
    updated_at=pg_catalog.clock_timestamp()
   WHERE tenant_id=p_tenant_id AND id=p_cable_id RETURNING * INTO v_cable;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_cable.id,v_cable.row_version,
    'fiber.inventory.batch_created','plant.changed.v1',ARRAY['tubes','strands'],
    jsonb_build_object('cableId',p_cable_id,'tubeCount',v_inserted->'tubeCount',
      'strandCount',v_inserted->'strandCount'));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,p_cable_id);
  RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,p_cable_id),
    'tubes',v_inserted->'tubes','replayed',false);
END
$$;

CREATE FUNCTION fiber.replace_strand(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_strand_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_tube_id uuid,p_strand_number text,p_color text,p_fiber_type text,
  p_provenance jsonb,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_old fiber.strand; v_new fiber.strand; v_operation uuid:=extensions.gen_random_uuid();
        v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/strands/'||p_strand_id||'/replace';
        v_replay uuid;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    RETURN jsonb_build_object('strand',fiber.get_strand(p_tenant_id,p_principal_id,v_replay),
      'predecessorStrandId',p_strand_id,'replayed',true);
  END IF;
  SELECT s.* INTO v_old FROM fiber.strand s
   WHERE s.tenant_id=p_tenant_id AND s.id=p_strand_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_old.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF v_old.status<>'ACTIVE' OR EXISTS(
    SELECT 1 FROM fiber.strand_replacement r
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
  INSERT INTO fiber.strand(tenant_id,cable_id,tube_id,strand_number,strand_number_key,
    color,fiber_type,provenance)
  VALUES(p_tenant_id,v_old.cable_id,p_tube_id,btrim(p_strand_number),lower(btrim(p_strand_number)),
    NULLIF(btrim(p_color),''),p_fiber_type,COALESCE(p_provenance,'{}'::jsonb))
  RETURNING * INTO v_new;
  UPDATE fiber.strand SET status='RETIRED',row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=p_strand_id RETURNING * INTO v_old;
  INSERT INTO fiber.strand_replacement(tenant_id,predecessor_strand_id,successor_strand_id,
    reason,operation_id,actor_ref)
  VALUES(p_tenant_id,p_strand_id,v_new.id,btrim(p_reason),v_operation,p_principal_id);
  UPDATE fiber.cable SET row_version=row_version+1,updated_by_ref=p_principal_id,
    updated_at=pg_catalog.clock_timestamp()
   WHERE tenant_id=p_tenant_id AND id=v_old.cable_id;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_old.id,v_old.row_version,
    'fiber.strand.replaced','plant.changed.v1',ARRAY['status','successorStrandId'],
    jsonb_build_object('strandId',p_strand_id,'successorStrandId',v_new.id,'operationId',v_operation));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,v_new.id);
  RETURN jsonb_build_object('strand',fiber.get_strand(p_tenant_id,p_principal_id,v_new.id),
    'predecessorStrandId',p_strand_id,'operationId',v_operation,'replayed',false);
END
$$;

CREATE FUNCTION fiber.list_tubes(p_tenant_id uuid,p_principal_id uuid,p_cable_id uuid,
  p_limit integer,p_after uuid)
RETURNS TABLE(resource jsonb,last_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.read');
  IF p_limit<1 OR p_limit>200 THEN RAISE EXCEPTION 'invalid page limit' USING ERRCODE='22023'; END IF;
  IF NOT EXISTS(SELECT 1 FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id) THEN
    RAISE EXCEPTION 'cable not found' USING ERRCODE='P0002';
  END IF;
  RETURN QUERY SELECT jsonb_build_object('tubeId',t.id,'cableId',t.cable_id,
    'tubeNumber',t.tube_number,'color',t.color,'rowVersion',t.row_version,
    'strandCount',(SELECT count(*)::integer FROM fiber.strand s WHERE s.tenant_id=t.tenant_id AND s.tube_id=t.id)),t.id
   FROM fiber.tube t WHERE t.tenant_id=p_tenant_id AND t.cable_id=p_cable_id
     AND (p_after IS NULL OR t.id>p_after)
   ORDER BY t.id LIMIT p_limit+1;
END
$$;

CREATE FUNCTION fiber.list_strands(p_tenant_id uuid,p_principal_id uuid,p_cable_id uuid,p_tube_id uuid,p_limit integer,p_after uuid)
RETURNS TABLE(resource jsonb,last_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.read');
  IF p_limit<1 OR p_limit>200 THEN RAISE EXCEPTION 'invalid page limit' USING ERRCODE='22023'; END IF;
  IF NOT EXISTS(SELECT 1 FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id) THEN
    RAISE EXCEPTION 'cable not found' USING ERRCODE='P0002';
  END IF;
  IF p_tube_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM fiber.tube t WHERE t.tenant_id=p_tenant_id AND t.id=p_tube_id AND t.cable_id=p_cable_id) THEN
    RAISE EXCEPTION 'tube not found' USING ERRCODE='P0002';
  END IF;
  RETURN QUERY SELECT jsonb_build_object('strandId',s.id,'tenantId',s.tenant_id,'cableId',s.cable_id,
    'tubeId',s.tube_id,'tubeNumber',t.tube_number,'strandNumber',s.strand_number,'color',s.color,
    'fiberType',s.fiber_type,'status',s.status,'rowVersion',s.row_version,
    'predecessorStrandId',(SELECT r.predecessor_strand_id FROM fiber.strand_replacement r
      WHERE r.tenant_id=s.tenant_id AND r.successor_strand_id=s.id),
    'successorStrandId',(SELECT r.successor_strand_id FROM fiber.strand_replacement r
      WHERE r.tenant_id=s.tenant_id AND r.predecessor_strand_id=s.id),
    'ends',
    (SELECT jsonb_agg(jsonb_build_object('strandEndId',e.id,'endCode',e.end_code) ORDER BY e.end_code)
       FROM fiber.strand_end e WHERE e.tenant_id=s.tenant_id AND e.strand_id=s.id)),s.id
   FROM fiber.strand s JOIN fiber.tube t ON t.tenant_id=s.tenant_id AND t.id=s.tube_id
   WHERE s.tenant_id=p_tenant_id AND s.cable_id=p_cable_id AND (p_tube_id IS NULL OR s.tube_id=p_tube_id)
     AND (p_after IS NULL OR s.id>p_after)
   ORDER BY s.id LIMIT p_limit+1;
END
$$;

CREATE FUNCTION fiber.get_strand(p_tenant_id uuid,p_principal_id uuid,p_strand_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.read');
  RETURN (SELECT jsonb_build_object('strandId',s.id,'tenantId',s.tenant_id,'cableId',s.cable_id,
    'tubeId',s.tube_id,'tubeNumber',t.tube_number,'strandNumber',s.strand_number,'color',s.color,
    'fiberType',s.fiber_type,'status',s.status,'rowVersion',s.row_version,
    'predecessorStrandId',(SELECT r.predecessor_strand_id FROM fiber.strand_replacement r
      WHERE r.tenant_id=s.tenant_id AND r.successor_strand_id=s.id),
    'successorStrandId',(SELECT r.successor_strand_id FROM fiber.strand_replacement r
      WHERE r.tenant_id=s.tenant_id AND r.predecessor_strand_id=s.id),
    'ends',
    (SELECT jsonb_agg(jsonb_build_object('strandEndId',e.id,'endCode',e.end_code) ORDER BY e.end_code)
       FROM fiber.strand_end e WHERE e.tenant_id=s.tenant_id AND e.strand_id=s.id))
    FROM fiber.strand s JOIN fiber.tube t ON t.tenant_id=s.tenant_id AND t.id=s.tube_id
   WHERE s.tenant_id=p_tenant_id AND s.id=p_strand_id);
END
$$;

CREATE FUNCTION fiber._create_strand_ends()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  INSERT INTO fiber.strand_end(tenant_id,cable_id,tube_id,strand_id,end_code)
  VALUES (NEW.tenant_id,NEW.cable_id,NEW.tube_id,NEW.id,'A'),
         (NEW.tenant_id,NEW.cable_id,NEW.tube_id,NEW.id,'B');
  RETURN NEW;
END
$$;
CREATE TRIGGER strand_create_ends AFTER INSERT ON fiber.strand
FOR EACH ROW EXECUTE FUNCTION fiber._create_strand_ends();

CREATE FUNCTION fiber.guard_inventory_history_immutable()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
  RAISE EXCEPTION 'D05 inventory identity and replacement history are immutable' USING ERRCODE='42501';
END
$$;
CREATE TRIGGER plant_location_reference_immutable_guard BEFORE UPDATE OR DELETE ON fiber.plant_location_reference
FOR EACH ROW EXECUTE FUNCTION fiber.guard_inventory_history_immutable();
CREATE TRIGGER cable_replacement_immutable_guard BEFORE UPDATE OR DELETE ON fiber.cable_replacement
FOR EACH ROW EXECUTE FUNCTION fiber.guard_inventory_history_immutable();
CREATE TRIGGER strand_replacement_immutable_guard BEFORE UPDATE OR DELETE ON fiber.strand_replacement
FOR EACH ROW EXECUTE FUNCTION fiber.guard_inventory_history_immutable();
CREATE TRIGGER strand_end_immutable_guard BEFORE UPDATE OR DELETE ON fiber.strand_end
FOR EACH ROW EXECUTE FUNCTION fiber.guard_inventory_history_immutable();

CREATE FUNCTION fiber._retire_replaced_cable(p_tenant_id uuid,p_principal_id uuid,p_cable_id uuid,
  p_reason text,p_operation_id uuid,p_request_id text)
RETURNS fiber.cable
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row fiber.cable;
BEGIN
  SELECT c.* INTO v_row FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'cable not found' USING ERRCODE='P0002'; END IF;
  IF v_row.status='RETIRED' THEN RAISE EXCEPTION 'cable is already retired' USING ERRCODE='23514'; END IF;
  UPDATE fiber.cable SET status='RETIRED',retired_at=pg_catalog.clock_timestamp(),
    retirement_reason=p_reason,row_version=row_version+1,updated_by_ref=p_principal_id,
    updated_at=pg_catalog.clock_timestamp()
   WHERE tenant_id=p_tenant_id AND id=p_cable_id RETURNING * INTO v_row;
  RETURN v_row;
END
$$;

CREATE FUNCTION fiber.replace_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_successor jsonb,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_old fiber.cable; v_new fiber.cable; v_new_id uuid; v_operation uuid:=extensions.gen_random_uuid();
        v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/replace';
        v_replay uuid; v_code text; v_name text; v_type text; v_inventory jsonb;
        v_route_json jsonb; v_place_id uuid; v_support_id uuid; v_specs jsonb; v_provenance jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_successor IS NULL OR jsonb_typeof(p_successor)<>'object' OR EXISTS(SELECT 1 FROM jsonb_object_keys(p_successor) k
    WHERE k NOT IN ('cableCode','name','cableType','route','placeId','supportAssetId','specifications','provenance','inventory')) OR
    p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'cable replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_replay),'replayed',true);
  END IF;
  SELECT c.* INTO v_old FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_old.row_version<>p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE='40001'; END IF;
  IF EXISTS(SELECT 1 FROM fiber.cable_replacement r WHERE r.tenant_id=p_tenant_id AND r.predecessor_cable_id=p_cable_id) THEN
    RAISE EXCEPTION 'cable already has a successor' USING ERRCODE='23514';
  END IF;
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
      updated_at=pg_catalog.clock_timestamp()
     WHERE tenant_id=p_tenant_id AND id=v_new_id RETURNING * INTO v_new;
  END IF;
  INSERT INTO fiber.cable_replacement(tenant_id,predecessor_cable_id,successor_cable_id,
    reason,operation_id,actor_ref)
  VALUES(p_tenant_id,p_cable_id,v_new_id,btrim(p_reason),v_operation,p_principal_id);
  v_old:=fiber._retire_replaced_cable(p_tenant_id,p_principal_id,p_cable_id,btrim(p_reason),v_operation,p_request_id);
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_cable_id,v_old.row_version,
    'fiber.cable.replaced','plant.changed.v1',ARRAY['status','successorCableId'],
    jsonb_build_object('cableId',p_cable_id,'successorCableId',v_new_id,'operationId',v_operation));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,v_new_id);
  RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_new_id),
    'predecessorCableId',p_cable_id,'operationId',v_operation,
    'inventory',COALESCE(v_inventory->'tubes','[]'::jsonb),'replayed',false);
END
$$;

-- All D05 functions are owned by the non-login command role; the schema owner
-- retains DDL ownership and the D05 runtime gets only published API contracts.
ALTER FUNCTION fiber._assert_geojson_route(jsonb) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._cable_json(uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._record_change(uuid,uuid,text,uuid,bigint,text,text,text[],jsonb) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._reserve_command(uuid,uuid,text,text,bytea,integer) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._create_place_reference(uuid,uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._validate_support_reference(uuid,uuid,uuid,text) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._insert_cable_row(uuid,uuid,text,text,text,text,jsonb,uuid,uuid,jsonb,jsonb) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._insert_cable_inventory_rows(uuid,uuid,jsonb) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._create_strand_ends() OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.guard_inventory_history_immutable() OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._retire_replaced_cable(uuid,uuid,uuid,text,uuid,text) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.list_cables(uuid,uuid,text,text,text,uuid,uuid,double precision,double precision,
  double precision,double precision,integer,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.get_cable(uuid,uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.create_cable(uuid,uuid,text,text,bytea,text,text,text,jsonb,uuid,uuid,jsonb,jsonb)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.update_cable(uuid,uuid,text,uuid,bigint,text,text,text,jsonb,uuid,uuid,jsonb,jsonb)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.create_cable_inventory(uuid,uuid,text,uuid,bigint,text,bytea,jsonb)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.list_tubes(uuid,uuid,uuid,integer,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.list_strands(uuid,uuid,uuid,uuid,integer,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.get_strand(uuid,uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text) OWNER TO fm_d05_command_owner;

SET LOCAL ROLE fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber._assert_geojson_route(jsonb),
  fiber._cable_json(uuid,uuid),
  fiber._record_change(uuid,uuid,text,uuid,bigint,text,text,text[],jsonb),
  fiber._reserve_command(uuid,uuid,text,text,bytea,integer),
  fiber._create_place_reference(uuid,uuid,uuid),
  fiber._validate_support_reference(uuid,uuid,uuid,text),
  fiber._insert_cable_row(uuid,uuid,text,text,text,text,jsonb,uuid,uuid,jsonb,jsonb),
  fiber._insert_cable_inventory_rows(uuid,uuid,jsonb),
  fiber._create_strand_ends(),
  fiber.guard_inventory_history_immutable(),
  fiber._retire_replaced_cable(uuid,uuid,uuid,text,uuid,text)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber._assert_geojson_route(jsonb),
  fiber._cable_json(uuid,uuid),
  fiber._record_change(uuid,uuid,text,uuid,bigint,text,text,text[],jsonb),
  fiber._reserve_command(uuid,uuid,text,text,bytea,integer),
  fiber._create_place_reference(uuid,uuid,uuid),
  fiber._validate_support_reference(uuid,uuid,uuid,text),
  fiber._insert_cable_row(uuid,uuid,text,text,text,text,jsonb,uuid,uuid,jsonb,jsonb),
  fiber._insert_cable_inventory_rows(uuid,uuid,jsonb),
  fiber._create_strand_ends(),
  fiber.guard_inventory_history_immutable(),
  fiber._retire_replaced_cable(uuid,uuid,uuid,text,uuid,text)
  TO fm_d05_command_owner;
RESET ROLE;

REVOKE ALL ON FUNCTION fiber.list_cables(uuid,uuid,text,text,text,uuid,uuid,
  double precision,double precision,double precision,double precision,integer,uuid),
  fiber.get_cable(uuid,uuid,uuid),
  fiber.create_cable(uuid,uuid,text,text,bytea,text,text,text,jsonb,uuid,uuid,jsonb,jsonb),
  fiber.update_cable(uuid,uuid,text,uuid,bigint,text,text,text,jsonb,uuid,uuid,jsonb,jsonb),
  fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text),
  fiber.create_cable_inventory(uuid,uuid,text,uuid,bigint,text,bytea,jsonb),
  fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text),
  fiber.list_tubes(uuid,uuid,uuid,integer,uuid),fiber.list_strands(uuid,uuid,uuid,uuid,integer,uuid),
  fiber.get_strand(uuid,uuid,uuid),
  fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)
  FROM PUBLIC, fm_api_login, fm_d05_runtime;

GRANT EXECUTE ON FUNCTION fiber.list_cables(uuid,uuid,text,text,text,uuid,uuid,
  double precision,double precision,double precision,double precision,integer,uuid),
  fiber.get_cable(uuid,uuid,uuid),
  fiber.create_cable(uuid,uuid,text,text,bytea,text,text,text,jsonb,uuid,uuid,jsonb,jsonb),
  fiber.update_cable(uuid,uuid,text,uuid,bigint,text,text,text,jsonb,uuid,uuid,jsonb,jsonb),
  fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text),
  fiber.create_cable_inventory(uuid,uuid,text,uuid,bigint,text,bytea,jsonb),
  fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text),
  fiber.list_tubes(uuid,uuid,uuid,integer,uuid),fiber.list_strands(uuid,uuid,uuid,uuid,integer,uuid),
  fiber.get_strand(uuid,uuid,uuid),
  fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)
  TO fm_d05_runtime;

REVOKE CREATE ON SCHEMA fiber FROM fm_d05_command_owner;

-- Forward-only migration. Operational history is never deleted by this migration.
