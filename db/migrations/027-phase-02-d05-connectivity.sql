-- Up Migration
-- P02-M3 typed connectivity endpoints, temporal claims, occupancy and splice metadata.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d05_runtime') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d05_command_owner') THEN
    RAISE EXCEPTION 'Phase 02 D05 roles are missing; run the controlled role bootstrap first';
  END IF;
END
$$;

CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public;
GRANT CREATE ON SCHEMA fiber TO fm_d05_command_owner;
GRANT USAGE ON SCHEMA physical TO fm_d05_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.get_port(uuid,uuid,uuid),
  physical.get_equipment(uuid,uuid,uuid),
  physical.validate_port_for_connectivity(uuid,uuid,uuid,bigint),
  physical.mark_connectivity_reference(uuid,uuid,text,uuid,bigint,text),
  physical.register_connectivity_clearance(uuid,uuid,text,uuid,text,bigint,uuid,bytea,timestamptz),
  physical.coordinated_port_lifecycle(uuid,uuid,text,uuid,bigint,text,uuid,text,uuid,bytea),
  physical.coordinated_equipment_lifecycle(uuid,uuid,text,uuid,bigint,text,uuid,text,uuid,bytea),
  physical.coordinated_equipment_installation(uuid,uuid,text,uuid,bigint,uuid,text,uuid,bytea,text,bytea,uuid,timestamptz,text),
  physical.list_ports(uuid,uuid,uuid)
  TO fm_d05_command_owner;
RESET ROLE;

GRANT CREATE ON SCHEMA physical TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
CREATE FUNCTION physical.lock_port_for_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_port_id uuid,p_expected_version bigint
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_equipment_id uuid; v_port physical.physical_port;
  v_equipment physical.equipment; v_validation jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'physical_port.read');
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'equipment.read');
  IF p_expected_version IS NULL OR p_expected_version<1 THEN
    RAISE EXCEPTION 'physical port version is required' USING ERRCODE='40001';
  END IF;
  SELECT p.equipment_id INTO v_equipment_id FROM physical.physical_port p
    WHERE p.tenant_id=p_tenant_id AND p.id=p_port_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'physical port is unavailable' USING ERRCODE='23503'; END IF;
  -- L2 D04 target order is equipment followed by port.
  SELECT e.* INTO v_equipment FROM physical.equipment e
    WHERE e.tenant_id=p_tenant_id AND e.id=v_equipment_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'physical equipment is unavailable' USING ERRCODE='23503'; END IF;
  SELECT p.* INTO v_port FROM physical.physical_port p
    WHERE p.tenant_id=p_tenant_id AND p.id=p_port_id FOR UPDATE;
  IF NOT FOUND OR v_port.equipment_id<>v_equipment_id THEN
    RAISE EXCEPTION 'physical port association changed' USING ERRCODE='PT412';
  END IF;
  IF v_port.row_version<>p_expected_version THEN
    RAISE EXCEPTION 'physical port version is stale' USING ERRCODE='PT412';
  END IF;
  IF v_port.lifecycle<>'ACTIVE' OR v_port.port_type<>'OPTICAL' OR
     v_equipment.lifecycle<>'INSTALLED' THEN
    RAISE EXCEPTION 'physical port is unavailable for connectivity' USING ERRCODE='23503';
  END IF;
  v_validation:=physical.validate_port_for_connectivity(
    p_tenant_id,p_principal_id,p_port_id,p_expected_version);
  IF COALESCE((v_validation->>'eligible')::boolean,false) IS NOT TRUE THEN
    RAISE EXCEPTION 'physical port is unavailable for connectivity' USING ERRCODE='23503';
  END IF;
END
$$;
ALTER FUNCTION physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint)
  OWNER TO fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint)
  FROM PUBLIC,fm_api_login,fm_d04_runtime,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint)
  TO fm_d05_command_owner;
CREATE FUNCTION physical.lock_equipment_for_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_equipment_id uuid,p_expected_version bigint
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_equipment physical.equipment; v_ports jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'equipment.read');
  SELECT e.* INTO v_equipment FROM physical.equipment e
   WHERE e.tenant_id=p_tenant_id AND e.id=p_equipment_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'physical equipment is unavailable' USING ERRCODE='23503'; END IF;
  IF v_equipment.row_version<>p_expected_version THEN
    RAISE EXCEPTION 'physical equipment version is stale' USING ERRCODE='PT412';
  END IF;
  PERFORM 1 FROM physical.physical_port p
   WHERE p.tenant_id=p_tenant_id AND p.equipment_id=p_equipment_id
   ORDER BY p.id FOR UPDATE;
  SELECT COALESCE(jsonb_agg(physical._port_json(p) ORDER BY p.id),'[]'::jsonb)
    INTO v_ports FROM physical.physical_port p
   WHERE p.tenant_id=p_tenant_id AND p.equipment_id=p_equipment_id;
  RETURN jsonb_build_object('equipment',physical._equipment_json(v_equipment),'ports',v_ports);
END
$$;
ALTER FUNCTION physical.lock_equipment_for_connectivity(uuid,uuid,uuid,bigint)
  OWNER TO fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.lock_equipment_for_connectivity(uuid,uuid,uuid,bigint)
  FROM PUBLIC,fm_api_login,fm_d04_runtime,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION physical.lock_equipment_for_connectivity(uuid,uuid,uuid,bigint)
  TO fm_d05_command_owner;
RESET ROLE;

CREATE FUNCTION physical.guard_d05_clearance_issue_context() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
BEGIN
  IF NULLIF(pg_catalog.current_setting('role',true),'none') IS DISTINCT FROM 'fm_d05_runtime' THEN
    RAISE EXCEPTION 'connectivity clearance requires the D05 coordinator'
      USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION physical.guard_d05_clearance_issue_context() FROM PUBLIC,fm_api_login,fm_d04_runtime;
CREATE TRIGGER connectivity_clearance_d05_context_guard
  BEFORE INSERT ON physical.connectivity_clearance
  FOR EACH ROW EXECUTE FUNCTION physical.guard_d05_clearance_issue_context();

CREATE FUNCTION physical.guard_referenceable_asset_mutation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_old jsonb:=pg_catalog.to_jsonb(OLD); v_new jsonb:=pg_catalog.to_jsonb(NEW);
BEGIN
  IF v_old->>'connectivity_state'='REFERENCEABLE' AND
     NULLIF(pg_catalog.current_setting('role',true),'none') IS DISTINCT FROM 'fm_d05_runtime' THEN
    IF (TG_TABLE_NAME='physical_port' AND (
          v_new->'port_key' IS DISTINCT FROM v_old->'port_key' OR
          v_new->'label' IS DISTINCT FROM v_old->'label' OR
          v_new->'port_type' IS DISTINCT FROM v_old->'port_type' OR
          v_new->'connector' IS DISTINCT FROM v_old->'connector' OR
          v_new->'direction' IS DISTINCT FROM v_old->'direction' OR
          v_new->'fiber_mode' IS DISTINCT FROM v_old->'fiber_mode' OR
          v_new->'wavelength_nm' IS DISTINCT FROM v_old->'wavelength_nm' OR
          v_new->'reach_m' IS DISTINCT FROM v_old->'reach_m' OR
          v_new->'optical_provenance' IS DISTINCT FROM v_old->'optical_provenance' OR
          v_new->'lifecycle' IS DISTINCT FROM v_old->'lifecycle')) OR
       (TG_TABLE_NAME='equipment' AND (
          v_new->'display_name' IS DISTINCT FROM v_old->'display_name' OR
          v_new->'manufacturer' IS DISTINCT FROM v_old->'manufacturer' OR
          v_new->'model' IS DISTINCT FROM v_old->'model' OR
          v_new->'serial_number' IS DISTINCT FROM v_old->'serial_number' OR
          v_new->'asset_tag' IS DISTINCT FROM v_old->'asset_tag' OR
          v_new->'equipment_type_key' IS DISTINCT FROM v_old->'equipment_type_key' OR
          v_new->'equipment_type_version' IS DISTINCT FROM v_old->'equipment_type_version' OR
          v_new->'specifications' IS DISTINCT FROM v_old->'specifications' OR
          v_new->'lifecycle' IS DISTINCT FROM v_old->'lifecycle' OR
          v_new->'parent_equipment_id' IS DISTINCT FROM v_old->'parent_equipment_id')) THEN
      RAISE EXCEPTION 'referenced physical attributes require D05 coordination'
        USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION physical.guard_referenceable_asset_mutation() FROM PUBLIC,fm_api_login,fm_d04_runtime;
CREATE TRIGGER physical_port_referenceable_mutation_guard
  BEFORE UPDATE ON physical.physical_port
  FOR EACH ROW EXECUTE FUNCTION physical.guard_referenceable_asset_mutation();
CREATE TRIGGER equipment_referenceable_mutation_guard
  BEFORE UPDATE ON physical.equipment
  FOR EACH ROW EXECUTE FUNCTION physical.guard_referenceable_asset_mutation();

GRANT CREATE ON SCHEMA physical TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
CREATE FUNCTION physical.coordinated_port_attributes(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_port_id uuid,
  p_expected_version bigint,p_clearance_id uuid,p_operation_id uuid,p_affected_set_hash bytea,
  p_attributes jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_port jsonb;
BEGIN
  IF NULLIF(pg_catalog.current_setting('role',true),'none') IS DISTINCT FROM 'fm_d05_runtime' OR
     p_attributes IS NULL OR jsonb_typeof(p_attributes)<>'object' OR
     octet_length(p_attributes::text)>8192 OR NOT (p_attributes ?| ARRAY[
       'portKey','label','portType','connector','direction','fiberMode',
       'wavelengthNm','reachM','opticalProvenance']) OR EXISTS (
       SELECT 1 FROM jsonb_object_keys(p_attributes) k(key)
        WHERE key NOT IN ('portKey','label','portType','connector','direction','fiberMode',
          'wavelengthNm','reachM','opticalProvenance')) THEN
    RAISE EXCEPTION 'coordinated physical port update is invalid' USING ERRCODE='42501';
  END IF;
  PERFORM physical._assert_authorized(p_tenant_id,p_principal_id,'physical_port.update');
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_port IS NULL OR v_port->>'connectivityState'<>'REFERENCEABLE' THEN
    RAISE EXCEPTION 'physical port is unavailable for coordinated update' USING ERRCODE='P0002';
  END IF;
  PERFORM physical.consume_connectivity_clearance(p_tenant_id,p_principal_id,p_clearance_id,
    'PORT',p_port_id,'ATTRIBUTE_CHANGE',p_expected_version,p_operation_id,p_affected_set_hash);
  RETURN physical.update_port(p_tenant_id,p_principal_id,p_request_id,p_port_id,p_expected_version,
    COALESCE(p_attributes->>'portKey',v_port->>'portKey'),
    COALESCE(p_attributes->>'label',v_port->>'label'),
    COALESCE(p_attributes->>'portType',v_port->>'portType'),
    COALESCE(p_attributes->>'connector',v_port->>'connector'),
    COALESCE(p_attributes->>'direction',v_port->>'direction'),
    COALESCE(p_attributes->>'fiberMode',v_port->>'fiberMode'),
    CASE WHEN p_attributes ? 'wavelengthNm' THEN (p_attributes->>'wavelengthNm')::integer
      ELSE (v_port->>'wavelengthNm')::integer END,
    CASE WHEN p_attributes ? 'reachM' THEN (p_attributes->>'reachM')::integer
      ELSE (v_port->>'reachM')::integer END,
    COALESCE(p_attributes->>'opticalProvenance',v_port->>'opticalProvenance'));
END
$$;
REVOKE ALL ON FUNCTION physical.coordinated_port_attributes(
  uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb)
  FROM PUBLIC,fm_api_login,fm_d04_runtime,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION physical.coordinated_port_attributes(
  uuid,uuid,text,uuid,bigint,uuid,uuid,bytea,jsonb) TO fm_d05_command_owner;
RESET ROLE;
REVOKE CREATE ON SCHEMA physical FROM fm_d04_command_owner;

CREATE TABLE fiber.connection_endpoint (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  kind text NOT NULL CHECK (kind IN ('D04_PORT','STRAND_END')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,id,kind)
);

CREATE TABLE fiber.endpoint_port_ref (
  tenant_id uuid NOT NULL,
  endpoint_id uuid NOT NULL,
  endpoint_kind text NOT NULL DEFAULT 'D04_PORT' CHECK (endpoint_kind='D04_PORT'),
  physical_port_id uuid NOT NULL,
  d04_port_row_version bigint NOT NULL CHECK (d04_port_row_version > 0),
  d04_equipment_id uuid NOT NULL,
  d04_equipment_row_version bigint NOT NULL CHECK (d04_equipment_row_version > 0),
  d04_equipment_type_key text NOT NULL,
  d04_equipment_type_version bigint NOT NULL CHECK (d04_equipment_type_version > 0),
  d04_snapshot jsonb NOT NULL CHECK (jsonb_typeof(d04_snapshot)='object'),
  snapshot_hash bytea NOT NULL CHECK (octet_length(snapshot_hash)=32),
  captured_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,endpoint_id),
  UNIQUE (tenant_id,endpoint_id,physical_port_id),
  UNIQUE (tenant_id,physical_port_id),
  FOREIGN KEY (tenant_id,endpoint_id,endpoint_kind)
    REFERENCES fiber.connection_endpoint(tenant_id,id,kind) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,physical_port_id)
    REFERENCES physical.physical_port(tenant_id,id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.endpoint_strand_end_ref (
  tenant_id uuid NOT NULL,
  endpoint_id uuid NOT NULL,
  endpoint_kind text NOT NULL DEFAULT 'STRAND_END' CHECK (endpoint_kind='STRAND_END'),
  strand_end_id uuid NOT NULL,
  strand_id uuid NOT NULL,
  PRIMARY KEY (tenant_id,endpoint_id),
  UNIQUE (tenant_id,endpoint_id,strand_end_id),
  UNIQUE (tenant_id,strand_end_id),
  FOREIGN KEY (tenant_id,endpoint_id,endpoint_kind)
    REFERENCES fiber.connection_endpoint(tenant_id,id,kind) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,strand_end_id,strand_id)
    REFERENCES fiber.strand_end(tenant_id,id,strand_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.d04_reference_snapshot (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  physical_port_id uuid NOT NULL,
  d04_port_row_version bigint NOT NULL CHECK (d04_port_row_version>0),
  d04_equipment_id uuid NOT NULL,
  d04_equipment_row_version bigint NOT NULL CHECK (d04_equipment_row_version>0),
  equipment_type_key text NOT NULL,
  equipment_type_version bigint NOT NULL CHECK (equipment_type_version>0),
  snapshot_schema_version integer NOT NULL DEFAULT 1 CHECK (snapshot_schema_version=1),
  captured_at timestamptz NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_to timestamptz,
  snapshot_payload jsonb NOT NULL CHECK (jsonb_typeof(snapshot_payload)='object'),
  snapshot_hash bytea NOT NULL CHECK (octet_length(snapshot_hash)=32),
  operation_id uuid NOT NULL,
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,physical_port_id,d04_port_row_version,d04_equipment_row_version),
  FOREIGN KEY (tenant_id,physical_port_id)
    REFERENCES physical.physical_port(tenant_id,id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,d04_equipment_id)
    REFERENCES physical.equipment(tenant_id,id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK (valid_to IS NULL OR valid_to>valid_from),
  EXCLUDE USING gist (tenant_id WITH =,physical_port_id WITH =,
    tstzrange(valid_from,valid_to,'[)') WITH &&) DEFERRABLE INITIALLY IMMEDIATE
);
CREATE INDEX d04_reference_snapshot_asof_idx
  ON fiber.d04_reference_snapshot(tenant_id,physical_port_id,valid_from,valid_to);

CREATE TABLE fiber.connection_claim (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  claim_kind text NOT NULL CHECK (claim_kind IN ('TERMINATION','PATCH','SPLICE')),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','CLOSED')),
  version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_to timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  closed_at timestamptz,
  operation_id uuid NOT NULL,
  actor_ref uuid NOT NULL,
  successor_id uuid,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=8192),
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,id,claim_kind,valid_from,valid_to),
  UNIQUE (tenant_id,id,claim_kind),
  UNIQUE (tenant_id,id,claim_kind,valid_from),
  UNIQUE (tenant_id,operation_id),
  FOREIGN KEY (tenant_id,successor_id) REFERENCES fiber.connection_claim(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK ((status='ACTIVE' AND valid_to IS NULL AND closed_at IS NULL) OR
         (status='CLOSED' AND valid_to IS NOT NULL AND closed_at IS NOT NULL)),
  CHECK (valid_to IS NULL OR valid_to > valid_from)
);

CREATE TABLE fiber.connection_claim_endpoint (
  tenant_id uuid NOT NULL,
  claim_id uuid NOT NULL,
  claim_kind text NOT NULL,
  claim_valid_from timestamptz NOT NULL,
  claim_valid_to timestamptz,
  role text NOT NULL CHECK (role IN ('A','B')),
  endpoint_id uuid NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_to timestamptz,
  PRIMARY KEY (tenant_id,claim_id,role),
  UNIQUE (tenant_id,claim_id,endpoint_id),
  FOREIGN KEY (tenant_id,claim_id,claim_kind,claim_valid_from)
    REFERENCES fiber.connection_claim(tenant_id,id,claim_kind,valid_from)
    ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id,endpoint_id) REFERENCES fiber.connection_endpoint(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK (valid_from=claim_valid_from AND valid_to IS NOT DISTINCT FROM claim_valid_to),
  EXCLUDE USING gist (tenant_id WITH =, endpoint_id WITH =,
    tstzrange(valid_from,valid_to,'[)') WITH &&) DEFERRABLE INITIALLY IMMEDIATE
);
CREATE INDEX connection_claim_endpoint_adjacency_idx
  ON fiber.connection_claim_endpoint(tenant_id,endpoint_id,valid_from,claim_id);
CREATE INDEX connection_claim_history_idx
  ON fiber.connection_claim(tenant_id,valid_from,id);

CREATE TABLE fiber.splice_assembly (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  assembly_code text NOT NULL CHECK (length(assembly_code) BETWEEN 1 AND 64),
  assembly_code_key text NOT NULL CHECK (assembly_code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  closure_equipment_id uuid,
  closure_equipment_row_version bigint,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','RETIRED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_by_ref uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,assembly_code_key),
  UNIQUE (tenant_id,id,closure_equipment_id),
  FOREIGN KEY (tenant_id,closure_equipment_id)
    REFERENCES physical.equipment(tenant_id,id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK ((closure_equipment_id IS NULL)=(closure_equipment_row_version IS NULL))
);

CREATE TABLE fiber.splice_joint (
  tenant_id uuid NOT NULL,
  claim_id uuid NOT NULL,
  claim_kind text NOT NULL DEFAULT 'SPLICE' CHECK (claim_kind='SPLICE'),
  assembly_id uuid NOT NULL,
  end_a_id uuid NOT NULL,
  end_b_id uuid NOT NULL,
  PRIMARY KEY (tenant_id,claim_id),
  CHECK (end_a_id<>end_b_id),
  FOREIGN KEY (tenant_id,claim_id,claim_kind)
    REFERENCES fiber.connection_claim(tenant_id,id,claim_kind) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,assembly_id) REFERENCES fiber.splice_assembly(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,end_a_id) REFERENCES fiber.strand_end(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,end_b_id) REFERENCES fiber.strand_end(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.termination (
  tenant_id uuid NOT NULL,
  claim_id uuid NOT NULL,
  claim_kind text NOT NULL DEFAULT 'TERMINATION' CHECK (claim_kind='TERMINATION'),
  strand_end_id uuid NOT NULL,
  endpoint_strand_id uuid NOT NULL,
  physical_port_id uuid NOT NULL,
  endpoint_port_id uuid NOT NULL,
  d04_port_row_version bigint NOT NULL CHECK (d04_port_row_version>0),
  PRIMARY KEY (tenant_id,claim_id),
  FOREIGN KEY (tenant_id,claim_id,claim_kind)
    REFERENCES fiber.connection_claim(tenant_id,id,claim_kind) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,endpoint_strand_id,strand_end_id)
    REFERENCES fiber.endpoint_strand_end_ref(tenant_id,endpoint_id,strand_end_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,endpoint_port_id,physical_port_id)
    REFERENCES fiber.endpoint_port_ref(tenant_id,endpoint_id,physical_port_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,strand_end_id) REFERENCES fiber.strand_end(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.patch (
  tenant_id uuid NOT NULL,
  claim_id uuid NOT NULL,
  claim_kind text NOT NULL DEFAULT 'PATCH' CHECK (claim_kind='PATCH'),
  endpoint_a_id uuid NOT NULL,
  endpoint_b_id uuid NOT NULL,
  patch_identifier text CHECK (patch_identifier IS NULL OR length(patch_identifier)<=128),
  provenance jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(provenance)='object' AND octet_length(provenance::text)<=8192),
  PRIMARY KEY (tenant_id,claim_id),
  CHECK (endpoint_a_id<>endpoint_b_id),
  FOREIGN KEY (tenant_id,claim_id,claim_kind)
    REFERENCES fiber.connection_claim(tenant_id,id,claim_kind) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,claim_id,endpoint_a_id)
    REFERENCES fiber.connection_claim_endpoint(tenant_id,claim_id,endpoint_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,claim_id,endpoint_b_id)
    REFERENCES fiber.connection_claim_endpoint(tenant_id,claim_id,endpoint_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.splitter_map_group (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  splitter_equipment_id uuid NOT NULL,
  splitter_equipment_row_version bigint NOT NULL CHECK (splitter_equipment_row_version>0),
  splitter_equipment_type_version bigint NOT NULL CHECK (splitter_equipment_type_version>0),
  code text NOT NULL CHECK (length(code) BETWEEN 1 AND 64),
  code_key text NOT NULL CHECK (code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','RETIRED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version>0),
  current_version_id uuid,
  created_by_ref uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,code_key),
  UNIQUE (tenant_id,splitter_equipment_id),
  UNIQUE (tenant_id,id,splitter_equipment_id),
  FOREIGN KEY (tenant_id,splitter_equipment_id)
    REFERENCES physical.equipment(tenant_id,id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.splitter_map_version (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  group_id uuid NOT NULL,
  version_number integer NOT NULL CHECK (version_number>0),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_to timestamptz,
  declared_ratio text CHECK (declared_ratio IS NULL OR length(declared_ratio)<=32),
  declared_capacity integer CHECK (declared_capacity IS NULL OR declared_capacity BETWEEN 1 AND 128),
  created_by_ref uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,group_id,version_number),
  UNIQUE (tenant_id,id,group_id),
  FOREIGN KEY (tenant_id,group_id) REFERENCES fiber.splitter_map_group(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK (valid_to IS NULL OR valid_to>valid_from)
);
ALTER TABLE fiber.splitter_map_group ADD CONSTRAINT splitter_map_current_version_fk
  FOREIGN KEY (tenant_id,current_version_id,id)
  REFERENCES fiber.splitter_map_version(tenant_id,id,group_id)
  ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE fiber.splitter_port_assignment (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  group_id uuid NOT NULL,
  version_id uuid NOT NULL,
  endpoint_id uuid NOT NULL,
  physical_port_id uuid NOT NULL,
  assignment_role text NOT NULL CHECK (assignment_role IN ('INPUT','OUTPUT')),
  output_position integer,
  d04_port_row_version bigint NOT NULL CHECK (d04_port_row_version>0),
  valid_from timestamptz NOT NULL,
  valid_to timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,id,physical_port_id),
  UNIQUE (tenant_id,version_id,physical_port_id),
  FOREIGN KEY (tenant_id,version_id,group_id)
    REFERENCES fiber.splitter_map_version(tenant_id,id,group_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,endpoint_id,physical_port_id)
    REFERENCES fiber.endpoint_port_ref(tenant_id,endpoint_id,physical_port_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,physical_port_id)
    REFERENCES physical.physical_port(tenant_id,id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK ((assignment_role='INPUT' AND output_position IS NULL) OR
         (assignment_role='OUTPUT' AND output_position BETWEEN 1 AND 128)),
  CHECK (valid_to IS NULL OR valid_to>valid_from),
  EXCLUDE USING gist (tenant_id WITH =,physical_port_id WITH =,
    tstzrange(valid_from,valid_to,'[)') WITH &&) DEFERRABLE INITIALLY IMMEDIATE
);
CREATE UNIQUE INDEX splitter_assignment_input_once_idx
  ON fiber.splitter_port_assignment(tenant_id,version_id) WHERE assignment_role='INPUT';
CREATE UNIQUE INDEX splitter_assignment_output_position_idx
  ON fiber.splitter_port_assignment(tenant_id,version_id,output_position)
  WHERE assignment_role='OUTPUT';
CREATE INDEX splitter_assignment_endpoint_idx
  ON fiber.splitter_port_assignment(tenant_id,endpoint_id,valid_from,version_id);

CREATE TABLE fiber.trace_observation (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  trace_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  format_version integer NOT NULL CHECK (format_version=1),
  scope jsonb NOT NULL CHECK (jsonb_typeof(scope)='object'),
  scope_digest bytea NOT NULL CHECK (octet_length(scope_digest)=32),
  snapshot_at timestamptz NOT NULL,
  complete boolean NOT NULL CHECK (complete),
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id,trace_id),
  UNIQUE (tenant_id,trace_id,scope_digest),
  CHECK (expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes')
);
CREATE INDEX trace_observation_expiry_idx ON fiber.trace_observation(expires_at);

CREATE TABLE fiber.trace_observation_endpoint (
  tenant_id uuid NOT NULL,
  trace_id uuid NOT NULL,
  endpoint_id uuid NOT NULL,
  PRIMARY KEY (tenant_id,trace_id,endpoint_id),
  FOREIGN KEY (tenant_id,trace_id) REFERENCES fiber.trace_observation(tenant_id,trace_id)
    ON DELETE CASCADE ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,endpoint_id) REFERENCES fiber.connection_endpoint(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE TABLE fiber.trace_observation_shard (
  tenant_id uuid NOT NULL,
  trace_id uuid NOT NULL,
  shard_id smallint NOT NULL CHECK (shard_id BETWEEN 0 AND 4095),
  revision bigint NOT NULL CHECK (revision>=0),
  PRIMARY KEY (tenant_id,trace_id,shard_id),
  FOREIGN KEY (tenant_id,trace_id) REFERENCES fiber.trace_observation(tenant_id,trace_id)
    ON DELETE CASCADE ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,shard_id) REFERENCES fiber.topology_revision_shard(tenant_id,shard_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);

DO $$
DECLARE v_table text;
BEGIN
  FOREACH v_table IN ARRAY ARRAY['connection_endpoint','endpoint_port_ref','endpoint_strand_end_ref',
    'connection_claim','connection_claim_endpoint','splice_assembly','splice_joint',
    'termination','patch','splitter_map_group','splitter_map_version','splitter_port_assignment',
    'trace_observation','trace_observation_endpoint','trace_observation_shard',
    'd04_reference_snapshot'] LOOP
    EXECUTE format('ALTER TABLE fiber.%I ENABLE ROW LEVEL SECURITY',v_table);
    EXECUTE format('ALTER TABLE fiber.%I FORCE ROW LEVEL SECURITY',v_table);
    EXECUTE format('CREATE POLICY %I ON fiber.%I USING (tenant_id=NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid) WITH CHECK (tenant_id=NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid)',v_table||'_tenant_policy',v_table);
    EXECUTE format('REVOKE ALL ON fiber.%I FROM PUBLIC,fm_api_login,fm_d05_runtime',v_table);
  END LOOP;
END
$$;
GRANT SELECT,INSERT,UPDATE ON fiber.connection_endpoint,fiber.endpoint_port_ref,
  fiber.endpoint_strand_end_ref,fiber.connection_claim,fiber.connection_claim_endpoint,
  fiber.splice_assembly,fiber.splice_joint,fiber.termination,fiber.patch,
  fiber.splitter_map_group,fiber.splitter_map_version,fiber.splitter_port_assignment,
  fiber.trace_observation,fiber.trace_observation_endpoint,fiber.trace_observation_shard,
  fiber.d04_reference_snapshot
  TO fm_d05_command_owner;

CREATE FUNCTION fiber._splitter_version_constraint_check(p_tenant_id uuid,p_version_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_version fiber.splitter_map_version; v_inputs integer; v_outputs integer;
BEGIN
  SELECT * INTO v_version FROM fiber.splitter_map_version
    WHERE tenant_id=p_tenant_id AND id=p_version_id;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT count(*) FILTER (WHERE assignment_role='INPUT'),
         count(*) FILTER (WHERE assignment_role='OUTPUT')
    INTO v_inputs,v_outputs FROM fiber.splitter_port_assignment
    WHERE tenant_id=p_tenant_id AND version_id=p_version_id;
  IF v_inputs<>1 OR v_outputs<1 OR (v_version.declared_capacity IS NOT NULL AND
      v_outputs>v_version.declared_capacity) THEN
    RAISE EXCEPTION 'splitter version needs one input and one or more outputs within capacity'
      USING ERRCODE='23514';
  END IF;
  IF EXISTS (
    SELECT 1 FROM fiber.splitter_port_assignment a
    JOIN fiber.splitter_map_group g ON g.tenant_id=a.tenant_id AND g.id=a.group_id
    JOIN fiber.endpoint_port_ref p ON p.tenant_id=a.tenant_id AND p.endpoint_id=a.endpoint_id
      AND p.physical_port_id=a.physical_port_id
    WHERE a.tenant_id=p_tenant_id AND a.version_id=p_version_id
      AND p.d04_equipment_id<>g.splitter_equipment_id
  ) THEN
    RAISE EXCEPTION 'splitter assignment port belongs to another equipment asset'
      USING ERRCODE='23514';
  END IF;
END
$$;

CREATE FUNCTION fiber._splitter_version_constraint_trigger() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
BEGIN
  IF TG_TABLE_NAME='splitter_map_version' THEN
    PERFORM fiber._splitter_version_constraint_check(NEW.tenant_id,NEW.id);
  ELSE
    PERFORM fiber._splitter_version_constraint_check(NEW.tenant_id,NEW.version_id);
  END IF;
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER splitter_version_complete_ck AFTER INSERT OR UPDATE ON fiber.splitter_map_version
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._splitter_version_constraint_trigger();
CREATE CONSTRAINT TRIGGER splitter_assignment_complete_ck AFTER INSERT OR UPDATE ON fiber.splitter_port_assignment
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._splitter_version_constraint_trigger();

CREATE FUNCTION fiber.create_splitter_map(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_idempotency_key text,p_request_hash bytea,
  p_code text,p_equipment_id uuid,p_equipment_version bigint,p_input_port_id uuid,
  p_input_port_version bigint,p_outputs jsonb,p_declared_ratio text,p_declared_capacity integer
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_equipment jsonb; v_port jsonb; v_check jsonb;
  v_group_id uuid; v_version_id uuid; v_input_endpoint uuid; v_output jsonb;
  v_output_endpoint uuid; v_output_ids uuid[]:=ARRAY[]::uuid[]; v_ports jsonb;
  v_existing uuid; v_status integer:=201; v_started timestamptz:=clock_timestamp();
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.splitter.manage');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     p_outputs IS NULL OR jsonb_typeof(p_outputs)<>'array' OR
     jsonb_array_length(p_outputs)<1 OR jsonb_array_length(p_outputs)>128 OR
     p_declared_capacity IS NOT NULL AND p_declared_capacity<1 THEN
    RAISE EXCEPTION 'splitter map request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,'POST:/fiber/splitter-maps',
    p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    SELECT jsonb_build_object('groupId',g.id,'versionId',v.id,'version',v.version_number,
      'equipmentId',g.splitter_equipment_id,'status',g.status,'replayed',true)
      INTO STRICT v_equipment FROM fiber.splitter_map_group g
      JOIN fiber.splitter_map_version v ON v.tenant_id=g.tenant_id AND v.id=g.current_version_id
      WHERE g.tenant_id=p_tenant_id AND g.id=v_existing;
    RETURN v_equipment;
  END IF;
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
  IF v_equipment IS NULL OR (v_equipment->>'rowVersion')::bigint<>p_equipment_version OR
     v_equipment->>'lifecycle'<>'INSTALLED' OR v_equipment->>'equipmentTypeKey'<>'SPLITTER' THEN
    RAISE EXCEPTION 'splitter equipment is unavailable' USING ERRCODE='23503';
  END IF;
  IF v_equipment->>'connectivityState'='UNREFERENCED' THEN
    PERFORM physical.mark_connectivity_reference(p_tenant_id,p_principal_id,'EQUIPMENT',
      p_equipment_id,(v_equipment->>'rowVersion')::bigint,p_request_id);
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
  END IF;
  -- Validate every D04 port against the same D04 splitter before creating D05 endpoint rows.
  v_ports:=jsonb_build_array(jsonb_build_object('portId',p_input_port_id,
    'portVersion',p_input_port_version))||p_outputs;
  FOR v_output IN SELECT value FROM jsonb_array_elements(v_ports)
    ORDER BY value->>'portId'
  LOOP
    IF jsonb_typeof(v_output)<>'object' OR NOT (v_output ? 'portId') OR
       NOT (v_output ? 'portVersion') THEN
      RAISE EXCEPTION 'splitter port entry is invalid' USING ERRCODE='22023';
    END IF;
    v_check:=physical.validate_port_for_connectivity(p_tenant_id,p_principal_id,
      (v_output->>'portId')::uuid,(v_output->>'portVersion')::bigint);
    IF COALESCE((v_check->>'eligible')::boolean,false) IS NOT TRUE OR
       (v_check->>'equipmentId')::uuid<>p_equipment_id THEN
      RAISE EXCEPTION 'splitter port is unavailable or belongs to another equipment'
        USING ERRCODE='23503';
    END IF;
    IF v_output ? 'position' THEN
      IF (v_output->>'portId')::uuid=p_input_port_id THEN
        RAISE EXCEPTION 'splitter ports must be distinct' USING ERRCODE='23514';
      END IF;
      IF (SELECT count(*) FROM jsonb_array_elements(p_outputs) x
          WHERE x.value->>'portId'=v_output->>'portId')>1 THEN
        RAISE EXCEPTION 'splitter output ports must be distinct' USING ERRCODE='23514';
      END IF;
    END IF;
  END LOOP;
  -- Mark D04 port references first, sorted by target ID, then create D05 endpoint wrappers.
  FOR v_output IN SELECT value FROM jsonb_array_elements(v_ports)
    ORDER BY value->>'portId'
  LOOP
    v_port:=physical.get_port(p_tenant_id,p_principal_id,(v_output->>'portId')::uuid);
    IF v_port->>'connectivityState'='UNREFERENCED' THEN
      PERFORM physical.mark_connectivity_reference(p_tenant_id,p_principal_id,'PORT',
        (v_output->>'portId')::uuid,(v_port->>'rowVersion')::bigint,p_request_id);
    END IF;
  END LOOP;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_input_port_id);
  v_input_endpoint:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,
    p_input_port_id,(v_port->>'rowVersion')::bigint,p_request_id);
  INSERT INTO fiber.splitter_map_group(tenant_id,splitter_equipment_id,
      splitter_equipment_row_version,splitter_equipment_type_version,code,code_key,created_by_ref)
    VALUES(p_tenant_id,p_equipment_id,(v_equipment->>'rowVersion')::bigint,
      (v_equipment->>'equipmentTypeVersion')::bigint,p_code,lower(p_code),p_principal_id)
    RETURNING id INTO v_group_id;
  INSERT INTO fiber.splitter_map_version(tenant_id,group_id,version_number,valid_from,
      declared_ratio,declared_capacity,created_by_ref)
    VALUES(p_tenant_id,v_group_id,1,v_started,p_declared_ratio,p_declared_capacity,p_principal_id)
    RETURNING id INTO v_version_id;
  INSERT INTO fiber.splitter_port_assignment(tenant_id,group_id,version_id,endpoint_id,
      physical_port_id,assignment_role,output_position,d04_port_row_version,valid_from)
    SELECT p_tenant_id,v_group_id,v_version_id,v_input_endpoint,p_input_port_id,'INPUT',NULL,
      (v_port->>'rowVersion')::bigint,v_started;
  FOR v_output IN SELECT value FROM jsonb_array_elements(p_outputs)
      ORDER BY (value->>'position')::integer,(value->>'portId')::uuid
  LOOP
    IF (v_output->>'position')::integer NOT BETWEEN 1 AND jsonb_array_length(p_outputs) THEN
      RAISE EXCEPTION 'splitter output positions must be contiguous and unique' USING ERRCODE='23514';
    END IF;
    v_port:=physical.get_port(p_tenant_id,p_principal_id,(v_output->>'portId')::uuid);
    v_output_endpoint:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,
      (v_output->>'portId')::uuid,(v_port->>'rowVersion')::bigint,p_request_id);
    INSERT INTO fiber.splitter_port_assignment(tenant_id,group_id,version_id,endpoint_id,
      physical_port_id,assignment_role,output_position,d04_port_row_version,valid_from)
      VALUES(p_tenant_id,v_group_id,v_version_id,v_output_endpoint,
        (v_output->>'portId')::uuid,'OUTPUT',(v_output->>'position')::integer,
        (v_port->>'rowVersion')::bigint,v_started);
    v_output_ids:=array_append(v_output_ids,v_output_endpoint);
  END LOOP;
  UPDATE fiber.splitter_map_group SET current_version_id=v_version_id WHERE tenant_id=p_tenant_id AND id=v_group_id;
  PERFORM fiber.bump_topology_revisions(p_tenant_id,ARRAY[v_input_endpoint]||v_output_ids);
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_group_id,1,
    'fiber.splitter_map.created','splitter.mapping.changed.v1',
    ARRAY['splitterEquipmentId','inputPort','outputPorts'],
    jsonb_build_object('groupId',v_group_id,'versionId',v_version_id,
      'equipmentId',p_equipment_id,'outputCount',jsonb_array_length(p_outputs)));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/splitter-maps',p_idempotency_key,v_status,v_group_id);
  RETURN jsonb_build_object('groupId',v_group_id,'versionId',v_version_id,'version',1,
    'equipmentId',p_equipment_id,'status','ACTIVE','inputPortId',p_input_port_id,
    'outputPortIds',(SELECT jsonb_agg(value->>'portId' ORDER BY (value->>'position')::integer)
      FROM jsonb_array_elements(p_outputs)),'replayed',false);
END
$$;

CREATE FUNCTION fiber.replace_splitter_map_version(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_group_id uuid,
  p_expected_group_version bigint,p_idempotency_key text,p_request_hash bytea,
  p_input_port_id uuid,p_input_port_version bigint,p_outputs jsonb,
  p_declared_ratio text,p_declared_capacity integer
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_group fiber.splitter_map_group; v_old fiber.splitter_map_version;
  v_equipment jsonb; v_port jsonb; v_check jsonb; v_item jsonb;
  v_new_version_id uuid; v_input_endpoint uuid; v_output_endpoint uuid;
  v_old_assignments uuid[]:=ARRAY[]::uuid[]; v_old_endpoints uuid[]:=ARRAY[]::uuid[];
  v_new_endpoints uuid[]:=ARRAY[]::uuid[]; v_all_endpoints uuid[]:=ARRAY[]::uuid[];
  v_output_endpoint_ids uuid[]:=ARRAY[]::uuid[]; v_existing uuid;
  v_valid_from timestamptz; v_status integer:=200;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.splitter.manage');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR p_outputs IS NULL OR
     jsonb_typeof(p_outputs)<>'array' OR jsonb_array_length(p_outputs)<1 OR
     jsonb_array_length(p_outputs)>128 OR p_expected_group_version IS NULL OR
     p_expected_group_version<1 OR p_input_port_version IS NULL OR p_input_port_version<1 OR
     p_declared_capacity IS NOT NULL AND
     p_declared_capacity<jsonb_array_length(p_outputs) THEN
    RAISE EXCEPTION 'splitter version request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,'POST:/fiber/splitter-maps/versions',
    p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    SELECT jsonb_build_object('groupId',g.id,'versionId',v.id,'version',v.version_number,
      'rowVersion',g.row_version,'status',g.status,'replayed',true)
      INTO STRICT v_equipment FROM fiber.splitter_map_group g
      JOIN fiber.splitter_map_version v ON v.tenant_id=g.tenant_id AND v.id=g.current_version_id
      WHERE g.tenant_id=p_tenant_id AND g.id=v_existing;
    RETURN v_equipment;
  END IF;
  -- L1: splitter aggregate root.
  SELECT * INTO v_group FROM fiber.splitter_map_group
    WHERE tenant_id=p_tenant_id AND id=p_group_id FOR UPDATE;
  IF NOT FOUND OR v_group.status<>'ACTIVE' OR v_group.current_version_id IS NULL THEN
    RAISE EXCEPTION 'splitter map is unavailable' USING ERRCODE='P0002';
  END IF;
  IF v_group.row_version<>p_expected_group_version THEN
    RAISE EXCEPTION 'splitter map version is stale' USING ERRCODE='40001';
  END IF;
  SELECT * INTO v_old FROM fiber.splitter_map_version
    WHERE tenant_id=p_tenant_id AND id=v_group.current_version_id;
  IF NOT FOUND OR v_old.valid_to IS NOT NULL THEN
    RAISE EXCEPTION 'current splitter version is unavailable' USING ERRCODE='40001';
  END IF;
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,v_group.splitter_equipment_id);
  IF v_equipment IS NULL OR v_equipment->>'lifecycle'<>'INSTALLED' OR
     v_equipment->>'equipmentTypeKey'<>'SPLITTER' OR
     (v_equipment->>'rowVersion')::bigint<>v_group.splitter_equipment_row_version THEN
    RAISE EXCEPTION 'splitter equipment changed; refresh the map' USING ERRCODE='40001';
  END IF;
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,v_group.splitter_equipment_id);
  IF v_equipment IS NULL OR v_equipment->>'lifecycle'<>'INSTALLED' OR
     v_equipment->>'equipmentTypeKey'<>'SPLITTER' OR
     (v_equipment->>'rowVersion')::bigint<>v_group.splitter_equipment_row_version THEN
    RAISE EXCEPTION 'splitter equipment changed; refresh the map' USING ERRCODE='40001';
  END IF;
  SELECT COALESCE(array_agg(id ORDER BY id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT endpoint_id ORDER BY endpoint_id),ARRAY[]::uuid[])
    INTO v_old_assignments,v_old_endpoints FROM fiber.splitter_port_assignment
   WHERE tenant_id=p_tenant_id AND version_id=v_old.id AND valid_to IS NULL;
  -- D04 preflight for every requested port is completed before creating D05 endpoint rows.
  FOR v_item IN SELECT value FROM jsonb_array_elements(
      jsonb_build_array(jsonb_build_object('portId',p_input_port_id,
        'portVersion',p_input_port_version))||p_outputs)
      ORDER BY value->>'portId'
  LOOP
    IF jsonb_typeof(v_item)<>'object' OR NOT (v_item ? 'portId') OR
       NOT (v_item ? 'portVersion') THEN
      RAISE EXCEPTION 'splitter port entry is invalid' USING ERRCODE='22023';
    END IF;
    v_check:=physical.validate_port_for_connectivity(p_tenant_id,p_principal_id,
      (v_item->>'portId')::uuid,(v_item->>'portVersion')::bigint);
    IF COALESCE((v_check->>'eligible')::boolean,false) IS NOT TRUE OR
       (v_check->>'equipmentId')::uuid<>v_group.splitter_equipment_id THEN
      RAISE EXCEPTION 'splitter port is unavailable or belongs to another equipment'
        USING ERRCODE='23503';
    END IF;
    IF v_item ? 'position' THEN
      IF (v_item->>'portId')::uuid=p_input_port_id THEN
        RAISE EXCEPTION 'splitter ports must be distinct' USING ERRCODE='23514';
      END IF;
      IF (SELECT count(*) FROM jsonb_array_elements(p_outputs) x
          WHERE x.value->>'portId'=v_item->>'portId')>1 THEN
        RAISE EXCEPTION 'splitter outputs must be distinct' USING ERRCODE='23514';
      END IF;
    END IF;
  END LOOP;
  -- L2: retain the complete D04 target set before acquiring any D05 endpoint,
  -- revision-shard, or assignment lock. Connection commands take the same
  -- equipment/port order before their D05 rows.
  FOR v_item IN SELECT value FROM jsonb_array_elements(
      jsonb_build_array(jsonb_build_object('portId',p_input_port_id,
        'portVersion',p_input_port_version))||p_outputs)
      ORDER BY value->>'portId'
  LOOP
    PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,
      (v_item->>'portId')::uuid,(v_item->>'portVersion')::bigint);
  END LOOP;
  -- L2: mark any first references through D04, in stable port-ID order.
  FOR v_item IN SELECT value FROM jsonb_array_elements(
      jsonb_build_array(jsonb_build_object('portId',p_input_port_id,
        'portVersion',p_input_port_version))||p_outputs)
      ORDER BY value->>'portId'
  LOOP
    v_port:=physical.get_port(p_tenant_id,p_principal_id,(v_item->>'portId')::uuid);
    IF v_port->>'connectivityState'='UNREFERENCED' THEN
      PERFORM physical.mark_connectivity_reference(p_tenant_id,p_principal_id,'PORT',
        (v_item->>'portId')::uuid,(v_port->>'rowVersion')::bigint,p_request_id);
    END IF;
  END LOOP;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_input_port_id);
  v_input_endpoint:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,
    p_input_port_id,(v_port->>'rowVersion')::bigint,p_request_id);
  v_new_endpoints:=array_append(v_new_endpoints,v_input_endpoint);
  FOR v_item IN SELECT value FROM jsonb_array_elements(p_outputs)
      ORDER BY (value->>'position')::integer,(value->>'portId')::uuid
  LOOP
    IF (v_item->>'position')::integer NOT BETWEEN 1 AND jsonb_array_length(p_outputs) THEN
      RAISE EXCEPTION 'splitter output positions must be contiguous and unique' USING ERRCODE='23514';
    END IF;
    v_port:=physical.get_port(p_tenant_id,p_principal_id,(v_item->>'portId')::uuid);
    v_output_endpoint:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,
      (v_item->>'portId')::uuid,(v_port->>'rowVersion')::bigint,p_request_id);
    v_new_endpoints:=array_append(v_new_endpoints,v_output_endpoint);
    v_output_endpoint_ids:=array_append(v_output_endpoint_ids,v_output_endpoint);
  END LOOP;
  v_all_endpoints:=ARRAY(SELECT DISTINCT endpoint_id FROM unnest(v_old_endpoints||v_new_endpoints) x(endpoint_id)
    ORDER BY endpoint_id);
  -- L4/L5/L6: typed endpoints, all affected revision shards, then mapping/assignment details.
  PERFORM 1 FROM fiber.connection_endpoint e JOIN unnest(v_all_endpoints) x(id) ON x.id=e.id
    WHERE e.tenant_id=p_tenant_id ORDER BY e.id FOR UPDATE OF e;
  PERFORM fiber.bump_topology_revisions(p_tenant_id,v_all_endpoints);
  PERFORM 1 FROM fiber.splitter_port_assignment a JOIN unnest(v_old_assignments) x(id) ON x.id=a.id
    WHERE a.tenant_id=p_tenant_id ORDER BY a.id FOR UPDATE OF a;
  v_valid_from:=clock_timestamp();
  UPDATE fiber.splitter_port_assignment SET valid_to=v_valid_from
    WHERE tenant_id=p_tenant_id AND id=ANY(v_old_assignments) AND valid_to IS NULL;
  UPDATE fiber.splitter_map_version SET valid_to=v_valid_from
    WHERE tenant_id=p_tenant_id AND id=v_old.id;
  INSERT INTO fiber.splitter_map_version(tenant_id,group_id,version_number,valid_from,
      declared_ratio,declared_capacity,created_by_ref)
    VALUES(p_tenant_id,p_group_id,v_old.version_number+1,v_valid_from,
      p_declared_ratio,p_declared_capacity,p_principal_id)
    RETURNING id INTO v_new_version_id;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_input_port_id);
  INSERT INTO fiber.splitter_port_assignment(tenant_id,group_id,version_id,endpoint_id,
      physical_port_id,assignment_role,output_position,d04_port_row_version,valid_from)
    VALUES(p_tenant_id,p_group_id,v_new_version_id,v_input_endpoint,p_input_port_id,'INPUT',NULL,
      (v_port->>'rowVersion')::bigint,v_valid_from);
  FOR v_item IN SELECT value FROM jsonb_array_elements(p_outputs)
      ORDER BY (value->>'position')::integer,(value->>'portId')::uuid
  LOOP
    v_port:=physical.get_port(p_tenant_id,p_principal_id,(v_item->>'portId')::uuid);
    SELECT endpoint_id INTO v_output_endpoint FROM fiber.endpoint_port_ref
      WHERE tenant_id=p_tenant_id AND physical_port_id=(v_item->>'portId')::uuid;
    INSERT INTO fiber.splitter_port_assignment(tenant_id,group_id,version_id,endpoint_id,
        physical_port_id,assignment_role,output_position,d04_port_row_version,valid_from)
      VALUES(p_tenant_id,p_group_id,v_new_version_id,v_output_endpoint,
        (v_item->>'portId')::uuid,'OUTPUT',(v_item->>'position')::integer,
        (v_port->>'rowVersion')::bigint,v_valid_from);
  END LOOP;
  UPDATE fiber.splitter_map_group SET current_version_id=v_new_version_id,
    row_version=row_version+1,splitter_equipment_row_version=(v_equipment->>'rowVersion')::bigint
   WHERE tenant_id=p_tenant_id AND id=p_group_id;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_group_id,
    v_group.row_version+1,'fiber.splitter_map.version_created','splitter.mapping.changed.v1',
    ARRAY['currentVersionId','assignments'],jsonb_build_object('groupId',p_group_id,
      'versionId',v_new_version_id,'version',v_old.version_number+1,
      'outputCount',jsonb_array_length(p_outputs)));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/splitter-maps/versions',p_idempotency_key,v_status,p_group_id);
  RETURN jsonb_build_object('groupId',p_group_id,'versionId',v_new_version_id,
    'version',v_old.version_number+1,'rowVersion',v_group.row_version+1,'status','ACTIVE',
    'outputPortIds',(SELECT jsonb_agg(value->>'portId' ORDER BY (value->>'position')::integer)
      FROM jsonb_array_elements(p_outputs)),'replayed',false);
END
$$;

CREATE FUNCTION fiber._connection_endpoint_for_strand(
  p_tenant_id uuid,p_strand_end_id uuid
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_endpoint uuid; v_strand uuid;
BEGIN
  SELECT strand_id INTO v_strand FROM fiber.strand_end
   WHERE tenant_id=p_tenant_id AND id=p_strand_end_id;
  IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM fiber.strand s WHERE s.tenant_id=p_tenant_id
      AND s.id=v_strand AND s.status='ACTIVE') THEN
    RAISE EXCEPTION 'strand end is unavailable' USING ERRCODE='23503';
  END IF;
  FOR v_strand IN SELECT se.id FROM fiber.strand_end se
    WHERE se.tenant_id=p_tenant_id AND se.strand_id=(
      SELECT parent_strand.id FROM fiber.strand_end requested
      JOIN fiber.strand parent_strand ON parent_strand.tenant_id=requested.tenant_id
        AND parent_strand.id=requested.strand_id
      WHERE requested.tenant_id=p_tenant_id AND requested.id=p_strand_end_id)
    ORDER BY se.end_code
  LOOP
    SELECT endpoint_id INTO v_endpoint FROM fiber.endpoint_strand_end_ref
      WHERE tenant_id=p_tenant_id AND strand_end_id=v_strand;
    IF v_endpoint IS NULL THEN
      INSERT INTO fiber.connection_endpoint(tenant_id,kind) VALUES(p_tenant_id,'STRAND_END')
        RETURNING id INTO v_endpoint;
      INSERT INTO fiber.endpoint_strand_end_ref(tenant_id,endpoint_id,strand_end_id,strand_id)
        VALUES(p_tenant_id,v_endpoint,v_strand,(
          SELECT strand_id FROM fiber.strand_end WHERE tenant_id=p_tenant_id AND id=v_strand));
    END IF;
    IF v_strand=p_strand_end_id THEN RETURN v_endpoint; END IF;
  END LOOP;
  RAISE EXCEPTION 'strand end is unavailable' USING ERRCODE='23503';
END
$$;

CREATE FUNCTION fiber._prepare_connectivity_port(
  p_tenant_id uuid,p_principal_id uuid,p_port_id uuid,p_expected_version bigint,p_request_id text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_port jsonb; v_validation jsonb;
BEGIN
  IF p_expected_version IS NULL OR p_expected_version<1 THEN
    RAISE EXCEPTION 'physical port version is required' USING ERRCODE='40001';
  END IF;
  v_validation:=physical.validate_port_for_connectivity(
    p_tenant_id,p_principal_id,p_port_id,p_expected_version);
  IF COALESCE((v_validation->>'eligible')::boolean,false) IS NOT TRUE THEN
    RAISE EXCEPTION 'physical port is unavailable for connectivity' USING ERRCODE='23503';
  END IF;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_port IS NULL THEN RAISE EXCEPTION 'physical port is unavailable' USING ERRCODE='23503'; END IF;
  IF v_port->>'connectivityState'='UNREFERENCED' THEN
    PERFORM physical.mark_connectivity_reference(p_tenant_id,p_principal_id,'PORT',p_port_id,
      (v_port->>'rowVersion')::bigint,p_request_id);
  END IF;
END
$$;

CREATE FUNCTION fiber._connection_endpoint_for_port(
  p_tenant_id uuid,p_principal_id uuid,p_port_id uuid,p_expected_version bigint,p_request_id text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_port jsonb; v_eligibility jsonb; v_endpoint uuid;
  v_equipment jsonb; v_snapshot_payload jsonb; v_snapshot_time timestamptz;
  v_port_version bigint; v_equipment_version bigint; v_hash bytea;
BEGIN
  IF p_expected_version IS NULL OR p_expected_version<1 THEN
    RAISE EXCEPTION 'physical port version is required' USING ERRCODE='40001';
  END IF;
  v_eligibility:=physical.validate_port_for_connectivity(p_tenant_id,p_principal_id,p_port_id,p_expected_version);
  IF COALESCE((v_eligibility->>'eligible')::boolean,false) IS NOT TRUE THEN
    RAISE EXCEPTION 'physical port is unavailable for connectivity' USING ERRCODE='23503';
  END IF;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_port IS NULL THEN RAISE EXCEPTION 'physical port is unavailable' USING ERRCODE='23503'; END IF;
  v_port_version:=(v_port->>'rowVersion')::bigint;
  IF v_port->>'connectivityState'='UNREFERENCED' THEN
    v_port_version:=physical.mark_connectivity_reference(p_tenant_id,p_principal_id,
      'PORT',p_port_id,v_port_version,p_request_id);
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  END IF;
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,
    (v_eligibility->>'equipmentId')::uuid);
  IF v_equipment IS NULL THEN
    RAISE EXCEPTION 'physical equipment is unavailable' USING ERRCODE='23503';
  END IF;
  v_equipment_version:=(v_equipment->>'rowVersion')::bigint;
  SELECT endpoint_id INTO v_endpoint FROM fiber.endpoint_port_ref
   WHERE tenant_id=p_tenant_id AND physical_port_id=p_port_id;
  v_hash:=extensions.digest(convert_to(v_port::text,'UTF8'),'sha256');
  IF v_endpoint IS NOT NULL THEN RETURN v_endpoint; END IF;
  INSERT INTO fiber.connection_endpoint(tenant_id,kind) VALUES(p_tenant_id,'D04_PORT')
    RETURNING id INTO v_endpoint;
  INSERT INTO fiber.endpoint_port_ref(tenant_id,endpoint_id,physical_port_id,d04_port_row_version,
    d04_equipment_id,d04_equipment_row_version,d04_equipment_type_key,d04_equipment_type_version,
    d04_snapshot,snapshot_hash)
  VALUES(p_tenant_id,v_endpoint,p_port_id,v_port_version,(v_eligibility->>'equipmentId')::uuid,
     v_equipment_version,v_eligibility->>'equipmentTypeKey',
     (v_eligibility->>'equipmentTypeVersion')::bigint,v_port,v_hash);
  v_snapshot_time:=clock_timestamp();
  v_snapshot_payload:=jsonb_build_object('port',v_port,'equipment',v_equipment);
  v_hash:=extensions.digest(convert_to(v_snapshot_payload::text,'UTF8'),'sha256');
  INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
      d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
      captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
    VALUES(p_tenant_id,p_port_id,v_port_version,(v_eligibility->>'equipmentId')::uuid,
      v_equipment_version,v_eligibility->>'equipmentTypeKey',
      (v_eligibility->>'equipmentTypeVersion')::bigint,v_snapshot_time,v_snapshot_time,
      v_snapshot_payload,v_hash,extensions.gen_random_uuid());
  RETURN v_endpoint;
END
$$;

CREATE FUNCTION fiber._connection_constraint_check(p_tenant_id uuid,p_claim_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_count integer; v_distinct integer; v_claim fiber.connection_claim;
BEGIN
  SELECT * INTO v_claim FROM fiber.connection_claim WHERE tenant_id=p_tenant_id AND id=p_claim_id;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT count(*),count(DISTINCT endpoint_id) INTO v_count,v_distinct
    FROM fiber.connection_claim_endpoint WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id;
  IF v_count<>2 OR v_distinct<>2 OR NOT EXISTS (SELECT 1 FROM fiber.connection_claim_endpoint
      WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id AND role='A') OR
      NOT EXISTS (SELECT 1 FROM fiber.connection_claim_endpoint
      WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id AND role='B') THEN
    RAISE EXCEPTION 'connection claim requires exactly two distinct endpoints' USING ERRCODE='23514';
  END IF;
  IF EXISTS (SELECT 1 FROM fiber.connection_claim_endpoint e WHERE e.tenant_id=p_tenant_id
      AND e.claim_id=p_claim_id AND (e.valid_from<>v_claim.valid_from OR
      e.valid_to IS DISTINCT FROM v_claim.valid_to)) THEN
    RAISE EXCEPTION 'connection endpoint interval must match its claim' USING ERRCODE='23514';
  END IF;
  IF (v_claim.claim_kind='TERMINATION' AND
      (SELECT count(*) FROM fiber.termination WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id)<>1) OR
     (v_claim.claim_kind='PATCH' AND
      (SELECT count(*) FROM fiber.patch WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id)<>1) OR
     (v_claim.claim_kind='SPLICE' AND
      (SELECT count(*) FROM fiber.splice_joint WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id)<>1) THEN
    RAISE EXCEPTION 'connection claim subtype is missing' USING ERRCODE='23514';
  END IF;
END
$$;

CREATE FUNCTION fiber._endpoint_reference_constraint_check(p_tenant_id uuid,p_endpoint_id uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_kind text; v_ports integer; v_strands integer;
BEGIN
  SELECT kind INTO v_kind FROM fiber.connection_endpoint
   WHERE tenant_id=p_tenant_id AND id=p_endpoint_id;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT count(*) INTO v_ports FROM fiber.endpoint_port_ref
   WHERE tenant_id=p_tenant_id AND endpoint_id=p_endpoint_id;
  SELECT count(*) INTO v_strands FROM fiber.endpoint_strand_end_ref
   WHERE tenant_id=p_tenant_id AND endpoint_id=p_endpoint_id;
  IF (v_kind='D04_PORT' AND (v_ports<>1 OR v_strands<>0)) OR
     (v_kind='STRAND_END' AND (v_strands<>1 OR v_ports<>0)) THEN
    RAISE EXCEPTION 'connection endpoint requires exactly one matching typed reference' USING ERRCODE='23514';
  END IF;
END
$$;

CREATE FUNCTION fiber._endpoint_reference_constraint_trigger() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
BEGIN
  IF TG_TABLE_NAME='connection_endpoint' THEN
    PERFORM fiber._endpoint_reference_constraint_check(NEW.tenant_id,NEW.id);
  ELSE
    PERFORM fiber._endpoint_reference_constraint_check(NEW.tenant_id,NEW.endpoint_id);
  END IF;
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER connection_endpoint_typed_ref_ck AFTER INSERT OR UPDATE ON fiber.connection_endpoint
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._endpoint_reference_constraint_trigger();
CREATE CONSTRAINT TRIGGER endpoint_port_typed_ref_ck AFTER INSERT OR UPDATE ON fiber.endpoint_port_ref
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._endpoint_reference_constraint_trigger();
CREATE CONSTRAINT TRIGGER endpoint_strand_typed_ref_ck AFTER INSERT OR UPDATE ON fiber.endpoint_strand_end_ref
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._endpoint_reference_constraint_trigger();

CREATE FUNCTION fiber._connection_constraint_trigger() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
BEGIN
  IF TG_TABLE_NAME='connection_claim' THEN
    PERFORM fiber._connection_constraint_check(NEW.tenant_id,NEW.id);
  ELSE
    PERFORM fiber._connection_constraint_check(NEW.tenant_id,NEW.claim_id);
  END IF;
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER connection_claim_complete_ck AFTER INSERT OR UPDATE ON fiber.connection_claim
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._connection_constraint_trigger();
CREATE CONSTRAINT TRIGGER connection_claim_endpoint_complete_ck AFTER INSERT OR UPDATE ON fiber.connection_claim_endpoint
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fiber._connection_constraint_trigger();

CREATE FUNCTION fiber._enqueue_active_port_connection_event(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_port_id uuid,
  p_endpoint_id uuid,p_endpoint_version bigint,p_claim_id uuid,p_claim_status text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_event_id uuid:=extensions.gen_random_uuid(); v_payload jsonb;
BEGIN
  IF p_port_id IS NULL OR p_endpoint_id IS NULL OR p_endpoint_version IS NULL OR
     p_endpoint_version<1 OR p_claim_status NOT IN ('ACTIVE','CLOSED','RETIRED') THEN
    RAISE EXCEPTION 'active port event is invalid' USING ERRCODE='22023';
  END IF;
  v_payload:=jsonb_build_object('tenantId',p_tenant_id,'portId',p_port_id,
    'endpointId',p_endpoint_id,'claimId',p_claim_id,'claimStatus',p_claim_status,
    'requestId',p_request_id,'correlationId',p_request_id,'causationId',p_request_id,
    'changedAt',clock_timestamp());
  PERFORM infra.enqueue_outbox_event(v_event_id,'D05',p_port_id,p_endpoint_version,
    'active_port.connection.changed.v1',1,'TENANT',p_tenant_id,
    convert_to(jsonb_build_object('eventId',v_event_id,
      'eventType','active_port.connection.changed.v1','payload',v_payload,
      'schemaVersion',1)::text,'UTF8'));
END
$$;

CREATE FUNCTION fiber.update_port_attributes_with_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_port_id uuid,p_expected_version bigint,
  p_idempotency_key text,p_request_hash bytea,p_attributes jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_port jsonb; v_equipment jsonb; v_snapshot fiber.d04_reference_snapshot;
  v_endpoint uuid; v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_current_claim_ids uuid[];
  v_group_ids uuid[]:=ARRAY[]::uuid[]; v_current_group_ids uuid[];
  v_assignment_ids uuid[]:=ARRAY[]::uuid[];
  v_current_assignment_ids uuid[]; v_endpoints uuid[]:=ARRAY[]::uuid[];
  v_hash bytea; v_operation_id uuid:=extensions.gen_random_uuid(); v_clearance uuid;
  v_existing uuid; v_status integer:=200; v_changed_at timestamptz; v_endpoint_version bigint;
  v_item text;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.connect');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR p_attributes IS NULL OR
     jsonb_typeof(p_attributes)<>'object' OR p_attributes='{}'::jsonb THEN
    RAISE EXCEPTION 'coordinated port attribute request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,
    'PATCH:/fiber/ports/'||p_port_id||'/attributes',p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
    IF v_port IS NULL THEN RAISE EXCEPTION 'physical port is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN v_port||jsonb_build_object('replayed',true);
  END IF;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_port IS NULL OR (v_port->>'rowVersion')::bigint<>p_expected_version OR
     v_port->>'connectivityState'<>'REFERENCEABLE' THEN
    RAISE EXCEPTION 'physical port is unavailable or stale' USING ERRCODE='40001';
  END IF;
  SELECT endpoint_id INTO v_endpoint FROM fiber.endpoint_port_ref
    WHERE tenant_id=p_tenant_id AND physical_port_id=p_port_id;
  IF v_endpoint IS NULL THEN
    RAISE EXCEPTION 'physical port topology reference is unavailable' USING ERRCODE='23503';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT ce.endpoint_id ORDER BY ce.endpoint_id),ARRAY[]::uuid[])
    INTO v_claim_ids,v_endpoints FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND ce.endpoint_id=v_endpoint;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[]),
         COALESCE(array_agg(a.id ORDER BY a.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT a.endpoint_id ORDER BY a.endpoint_id),ARRAY[]::uuid[])
    INTO v_group_ids,v_assignment_ids,v_endpoints FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=p_port_id AND a.valid_to IS NULL;
  v_endpoints:=ARRAY(SELECT DISTINCT endpoint_id FROM unnest(
      COALESCE(v_endpoints,ARRAY[]::uuid[])||ARRAY[v_endpoint]) x(endpoint_id)
      ORDER BY endpoint_id);
  IF (p_attributes ?| ARRAY['portType','connector','direction','fiberMode',
        'wavelengthNm','reachM','opticalProvenance']) AND
      (cardinality(v_claim_ids)>0 OR cardinality(v_assignment_ids)>0) THEN
    RAISE EXCEPTION 'capability changes require a disconnection or splitter version operation'
      USING ERRCODE='23514';
  END IF;
  v_hash:=extensions.digest(convert_to(jsonb_build_object('tenantId',p_tenant_id,
    'targetKind','PORT','targetId',p_port_id,'portVersion',p_expected_version,
    'endpointIds',to_jsonb(v_endpoints),'claimIds',to_jsonb(v_claim_ids),
    'splitterGroupIds',to_jsonb(v_group_ids),'assignmentIds',to_jsonb(v_assignment_ids),
    'attributes',p_attributes,'operation','ATTRIBUTE_CHANGE')::text,'UTF8'),'sha256');
  PERFORM 1 FROM fiber.splitter_map_group g JOIN unnest(v_group_ids) x(id) ON x.id=g.id
    WHERE g.tenant_id=p_tenant_id ORDER BY g.id FOR UPDATE OF g;
  PERFORM physical.lock_port_for_connectivity(
    p_tenant_id,p_principal_id,p_port_id,p_expected_version);
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'PORT',p_port_id,'ATTRIBUTE_CHANGE',p_expected_version,v_operation_id,v_hash,
    clock_timestamp()+interval '30 seconds');
  -- L4: lock the complete endpoint set before revisions or mapping/claim rows.
  PERFORM 1 FROM fiber.connection_endpoint e JOIN unnest(v_endpoints) x(id) ON x.id=e.id
    WHERE e.tenant_id=p_tenant_id ORDER BY e.id FOR UPDATE OF e;
  -- L5: materialize and lock every endpoint shard in deterministic order.
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,shard_id,0 FROM (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
        FROM unnest(v_endpoints) x(id)
    ) affected ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  PERFORM 1 FROM fiber.topology_revision_shard r
    WHERE r.tenant_id=p_tenant_id AND r.shard_id IN (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) FROM unnest(v_endpoints) x(id))
    ORDER BY r.shard_id FOR UPDATE;
  -- L6: lock claims and assignments, then revalidate the preflight affected set.
  PERFORM 1 FROM fiber.connection_claim c JOIN unnest(v_claim_ids) x(id) ON x.id=c.id
    WHERE c.tenant_id=p_tenant_id ORDER BY c.id FOR UPDATE OF c;
  PERFORM 1 FROM fiber.splitter_port_assignment a JOIN unnest(v_assignment_ids) x(id) ON x.id=a.id
    WHERE a.tenant_id=p_tenant_id ORDER BY a.id FOR UPDATE OF a;
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[])
    INTO v_current_claim_ids FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND ce.endpoint_id=v_endpoint;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[]),
         COALESCE(array_agg(a.id ORDER BY a.id),ARRAY[]::uuid[])
    INTO v_current_group_ids,v_current_assignment_ids FROM fiber.splitter_port_assignment a
    WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=p_port_id AND a.valid_to IS NULL;
  IF v_claim_ids IS DISTINCT FROM v_current_claim_ids OR
     v_group_ids IS DISTINCT FROM v_current_group_ids OR
     v_assignment_ids IS DISTINCT FROM v_current_assignment_ids THEN
    RAISE EXCEPTION 'port attribute affected set changed' USING ERRCODE='PT412';
  END IF;
  -- D05 snapshot history is locked at L6 before the D04 command performs any writes.
  SELECT * INTO v_snapshot FROM fiber.d04_reference_snapshot s
    WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=p_port_id AND s.valid_to IS NULL
    ORDER BY s.valid_from DESC LIMIT 1 FOR UPDATE;
  IF NOT FOUND OR v_snapshot.d04_port_row_version<>p_expected_version OR
     v_snapshot.snapshot_hash IS DISTINCT FROM extensions.digest(
       convert_to(v_snapshot.snapshot_payload::text,'UTF8'),'sha256') THEN
    RAISE EXCEPTION 'current D04 port snapshot is unavailable or corrupt' USING ERRCODE='23514';
  END IF;
  v_port:=physical.coordinated_port_attributes(p_tenant_id,p_principal_id,p_request_id,
    p_port_id,p_expected_version,v_clearance,v_operation_id,v_hash,p_attributes);
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
    WHERE tenant_id=p_tenant_id AND id=v_endpoint RETURNING row_version INTO v_endpoint_version;
  PERFORM fiber.bump_topology_revisions(p_tenant_id,ARRAY[v_endpoint]);
  v_changed_at:=greatest(clock_timestamp(),v_snapshot.valid_from+interval '1 microsecond');
  UPDATE fiber.d04_reference_snapshot SET valid_to=v_changed_at
    WHERE tenant_id=p_tenant_id AND id=v_snapshot.id;
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,(v_port->>'equipmentId')::uuid);
  IF v_equipment IS NULL THEN
    RAISE EXCEPTION 'post-update equipment snapshot is unavailable' USING ERRCODE='23503';
  END IF;
  INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
      d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
      captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
    VALUES(p_tenant_id,p_port_id,(v_port->>'rowVersion')::bigint,
      (v_equipment->>'equipmentId')::uuid,(v_equipment->>'rowVersion')::bigint,
      v_equipment->>'equipmentTypeKey',(v_equipment->>'equipmentTypeVersion')::bigint,
      v_changed_at,v_changed_at,jsonb_build_object('port',v_port,'equipment',v_equipment),
      extensions.digest(convert_to(jsonb_build_object('port',v_port,'equipment',v_equipment)::text,'UTF8'),'sha256'),
      v_operation_id);
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_port_id,
    (v_port->>'rowVersion')::bigint,'fiber.port.attributes.coordinated','plant.changed.v1',
    ARRAY(SELECT key FROM jsonb_object_keys(p_attributes) key ORDER BY key),
    jsonb_build_object('portId',p_port_id,'status','ACTIVE','d04RowVersion',(v_port->>'rowVersion')::bigint));
  PERFORM fiber._enqueue_active_port_connection_event(p_tenant_id,p_principal_id,p_request_id,
    p_port_id,v_endpoint,v_endpoint_version,NULL,'ACTIVE');
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'PATCH:/fiber/ports/attributes/'||p_port_id,p_idempotency_key,v_status,p_port_id);
  RETURN v_port||jsonb_build_object('replayed',false,'snapshotValidFrom',v_changed_at);
END
$$;

CREATE FUNCTION fiber.create_connection(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_idempotency_key text,p_request_hash bytea,
  p_claim_kind text,p_end_a_kind text,p_end_a_id uuid,p_end_a_version bigint,
  p_end_b_kind text,p_end_b_id uuid,p_end_b_version bigint,p_metadata jsonb,
  p_trace_id uuid,p_trace_digest text,p_trace_anchor_ids uuid[]
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_claim_id uuid; v_a uuid; v_b uuid; v_existing uuid; v_start timestamptz;
  v_status integer:=201; v_permission text; v_result jsonb; v_assembly_id uuid;
  v_port jsonb; v_port_b jsonb;
  v_strand_version bigint; v_endpoint uuid;
BEGIN
  v_permission:=CASE p_claim_kind WHEN 'SPLICE' THEN 'fiber.splice'
    WHEN 'PATCH' THEN 'fiber.patch' WHEN 'TERMINATION' THEN 'fiber.connect' ELSE NULL END;
  IF v_permission IS NULL OR p_metadata IS NULL OR jsonb_typeof(p_metadata)<>'object' OR
     octet_length(p_metadata::text)>8192 OR p_request_hash IS NULL OR octet_length(p_request_hash)<>32 THEN
    RAISE EXCEPTION 'connection request is invalid' USING ERRCODE='22023';
  END IF;
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,v_permission);
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,'POST:/fiber/connections',
    p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    SELECT jsonb_build_object('claimId',c.id,'claimKind',c.claim_kind,'status',c.status,
      'version',c.version,'validFrom',c.valid_from,'metadata',c.metadata,
      'assemblyId',(SELECT j.assembly_id FROM fiber.splice_joint j
        WHERE j.tenant_id=c.tenant_id AND j.claim_id=c.id),'replayed',true)
      INTO v_result FROM fiber.connection_claim c WHERE c.tenant_id=p_tenant_id AND c.id=v_existing;
    RETURN v_result;
  END IF;
  -- L2: lock and revalidate D04 targets before any D05 endpoint/shard locks.
  IF p_end_a_kind='D04_PORT' AND p_end_b_kind='D04_PORT' THEN
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_end_a_id);
    v_port_b:=physical.get_port(p_tenant_id,p_principal_id,p_end_b_id);
    IF v_port IS NULL OR v_port_b IS NULL THEN
      RAISE EXCEPTION 'physical port is unavailable' USING ERRCODE='23503';
    END IF;
    IF (v_port->>'equipmentId')::uuid<(v_port_b->>'equipmentId')::uuid OR
       ((v_port->>'equipmentId')::uuid=(v_port_b->>'equipmentId')::uuid AND p_end_a_id<p_end_b_id) THEN
      PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,p_end_a_id,p_end_a_version);
      PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,p_end_b_id,p_end_b_version);
    ELSE
      PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,p_end_b_id,p_end_b_version);
      PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,p_end_a_id,p_end_a_version);
    END IF;
  ELSIF p_end_a_kind='D04_PORT' THEN
    PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,p_end_a_id,p_end_a_version);
  ELSIF p_end_b_kind='D04_PORT' THEN
    PERFORM physical.lock_port_for_connectivity(p_tenant_id,p_principal_id,p_end_b_id,p_end_b_version);
  END IF;
  IF p_end_a_kind='D04_PORT' AND p_end_b_kind='D04_PORT' THEN
    IF p_end_a_id<p_end_b_id THEN
      PERFORM fiber._prepare_connectivity_port(p_tenant_id,p_principal_id,p_end_a_id,p_end_a_version,p_request_id);
      PERFORM fiber._prepare_connectivity_port(p_tenant_id,p_principal_id,p_end_b_id,p_end_b_version,p_request_id);
    ELSE
      PERFORM fiber._prepare_connectivity_port(p_tenant_id,p_principal_id,p_end_b_id,p_end_b_version,p_request_id);
      PERFORM fiber._prepare_connectivity_port(p_tenant_id,p_principal_id,p_end_a_id,p_end_a_version,p_request_id);
    END IF;
  ELSIF p_end_a_kind='D04_PORT' THEN
    PERFORM fiber._prepare_connectivity_port(p_tenant_id,p_principal_id,p_end_a_id,p_end_a_version,p_request_id);
  ELSIF p_end_b_kind='D04_PORT' THEN
    PERFORM fiber._prepare_connectivity_port(p_tenant_id,p_principal_id,p_end_b_id,p_end_b_version,p_request_id);
  END IF;
  IF p_end_a_kind='STRAND_END' THEN
    v_a:=fiber._connection_endpoint_for_strand(p_tenant_id,p_end_a_id);
  ELSIF p_end_a_kind='D04_PORT' THEN
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_end_a_id);
    v_a:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,p_end_a_id,
      (v_port->>'rowVersion')::bigint,p_request_id);
  ELSE RAISE EXCEPTION 'endpoint type is invalid' USING ERRCODE='22023'; END IF;
  IF p_end_b_kind='STRAND_END' THEN
    v_b:=fiber._connection_endpoint_for_strand(p_tenant_id,p_end_b_id);
  ELSIF p_end_b_kind='D04_PORT' THEN
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_end_b_id);
    v_b:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,p_end_b_id,
      (v_port->>'rowVersion')::bigint,p_request_id);
  ELSE RAISE EXCEPTION 'endpoint type is invalid' USING ERRCODE='22023'; END IF;
  IF v_a=v_b OR (p_claim_kind='TERMINATION' AND
      NOT ((p_end_a_kind='STRAND_END' AND p_end_b_kind='D04_PORT') OR
           (p_end_b_kind='STRAND_END' AND p_end_a_kind='D04_PORT'))) OR
     (p_claim_kind='SPLICE' AND (p_end_a_kind<>'STRAND_END' OR p_end_b_kind<>'STRAND_END')) THEN
    RAISE EXCEPTION 'endpoint types do not match connection kind' USING ERRCODE='23514';
  END IF;
  IF (p_trace_id IS NULL)<>(p_trace_digest IS NULL) OR
     (p_trace_id IS NULL)<>(COALESCE(cardinality(p_trace_anchor_ids),0)=0) THEN
    RAISE EXCEPTION 'topology observation precondition is invalid' USING ERRCODE='22023';
  END IF;
  IF p_trace_id IS NOT NULL THEN
    PERFORM fiber.validate_trace_observation(p_tenant_id,p_principal_id,p_trace_id,
      p_trace_digest,p_trace_anchor_ids,ARRAY[v_a,v_b]);
    IF p_end_a_kind='STRAND_END' AND NOT v_a=ANY(p_trace_anchor_ids) THEN
      IF p_end_a_version IS NULL THEN
        RAISE EXCEPTION 'unobserved strand endpoint requires its current version' USING ERRCODE='22023';
      END IF;
      SELECT s.row_version INTO v_strand_version FROM fiber.strand_end se
        JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
        WHERE se.tenant_id=p_tenant_id AND se.id=p_end_a_id FOR UPDATE OF s;
      IF v_strand_version IS DISTINCT FROM p_end_a_version THEN
        RAISE EXCEPTION 'unobserved strand endpoint version is stale' USING ERRCODE='PT412';
      END IF;
    END IF;
    IF p_end_b_kind='STRAND_END' AND NOT v_b=ANY(p_trace_anchor_ids) THEN
      IF p_end_b_version IS NULL THEN
        RAISE EXCEPTION 'unobserved strand endpoint requires its current version' USING ERRCODE='22023';
      END IF;
      SELECT s.row_version INTO v_strand_version FROM fiber.strand_end se
        JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
        WHERE se.tenant_id=p_tenant_id AND se.id=p_end_b_id FOR UPDATE OF s;
      IF v_strand_version IS DISTINCT FROM p_end_b_version THEN
        RAISE EXCEPTION 'unobserved strand endpoint version is stale' USING ERRCODE='PT412';
      END IF;
    END IF;
  ELSE
    PERFORM 1 FROM fiber.connection_endpoint e
      WHERE e.tenant_id=p_tenant_id AND e.id=ANY(ARRAY[v_a,v_b])
      ORDER BY e.id FOR UPDATE;
    INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
      SELECT p_tenant_id,shard_id,0 FROM (
        SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
          FROM unnest(ARRAY[v_a,v_b]) x(id)
      ) affected ON CONFLICT (tenant_id,shard_id) DO NOTHING;
    PERFORM 1 FROM fiber.topology_revision_shard r
      WHERE r.tenant_id=p_tenant_id AND r.shard_id IN (
        SELECT DISTINCT fiber.endpoint_revision_shard(id) FROM unnest(ARRAY[v_a,v_b]) x(id))
      ORDER BY r.shard_id FOR UPDATE;
  END IF;
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
    WHERE tenant_id=p_tenant_id AND id=ANY(ARRAY[v_a,v_b]);
  PERFORM fiber.bump_topology_revisions(p_tenant_id,ARRAY[v_a,v_b]);
  v_start:=clock_timestamp();
  INSERT INTO fiber.connection_claim(tenant_id,claim_kind,valid_from,operation_id,actor_ref,metadata)
    VALUES(p_tenant_id,p_claim_kind,v_start,extensions.gen_random_uuid(),p_principal_id,p_metadata)
    RETURNING id INTO v_claim_id;
  INSERT INTO fiber.connection_claim_endpoint(tenant_id,claim_id,claim_kind,claim_valid_from,
      role,endpoint_id,valid_from)
    VALUES(p_tenant_id,v_claim_id,p_claim_kind,v_start,'A',v_a,v_start),
          (p_tenant_id,v_claim_id,p_claim_kind,v_start,'B',v_b,v_start);
  IF p_claim_kind='SPLICE' THEN
    IF p_metadata ? 'assemblyId' THEN
      v_assembly_id:=(p_metadata->>'assemblyId')::uuid;
      IF NOT EXISTS (SELECT 1 FROM fiber.splice_assembly a WHERE a.tenant_id=p_tenant_id
          AND a.id=v_assembly_id AND a.status='ACTIVE') THEN
        RAISE EXCEPTION 'splice assembly is unavailable' USING ERRCODE='23503';
      END IF;
    ELSE
      INSERT INTO fiber.splice_assembly(tenant_id,assembly_code,assembly_code_key,created_by_ref)
        VALUES(p_tenant_id,'splice-'||v_claim_id::text,
          'splice-'||replace(v_claim_id::text,'-',''),p_principal_id)
        RETURNING id INTO v_assembly_id;
    END IF;
    INSERT INTO fiber.splice_joint(tenant_id,claim_id,assembly_id,end_a_id,end_b_id)
      VALUES(p_tenant_id,v_claim_id,v_assembly_id,
        CASE WHEN p_end_a_kind='STRAND_END' THEN p_end_a_id ELSE p_end_b_id END,
        CASE WHEN p_end_a_kind='STRAND_END' THEN p_end_b_id ELSE p_end_a_id END);
  ELSIF p_claim_kind='TERMINATION' THEN
    INSERT INTO fiber.termination(tenant_id,claim_id,strand_end_id,endpoint_strand_id,
        physical_port_id,endpoint_port_id,d04_port_row_version)
    SELECT p_tenant_id,v_claim_id,se.strand_end_id,se.endpoint_id,pr.physical_port_id,
      pr.endpoint_id,pr.d04_port_row_version
    FROM fiber.endpoint_strand_end_ref se CROSS JOIN fiber.endpoint_port_ref pr
    WHERE se.tenant_id=p_tenant_id AND pr.tenant_id=p_tenant_id
      AND se.endpoint_id=CASE WHEN p_end_a_kind='STRAND_END' THEN v_a ELSE v_b END
      AND pr.endpoint_id=CASE WHEN p_end_a_kind='D04_PORT' THEN v_a ELSE v_b END;
  ELSIF p_claim_kind='PATCH' THEN
    INSERT INTO fiber.patch(tenant_id,claim_id,endpoint_a_id,endpoint_b_id,
      patch_identifier,provenance)
    VALUES(p_tenant_id,v_claim_id,v_a,v_b,p_metadata->>'patchIdentifier',
      COALESCE(p_metadata->'provenance','{}'::jsonb));
  END IF;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_claim_id,1,
    'fiber.connection.created','connectivity.claim.changed.v1',ARRAY['claim','endpoints'],
    jsonb_build_object('claimId',v_claim_id,'claimKind',p_claim_kind,'status','ACTIVE'));
  FOR v_endpoint IN SELECT pr.endpoint_id FROM fiber.endpoint_port_ref pr
      WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id=ANY(ARRAY[v_a,v_b])
      ORDER BY pr.physical_port_id
  LOOP
    PERFORM fiber._enqueue_active_port_connection_event(p_tenant_id,p_principal_id,p_request_id,
      (SELECT physical_port_id FROM fiber.endpoint_port_ref
        WHERE tenant_id=p_tenant_id AND endpoint_id=v_endpoint),v_endpoint,
      (SELECT row_version FROM fiber.connection_endpoint
        WHERE tenant_id=p_tenant_id AND id=v_endpoint),v_claim_id,'ACTIVE');
  END LOOP;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/connections',p_idempotency_key,v_status,v_claim_id);
  RETURN jsonb_build_object('claimId',v_claim_id,'claimKind',p_claim_kind,'status','ACTIVE',
    'version',1,'validFrom',v_start,'metadata',p_metadata,
    'assemblyId',v_assembly_id,'replayed',false);
END
$$;

CREATE FUNCTION fiber.create_splice_assembly(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_idempotency_key text,
  p_request_hash bytea,p_code text,p_closure_equipment_id uuid,p_closure_equipment_version bigint
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_equipment jsonb; v_assembly_id uuid; v_existing uuid; v_version bigint:=1;
  v_status integer:=201;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.splice');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     (p_closure_equipment_id IS NULL)<>(p_closure_equipment_version IS NULL) THEN
    RAISE EXCEPTION 'splice assembly request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,'POST:/fiber/splice-assemblies',
    p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    SELECT jsonb_build_object('assemblyId',a.id,'assemblyCode',a.assembly_code,
      'closureEquipmentId',a.closure_equipment_id,'rowVersion',a.row_version,'status',a.status,
      'replayed',true) INTO STRICT v_equipment FROM fiber.splice_assembly a
      WHERE a.tenant_id=p_tenant_id AND a.id=v_existing;
    RETURN v_equipment;
  END IF;
  IF p_closure_equipment_id IS NOT NULL THEN
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_closure_equipment_id);
    IF v_equipment IS NULL OR (v_equipment->>'rowVersion')::bigint<>p_closure_equipment_version OR
       v_equipment->>'lifecycle'<>'INSTALLED' OR v_equipment->>'equipmentTypeKey'<>'CLOSURE' THEN
      RAISE EXCEPTION 'splice closure equipment is unavailable' USING ERRCODE='23503';
    END IF;
    IF v_equipment->>'connectivityState'='UNREFERENCED' THEN
      PERFORM physical.mark_connectivity_reference(p_tenant_id,p_principal_id,'EQUIPMENT',
        p_closure_equipment_id,(v_equipment->>'rowVersion')::bigint,p_request_id);
      v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_closure_equipment_id);
    END IF;
    v_version:=(v_equipment->>'rowVersion')::bigint;
  END IF;
  INSERT INTO fiber.splice_assembly(tenant_id,assembly_code,assembly_code_key,
      closure_equipment_id,closure_equipment_row_version,created_by_ref)
    VALUES(p_tenant_id,p_code,lower(p_code),p_closure_equipment_id,
      CASE WHEN p_closure_equipment_id IS NULL THEN NULL ELSE v_version END,p_principal_id)
    RETURNING id INTO v_assembly_id;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,v_assembly_id,1,
    'fiber.splice_assembly.created','plant.changed.v1',ARRAY['assemblyCode','closureEquipmentId'],
    jsonb_build_object('assemblyId',v_assembly_id,'status','ACTIVE'));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/splice-assemblies',p_idempotency_key,v_status,v_assembly_id);
  RETURN jsonb_build_object('assemblyId',v_assembly_id,'assemblyCode',p_code,
    'closureEquipmentId',p_closure_equipment_id,'rowVersion',1,'status','ACTIVE','replayed',false);
END
$$;

CREATE FUNCTION fiber.retire_port_with_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_port_id uuid,
  p_expected_version bigint,p_idempotency_key text,p_request_hash bytea
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_port jsonb; v_clearance uuid; v_operation_id uuid:=extensions.gen_random_uuid();
  v_endpoint uuid; v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_group_ids uuid[]:=ARRAY[]::uuid[];
  v_assignment_ids uuid[]:=ARRAY[]::uuid[]; v_endpoints uuid[]:=ARRAY[]::uuid[];
  v_check_claim_ids uuid[]; v_check_group_ids uuid[]; v_check_assignment_ids uuid[];
  v_check_endpoints uuid[];
  v_hash bytea; v_claim fiber.connection_claim; v_closed_at timestamptz;
  v_existing uuid; v_status integer:=200; v_transition jsonb; v_equipment jsonb;
  v_snapshot fiber.d04_reference_snapshot; v_snapshot_payload jsonb; v_snapshot_time timestamptz;
  v_port_id uuid; v_endpoint_version bigint;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.connect');
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,'POST:/fiber/ports/retire',
    p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
    RETURN jsonb_build_object('port',v_port,'replayed',true);
  END IF;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_port IS NULL THEN RAISE EXCEPTION 'physical port is unavailable' USING ERRCODE='P0002'; END IF;
  IF (v_port->>'rowVersion')::bigint<>p_expected_version THEN
    RAISE EXCEPTION 'physical port version is stale' USING ERRCODE='40001';
  END IF;
  IF v_port->>'lifecycle'<>'ACTIVE' OR v_port->>'connectivityState'<>'REFERENCEABLE' THEN
    RAISE EXCEPTION 'physical port is unavailable for coordinated retirement' USING ERRCODE='23503';
  END IF;
  SELECT endpoint_id INTO v_endpoint FROM fiber.endpoint_port_ref
    WHERE tenant_id=p_tenant_id AND physical_port_id=p_port_id;
  IF v_endpoint IS NULL THEN
    RAISE EXCEPTION 'port has no D05 topology reference' USING ERRCODE='23503';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT ce.endpoint_id ORDER BY ce.endpoint_id),ARRAY[]::uuid[])
    INTO v_claim_ids,v_endpoints
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND ce.endpoint_id=v_endpoint;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_group_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=p_port_id AND a.valid_to IS NULL;
  SELECT COALESCE(array_agg(a.id ORDER BY a.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT a.endpoint_id ORDER BY a.endpoint_id),ARRAY[]::uuid[])
    INTO v_assignment_ids,v_endpoints FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_group_ids) AND a.valid_to IS NULL;
  SELECT ARRAY(SELECT DISTINCT endpoint_id FROM unnest(
      COALESCE(v_endpoints,ARRAY[]::uuid[])||ARRAY[v_endpoint]||
      COALESCE((SELECT array_agg(ce.endpoint_id) FROM fiber.connection_claim_endpoint ce
        WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=ANY(v_claim_ids)),ARRAY[]::uuid[])) x(endpoint_id)
      ORDER BY endpoint_id) INTO v_endpoints;
  v_hash:=extensions.digest(convert_to(jsonb_build_object('tenantId',p_tenant_id,
    'targetKind','PORT','targetId',p_port_id,'portVersion',p_expected_version,
    'claimIds',to_jsonb(v_claim_ids),'endpointIds',to_jsonb(v_endpoints),
    'splitterGroupIds',to_jsonb(v_group_ids),'assignmentIds',to_jsonb(v_assignment_ids),
    'operation','RETIRE')::text,'UTF8'),'sha256');
  -- L1: lock D05 splitter roots before D04 target/clearance locks.
  PERFORM 1 FROM fiber.splitter_map_group g JOIN unnest(v_group_ids) x(id) ON x.id=g.id
    WHERE g.tenant_id=p_tenant_id ORDER BY g.id FOR UPDATE OF g;
  PERFORM physical.lock_port_for_connectivity(
    p_tenant_id,p_principal_id,p_port_id,p_expected_version);
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'PORT',p_port_id,'RETIRE',p_expected_version,v_operation_id,v_hash,
    clock_timestamp()+interval '30 seconds');
  -- L4: lock all affected typed endpoints before revision or claim/mapping locks.
  PERFORM 1 FROM fiber.connection_endpoint e JOIN unnest(v_endpoints) x(id) ON x.id=e.id
    WHERE e.tenant_id=p_tenant_id ORDER BY e.id FOR UPDATE OF e;
  -- L5: materialize and lock all affected revision shards in ascending order.
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,shard_id,0 FROM (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
        FROM unnest(v_endpoints) x(id)
    ) affected ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  PERFORM 1 FROM fiber.topology_revision_shard r
    WHERE r.tenant_id=p_tenant_id AND r.shard_id IN (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) FROM unnest(v_endpoints) x(id))
    ORDER BY r.shard_id FOR UPDATE;
  -- L6: lock claims, assignments and the current historical snapshot.
  PERFORM 1 FROM fiber.connection_claim c JOIN unnest(v_claim_ids) x(id) ON x.id=c.id
    WHERE c.tenant_id=p_tenant_id ORDER BY c.id FOR UPDATE OF c;
  PERFORM 1 FROM fiber.splitter_port_assignment a JOIN unnest(v_assignment_ids) x(id) ON x.id=a.id
    WHERE a.tenant_id=p_tenant_id ORDER BY a.id FOR UPDATE OF a;
  SELECT * INTO v_snapshot FROM fiber.d04_reference_snapshot s
    WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=p_port_id AND s.valid_to IS NULL
    ORDER BY s.id FOR UPDATE OF s;
  IF NOT FOUND OR v_snapshot.d04_port_row_version<>p_expected_version OR
     v_snapshot.snapshot_hash IS DISTINCT FROM extensions.digest(
       convert_to(v_snapshot.snapshot_payload::text,'UTF8'),'sha256') THEN
    RAISE EXCEPTION 'historical D04 port snapshot is unavailable or corrupt' USING ERRCODE='23503';
  END IF;
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT ce.endpoint_id ORDER BY ce.endpoint_id),ARRAY[]::uuid[])
    INTO v_check_claim_ids,v_check_endpoints
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND ce.endpoint_id=v_endpoint;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_check_group_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=p_port_id AND a.valid_to IS NULL;
  SELECT COALESCE(array_agg(a.id ORDER BY a.id),ARRAY[]::uuid[])
    INTO v_check_assignment_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_check_group_ids) AND a.valid_to IS NULL;
  SELECT ARRAY(SELECT DISTINCT endpoint_id FROM unnest(
      COALESCE(v_check_endpoints,ARRAY[]::uuid[])||ARRAY[v_endpoint]||
      COALESCE((SELECT array_agg(ce.endpoint_id) FROM fiber.connection_claim_endpoint ce
        WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=ANY(v_check_claim_ids)),ARRAY[]::uuid[])||
      COALESCE((SELECT array_agg(a.endpoint_id) FROM fiber.splitter_port_assignment a
        WHERE a.tenant_id=p_tenant_id AND a.group_id=ANY(v_check_group_ids) AND a.valid_to IS NULL),
        ARRAY[]::uuid[])) x(endpoint_id) ORDER BY endpoint_id) INTO v_check_endpoints;
  IF v_claim_ids IS DISTINCT FROM v_check_claim_ids OR
     v_group_ids IS DISTINCT FROM v_check_group_ids OR
     v_assignment_ids IS DISTINCT FROM v_check_assignment_ids OR
     v_endpoints IS DISTINCT FROM v_check_endpoints THEN
    RAISE EXCEPTION 'port retirement affected set changed' USING ERRCODE='PT412';
  END IF;
  -- D04 target and clearance were locked by clearance registration at L2/L3.
  -- All L4-L6 rows are now prelocked, so the owner transition may perform writes.
  v_transition:=physical.coordinated_port_lifecycle(p_tenant_id,p_principal_id,p_request_id,
    p_port_id,p_expected_version,'RETIRED',v_clearance,'RETIRE',v_operation_id,v_hash);
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
    WHERE tenant_id=p_tenant_id AND id=ANY(v_endpoints);
  PERFORM fiber.bump_topology_revisions(p_tenant_id,v_endpoints);
  v_closed_at:=greatest(clock_timestamp(),v_snapshot.valid_from+interval '1 microsecond');
  FOR v_claim IN SELECT c.* FROM fiber.connection_claim c
    JOIN unnest(v_claim_ids) x(id) ON x.id=c.id
    WHERE c.tenant_id=p_tenant_id ORDER BY c.id
  LOOP
    v_closed_at:=greatest(v_closed_at,v_claim.valid_from+interval '1 microsecond');
  END LOOP;
  UPDATE fiber.connection_claim SET status='CLOSED',version=version+1,
    valid_to=v_closed_at,closed_at=v_closed_at
   WHERE tenant_id=p_tenant_id AND id=ANY(v_claim_ids) AND status='ACTIVE';
  UPDATE fiber.connection_claim_endpoint SET claim_valid_to=v_closed_at,valid_to=v_closed_at
   WHERE tenant_id=p_tenant_id AND claim_id=ANY(v_claim_ids) AND valid_to IS NULL;
  UPDATE fiber.splitter_port_assignment SET valid_to=v_closed_at
   WHERE tenant_id=p_tenant_id AND id=ANY(v_assignment_ids) AND valid_to IS NULL;
  UPDATE fiber.splitter_map_version v SET valid_to=v_closed_at
   WHERE v.tenant_id=p_tenant_id AND v.id IN (
     SELECT DISTINCT a.version_id FROM fiber.splitter_port_assignment a
      WHERE a.tenant_id=p_tenant_id AND a.id=ANY(v_assignment_ids)) AND v.valid_to IS NULL;
  UPDATE fiber.splitter_map_group SET current_version_id=NULL,row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=ANY(v_group_ids);
  UPDATE fiber.d04_reference_snapshot SET valid_to=v_closed_at
    WHERE tenant_id=p_tenant_id AND id=v_snapshot.id AND valid_to IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'historical D04 port snapshot is unavailable' USING ERRCODE='23503';
  END IF;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,
    (v_port->>'equipmentId')::uuid);
  IF v_port IS NULL OR v_equipment IS NULL THEN
    RAISE EXCEPTION 'post-transition D04 snapshot is unavailable' USING ERRCODE='23503';
  END IF;
  v_snapshot_time:=v_closed_at;
  v_snapshot_payload:=jsonb_build_object('port',v_port,'equipment',v_equipment);
  v_hash:=extensions.digest(convert_to(v_snapshot_payload::text,'UTF8'),'sha256');
  INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
      d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
      captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
    VALUES(p_tenant_id,p_port_id,(v_port->>'rowVersion')::bigint,
      (v_equipment->>'equipmentId')::uuid,(v_equipment->>'rowVersion')::bigint,
      v_equipment->>'equipmentTypeKey',(v_equipment->>'equipmentTypeVersion')::bigint,
      v_snapshot_time,v_snapshot_time,v_snapshot_payload,v_hash,v_operation_id);
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_port_id,
    (v_transition->>'rowVersion')::bigint,'fiber.port.retired_with_connectivity',
    'connectivity.claim.changed.v1',ARRAY['portLifecycle','claims','splitterAssignments'],
    jsonb_build_object('portId',p_port_id,'closedClaimCount',cardinality(v_claim_ids),
      'closedSplitterGroupCount',cardinality(v_group_ids)));
  FOR v_endpoint,v_port_id,v_endpoint_version IN
    SELECT DISTINCT pr.endpoint_id,pr.physical_port_id,e.row_version
      FROM fiber.endpoint_port_ref pr JOIN fiber.connection_endpoint e
        ON e.tenant_id=pr.tenant_id AND e.id=pr.endpoint_id
     WHERE pr.tenant_id=p_tenant_id AND
       (pr.physical_port_id=p_port_id OR pr.endpoint_id IN (
         SELECT ce.endpoint_id FROM fiber.connection_claim_endpoint ce
          WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=ANY(v_claim_ids)))
     ORDER BY pr.physical_port_id
  LOOP
    PERFORM fiber._enqueue_active_port_connection_event(p_tenant_id,p_principal_id,p_request_id,
      v_port_id,v_endpoint,v_endpoint_version,NULL,
      CASE WHEN v_port_id=p_port_id THEN 'RETIRED' ELSE 'CLOSED' END);
  END LOOP;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/ports/retire',p_idempotency_key,v_status,p_port_id);
  RETURN jsonb_build_object('port',v_transition,'closedClaimIds',to_jsonb(v_claim_ids),
    'closedSplitterGroupIds',to_jsonb(v_group_ids),'replayed',false);
END
$$;

CREATE FUNCTION fiber.retire_splitter_equipment_with_connectivity(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_equipment_id uuid,
  p_expected_version bigint,p_idempotency_key text,p_request_hash bytea
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_equipment jsonb; v_locked jsonb; v_ports jsonb; v_port jsonb;
  v_initial_group_ids uuid[]:=ARRAY[]::uuid[]; v_locked_group_ids uuid[]:=ARRAY[]::uuid[];
  v_port_ids uuid[]:=ARRAY[]::uuid[]; v_referenced_port_ids uuid[]:=ARRAY[]::uuid[];
  v_retired_port_ids uuid[]:=ARRAY[]::uuid[]; v_closed_claim_ids uuid[]:=ARRAY[]::uuid[];
  v_closed_group_ids uuid[]:=ARRAY[]::uuid[]; v_result jsonb; v_port_result jsonb;
  v_existing uuid; v_status integer:=200; v_operation_id uuid:=extensions.gen_random_uuid();
  v_equipment_version bigint; v_clearance uuid; v_affected_hash bytea;
  v_remove_result jsonb; v_retire_result jsonb; v_retire_hash bytea; v_inner_key text;
  v_snapshot fiber.d04_reference_snapshot; v_snapshot_time timestamptz; v_snapshot_port_id uuid;
  v_port_snapshot jsonb; v_snapshot_payload jsonb; v_snapshot_hash bytea;
  v_preflight_claim_ids uuid[]:=ARRAY[]::uuid[]; v_after_claim_ids uuid[];
  v_preflight_assignment_ids uuid[]:=ARRAY[]::uuid[]; v_after_assignment_ids uuid[];
  v_preflight_endpoints uuid[]:=ARRAY[]::uuid[]; v_after_endpoints uuid[];
  v_shard smallint;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.connect');
  IF p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     p_expected_version IS NULL OR p_expected_version<1 THEN
    RAISE EXCEPTION 'splitter equipment retirement request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,
    'POST:/fiber/splitter-equipment/retire',p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,v_existing);
    IF v_equipment IS NULL THEN RAISE EXCEPTION 'equipment is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN jsonb_build_object('equipment',v_equipment,'retiredPortIds','[]'::jsonb,
      'closedClaimIds','[]'::jsonb,'closedSplitterGroupIds','[]'::jsonb,'replayed',true);
  END IF;

  v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
  IF v_equipment IS NULL OR v_equipment->>'equipmentTypeKey'<>'SPLITTER' OR
     v_equipment->>'connectivityState'<>'REFERENCEABLE' THEN
    RAISE EXCEPTION 'referenced splitter equipment is unavailable' USING ERRCODE='P0002';
  END IF;
  IF (v_equipment->>'rowVersion')::bigint<>p_expected_version THEN
    RAISE EXCEPTION 'splitter equipment version is stale' USING ERRCODE='40001';
  END IF;
  IF v_equipment->>'lifecycle'<>'INSTALLED' THEN
    RAISE EXCEPTION 'splitter equipment must be installed before coordinated retirement'
      USING ERRCODE='23514';
  END IF;
  SELECT COALESCE(jsonb_agg(port ORDER BY port->>'portId'),'[]'::jsonb)
    INTO v_ports FROM physical.list_ports(p_tenant_id,p_principal_id,p_equipment_id) port;
  SELECT COALESCE(array_agg((item->>'portId')::uuid ORDER BY (item->>'portId')::uuid),ARRAY[]::uuid[])
    INTO v_port_ids FROM jsonb_array_elements(v_ports) item;
  SELECT COALESCE(array_agg(DISTINCT a.group_id ORDER BY a.group_id),ARRAY[]::uuid[])
    INTO v_initial_group_ids FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=ANY(v_port_ids) AND a.valid_to IS NULL;

  -- L1: prelock every affected splitter aggregate in canonical UUID order.
  PERFORM 1 FROM fiber.splitter_map_group g
   WHERE g.tenant_id=p_tenant_id AND g.id=ANY(v_initial_group_ids)
   ORDER BY g.id FOR UPDATE OF g;

  -- L2: D04 owns the equipment and all of its port rows. This owner contract
  -- locks the equipment first, then the complete port set in UUID order.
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

  -- Expand the complete connected impact set once, then take its D05 locks in
  -- the global endpoint -> shard -> claim/assignment -> snapshot order. This
  -- prevents two equipment retirements connected by a patch from each holding
  -- their local endpoints while waiting for the other target's endpoint.
  SELECT COALESCE(array_agg(DISTINCT c.id ORDER BY c.id),ARRAY[]::uuid[]),
         COALESCE(array_agg(DISTINCT ce.endpoint_id ORDER BY ce.endpoint_id),ARRAY[]::uuid[])
    INTO v_preflight_claim_ids,v_preflight_endpoints
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
     AND pr.physical_port_id=ANY(v_referenced_port_ids);
  SELECT COALESCE(array_agg(DISTINCT a.id ORDER BY a.id),ARRAY[]::uuid[]),
         ARRAY[]::uuid[]
    INTO v_preflight_assignment_ids,v_after_endpoints
    FROM fiber.splitter_port_assignment a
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
    WHERE e.tenant_id=p_tenant_id AND e.id=ANY(v_preflight_endpoints)
    ORDER BY e.id FOR UPDATE;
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
    RAISE EXCEPTION 'splitter equipment affected set changed during lock preflight' USING ERRCODE='PT412';
  END IF;

  -- Port retirement is performed in deterministic port-ID order. The D04
  -- equipment and port locks and all affected group roots are already held;
  -- each nested command rechecks its endpoint/claim/shard set before writes.
  FOR v_port IN
    SELECT item FROM jsonb_array_elements(v_ports) item
     WHERE (item->>'portId')::uuid=ANY(v_referenced_port_ids)
       AND item->>'lifecycle'='ACTIVE'
     ORDER BY (item->>'portId')::uuid
  LOOP
    v_inner_key:='fiber-eqret-'||replace(v_operation_id::text,'-','')||'-'||
      replace((v_port->>'portId')::text,'-','');
    v_port_result:=fiber.retire_port_with_connectivity(p_tenant_id,p_principal_id,p_request_id,
      (v_port->>'portId')::uuid,(v_port->>'rowVersion')::bigint,v_inner_key,
      extensions.digest(convert_to(jsonb_build_object('operationId',v_operation_id,
        'portId',v_port->>'portId','rowVersion',v_port->>'rowVersion')::text,'UTF8'),'sha256'));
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
  v_inner_key:='fiber-eqret-remove-'||replace(v_operation_id::text,'-','');
  v_remove_result:=physical.coordinated_equipment_installation(p_tenant_id,p_principal_id,
    p_request_id,p_equipment_id,v_equipment_version,v_clearance,'REMOVE',v_operation_id,
    v_affected_hash,v_inner_key,extensions.digest(convert_to(jsonb_build_object(
      'reason','D05 coordinated splitter retirement')::text,'UTF8'),'sha256'),NULL,NULL,
    'D05 coordinated splitter retirement');
  v_equipment_version:=(v_remove_result->>'rowVersion')::bigint;
  v_retire_hash:=extensions.digest(convert_to(jsonb_build_object('targetKind','EQUIPMENT',
    'targetId',p_equipment_id,'equipmentVersion',v_equipment_version,
    'operation','RETIRE','operationId',v_operation_id)::text,'UTF8'),'sha256');
  v_clearance:=physical.register_connectivity_clearance(p_tenant_id,p_principal_id,
    'EQUIPMENT',p_equipment_id,'RETIRE',v_equipment_version,v_operation_id,v_retire_hash,
    clock_timestamp()+interval '30 seconds');
  v_retire_result:=physical.coordinated_equipment_lifecycle(p_tenant_id,p_principal_id,
    p_request_id,p_equipment_id,v_equipment_version,'RETIRED',v_clearance,'RETIRE',
    v_operation_id,v_retire_hash);
  SELECT COALESCE(max(s.valid_from),'-infinity'::timestamptz)
    INTO v_snapshot_time FROM fiber.d04_reference_snapshot s
   WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=ANY(v_referenced_port_ids)
     AND s.valid_to IS NULL;
  v_snapshot_time:=greatest(clock_timestamp(),v_snapshot_time+interval '1 microsecond');
  FOR v_snapshot IN SELECT s.* FROM fiber.d04_reference_snapshot s
     WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=ANY(v_referenced_port_ids)
       AND s.valid_to IS NULL ORDER BY s.physical_port_id FOR UPDATE
  LOOP
    IF v_snapshot.snapshot_hash IS DISTINCT FROM extensions.digest(
        convert_to(v_snapshot.snapshot_payload::text,'UTF8'),'sha256') THEN
      RAISE EXCEPTION 'equipment retirement historical snapshot is corrupt' USING ERRCODE='23514';
    END IF;
  END LOOP;
  UPDATE fiber.d04_reference_snapshot SET valid_to=v_snapshot_time
   WHERE tenant_id=p_tenant_id AND physical_port_id=ANY(v_referenced_port_ids) AND valid_to IS NULL;
  FOR v_snapshot_port_id IN SELECT x.id FROM unnest(v_referenced_port_ids) x(id) ORDER BY x.id
  LOOP
    v_port_snapshot:=physical.get_port(p_tenant_id,p_principal_id,v_snapshot_port_id);
    v_equipment:=physical.get_equipment(p_tenant_id,p_principal_id,p_equipment_id);
    IF v_port_snapshot IS NULL OR v_equipment IS NULL THEN
      RAISE EXCEPTION 'post-retirement D04 snapshot is unavailable' USING ERRCODE='23503';
    END IF;
    v_snapshot_payload:=jsonb_build_object('port',v_port_snapshot,'equipment',v_equipment);
    v_snapshot_hash:=extensions.digest(convert_to(v_snapshot_payload::text,'UTF8'),'sha256');
    INSERT INTO fiber.d04_reference_snapshot(tenant_id,physical_port_id,d04_port_row_version,
        d04_equipment_id,d04_equipment_row_version,equipment_type_key,equipment_type_version,
        captured_at,valid_from,snapshot_payload,snapshot_hash,operation_id)
      VALUES(p_tenant_id,v_snapshot_port_id,
        (v_port_snapshot->>'rowVersion')::bigint,p_equipment_id,
        (v_equipment->>'rowVersion')::bigint,v_equipment->>'equipmentTypeKey',
        (v_equipment->>'equipmentTypeVersion')::bigint,v_snapshot_time,v_snapshot_time,
        v_snapshot_payload,v_snapshot_hash,v_operation_id);
  END LOOP;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_equipment_id,
    (v_retire_result->>'rowVersion')::bigint,'fiber.splitter_equipment.retired',
    'plant.changed.v1',ARRAY['equipmentLifecycle','ports','claims','splitterAssignments'],
    jsonb_build_object('equipmentId',p_equipment_id,'retiredPortIds',to_jsonb(v_retired_port_ids),
      'closedClaimIds',to_jsonb(v_closed_claim_ids),'closedSplitterGroupIds',to_jsonb(v_closed_group_ids)));
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/splitter-equipment/retire',p_idempotency_key,v_status,p_equipment_id);
  RETURN jsonb_build_object('equipment',v_retire_result,'retiredPortIds',to_jsonb(v_retired_port_ids),
    'closedClaimIds',to_jsonb(v_closed_claim_ids),'closedSplitterGroupIds',to_jsonb(v_closed_group_ids),
    'replayed',false);
END
$$;

CREATE FUNCTION fiber.trace_topology(
  p_tenant_id uuid,p_principal_id uuid,p_start_kind text,p_start_id uuid,
  p_direction text,p_destination_kind text,p_destination_id uuid,p_as_of timestamptz,
  p_max_nodes integer,p_max_depth integer
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_start_endpoint uuid; v_destination_endpoint uuid; v_as_of timestamptz;
  v_current boolean; v_frontier uuid[]; v_next uuid[]; v_seen_endpoints uuid[]:=ARRAY[]::uuid[];
  v_seen_edges text[]:=ARRAY[]::text[]; v_segments jsonb:='[]'::jsonb;
  v_edge record; v_depth integer:=0; v_node_count integer:=0; v_truncated boolean:=false;
  v_destination_found boolean:=false; v_cycle boolean:=false; v_duplicate_occupancy boolean:=false;
  v_edge_count integer:=0;
  v_edge_budget integer; v_scope_complete boolean:=false;
  v_edge_truncated boolean:=false;
  v_snapshot_missing boolean:=false; v_snapshot_corrupt boolean:=false;
  v_start_d04_snapshot jsonb; v_destination_d04_snapshot jsonb;
  v_snapshot timestamptz:=clock_timestamp(); v_status text; v_revision_vector jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.trace');
  IF p_start_kind NOT IN ('STRAND_END','D04_PORT') OR
     p_direction NOT IN ('FORWARD','REVERSE') OR p_start_id IS NULL OR
     (p_destination_kind IS NULL)<>(p_destination_id IS NULL) OR
     (p_destination_kind IS NOT NULL AND p_destination_kind NOT IN ('STRAND_END','D04_PORT')) OR
     p_max_nodes NOT BETWEEN 1 AND 10000 OR p_max_depth NOT BETWEEN 1 AND 500 OR
     p_as_of>v_snapshot THEN
    RAISE EXCEPTION 'trace request is invalid' USING ERRCODE='22023';
  END IF;
  v_as_of:=COALESCE(p_as_of,v_snapshot);
  v_current:=p_as_of IS NULL;
  v_edge_budget:=LEAST(2000,p_max_nodes*4);
  IF p_start_kind='STRAND_END' THEN
    IF NOT EXISTS (SELECT 1 FROM fiber.strand_end se JOIN fiber.strand s
      ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
      WHERE se.tenant_id=p_tenant_id AND se.id=p_start_id AND s.created_at<=v_as_of AND
       (NOT v_current OR s.status='ACTIVE' OR EXISTS (SELECT 1 FROM fiber.strand_replacement r
         WHERE r.tenant_id=s.tenant_id AND r.predecessor_strand_id=s.id AND r.replaced_at>v_as_of))) THEN
      RAISE EXCEPTION 'trace start is unavailable' USING ERRCODE='P0002';
    END IF;
    SELECT endpoint_id INTO v_start_endpoint FROM fiber.endpoint_strand_end_ref
      WHERE tenant_id=p_tenant_id AND strand_end_id=p_start_id;
  ELSE
    IF physical.get_port(p_tenant_id,p_principal_id,p_start_id) IS NULL THEN
      RAISE EXCEPTION 'trace start is unavailable' USING ERRCODE='P0002';
    END IF;
    SELECT endpoint_id INTO v_start_endpoint FROM fiber.endpoint_port_ref
      WHERE tenant_id=p_tenant_id AND physical_port_id=p_start_id;
  END IF;
  IF p_destination_id IS NOT NULL THEN
    IF p_destination_kind='STRAND_END' THEN
      SELECT endpoint_id INTO v_destination_endpoint FROM fiber.endpoint_strand_end_ref
        WHERE tenant_id=p_tenant_id AND strand_end_id=p_destination_id;
      IF NOT EXISTS (SELECT 1 FROM fiber.strand_end WHERE tenant_id=p_tenant_id AND id=p_destination_id) THEN
        RAISE EXCEPTION 'trace destination is unavailable' USING ERRCODE='P0002';
      END IF;
    ELSE
      IF physical.get_port(p_tenant_id,p_principal_id,p_destination_id) IS NULL THEN
        RAISE EXCEPTION 'trace destination is unavailable' USING ERRCODE='P0002';
      END IF;
      SELECT endpoint_id INTO v_destination_endpoint FROM fiber.endpoint_port_ref
        WHERE tenant_id=p_tenant_id AND physical_port_id=p_destination_id;
    END IF;
  END IF;
  IF v_start_endpoint IS NULL THEN
    RETURN jsonb_build_object('traceId',extensions.gen_random_uuid(),'tenantId',p_tenant_id,
      'direction',p_direction,'startKind',p_start_kind,'startId',p_start_id,
      'destinationKind',p_destination_kind,'destinationId',p_destination_id,'asOf',p_as_of,
      'snapshotAt',v_snapshot,'status','DISCONNECTED','truncated',false,'segments','[]'::jsonb,
      'observedEndpointIds','[]'::jsonb,
      'scopeComplete',false,'findings',jsonb_build_array('NO_TOPOLOGY_REFERENCE'),
      'revisionVector','[]'::jsonb);
  END IF;
  IF p_destination_id IS NOT NULL AND v_destination_endpoint IS NULL THEN
    RETURN jsonb_build_object('traceId',extensions.gen_random_uuid(),'tenantId',p_tenant_id,
      'direction',p_direction,'startKind',p_start_kind,'startId',p_start_id,
      'destinationKind',p_destination_kind,'destinationId',p_destination_id,'asOf',p_as_of,
      'snapshotAt',v_snapshot,'status','DISCONNECTED','truncated',false,'segments','[]'::jsonb,
      'observedEndpointIds','[]'::jsonb,
      'scopeComplete',false,'findings',jsonb_build_array('NO_TOPOLOGY_REFERENCE'),
      'revisionVector','[]'::jsonb);
  END IF;
  IF p_start_kind='D04_PORT' THEN
    SELECT jsonb_build_object('snapshotId',s.id,'portId',s.physical_port_id,
      'portRowVersion',s.d04_port_row_version,'equipmentId',s.d04_equipment_id,
      'equipmentRowVersion',s.d04_equipment_row_version,'equipmentTypeKey',s.equipment_type_key,
      'equipmentTypeVersion',s.equipment_type_version,'snapshotSchemaVersion',s.snapshot_schema_version,
      'payload',s.snapshot_payload,'snapshotHash',pg_catalog.encode(s.snapshot_hash,'hex'))
      INTO v_start_d04_snapshot FROM fiber.d04_reference_snapshot s
      WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=p_start_id AND
        s.valid_from<=v_as_of AND (s.valid_to IS NULL OR v_as_of<s.valid_to)
      ORDER BY s.valid_from DESC LIMIT 1;
    IF NOT FOUND THEN v_snapshot_missing:=true;
    ELSIF extensions.digest(convert_to((v_start_d04_snapshot->'payload')::text,'UTF8'),'sha256')
        IS DISTINCT FROM decode(v_start_d04_snapshot->>'snapshotHash','hex') THEN
      v_snapshot_corrupt:=true;
    END IF;
  END IF;
  IF p_destination_kind='D04_PORT' AND p_destination_id IS NOT NULL THEN
    SELECT jsonb_build_object('snapshotId',s.id,'portId',s.physical_port_id,
      'portRowVersion',s.d04_port_row_version,'equipmentId',s.d04_equipment_id,
      'equipmentRowVersion',s.d04_equipment_row_version,'equipmentTypeKey',s.equipment_type_key,
      'equipmentTypeVersion',s.equipment_type_version,'snapshotSchemaVersion',s.snapshot_schema_version,
      'payload',s.snapshot_payload,'snapshotHash',pg_catalog.encode(s.snapshot_hash,'hex'))
      INTO v_destination_d04_snapshot FROM fiber.d04_reference_snapshot s
      WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=p_destination_id AND
        s.valid_from<=v_as_of AND (s.valid_to IS NULL OR v_as_of<s.valid_to)
      ORDER BY s.valid_from DESC LIMIT 1;
    IF NOT FOUND THEN v_snapshot_missing:=true;
    ELSIF extensions.digest(convert_to((v_destination_d04_snapshot->'payload')::text,'UTF8'),'sha256')
        IS DISTINCT FROM decode(v_destination_d04_snapshot->>'snapshotHash','hex') THEN
      v_snapshot_corrupt:=true;
    END IF;
  END IF;
  v_frontier:=ARRAY[v_start_endpoint];
  v_seen_endpoints:=ARRAY[v_start_endpoint];
  v_node_count:=1;
  v_destination_found:=v_destination_endpoint IS NOT NULL AND
    v_destination_endpoint=v_start_endpoint;
  WHILE cardinality(v_frontier)>0 AND v_depth<p_max_depth AND
      v_node_count<p_max_nodes AND NOT v_destination_found LOOP
    v_next:=ARRAY[]::uuid[];
    IF EXISTS (
      SELECT ce.endpoint_id
        FROM fiber.connection_claim c
        JOIN fiber.connection_claim_endpoint ce
          ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
       WHERE c.tenant_id=p_tenant_id AND ce.endpoint_id=ANY(v_frontier)
         AND c.valid_from<=v_as_of AND (c.valid_to IS NULL OR v_as_of<c.valid_to)
         AND ce.valid_from<=v_as_of AND (ce.valid_to IS NULL OR v_as_of<ce.valid_to)
       GROUP BY ce.endpoint_id HAVING count(DISTINCT c.id)>1
    ) THEN
      v_duplicate_occupancy:=true;
    END IF;
    FOR v_edge IN
      WITH graph_edges AS (
        SELECT c.id::text AS edge_id,c.claim_kind AS edge_kind,c.version::bigint AS edge_version,
          a.endpoint_id AS endpoint_a,b.endpoint_id AS endpoint_b,NULL::integer AS branch_position,
          c.valid_from,c.valid_to
        FROM fiber.connection_claim c
        JOIN fiber.connection_claim_endpoint a ON a.tenant_id=c.tenant_id AND a.claim_id=c.id AND a.role='A'
        JOIN fiber.connection_claim_endpoint b ON b.tenant_id=c.tenant_id AND b.claim_id=c.id AND b.role='B'
        WHERE c.tenant_id=p_tenant_id AND c.valid_from<=v_as_of AND
          (c.valid_to IS NULL OR v_as_of<c.valid_to) AND a.valid_from<=v_as_of AND
          (a.valid_to IS NULL OR v_as_of<a.valid_to) AND b.valid_from<=v_as_of AND
          (b.valid_to IS NULL OR v_as_of<b.valid_to)
        UNION ALL
        SELECT 'strand:'||s.id::text,'STRAND_CONTINUITY',s.row_version::bigint,
          a.endpoint_id,b.endpoint_id,NULL::integer,s.created_at,
          (SELECT r.replaced_at FROM fiber.strand_replacement r
            WHERE r.tenant_id=s.tenant_id AND r.predecessor_strand_id=s.id)
        FROM fiber.strand s
        JOIN fiber.strand_end ea ON ea.tenant_id=s.tenant_id AND ea.strand_id=s.id AND ea.end_code='A'
        JOIN fiber.strand_end eb ON eb.tenant_id=s.tenant_id AND eb.strand_id=s.id AND eb.end_code='B'
        JOIN fiber.endpoint_strand_end_ref a ON a.tenant_id=ea.tenant_id AND a.strand_end_id=ea.id
        JOIN fiber.endpoint_strand_end_ref b ON b.tenant_id=eb.tenant_id AND b.strand_end_id=eb.id
        WHERE s.tenant_id=p_tenant_id AND s.created_at<=v_as_of AND
          (NOT v_current OR s.status='ACTIVE' OR EXISTS (SELECT 1 FROM fiber.strand_replacement r
            WHERE r.tenant_id=s.tenant_id AND r.predecessor_strand_id=s.id AND r.replaced_at>v_as_of))
        UNION ALL
        SELECT 'splitter:'||v.id::text||':'||o.id::text,'SPLITTER',v.version_number::bigint,
          i.endpoint_id,o.endpoint_id,o.output_position,v.valid_from,v.valid_to
        FROM fiber.splitter_map_version v
        JOIN fiber.splitter_port_assignment i ON i.tenant_id=v.tenant_id AND i.version_id=v.id
          AND i.assignment_role='INPUT'
        JOIN fiber.splitter_port_assignment o ON o.tenant_id=v.tenant_id AND o.version_id=v.id
          AND o.assignment_role='OUTPUT'
        WHERE v.tenant_id=p_tenant_id AND v.valid_from<=v_as_of AND
          (v.valid_to IS NULL OR v_as_of<v.valid_to) AND i.valid_from<=v_as_of AND
          (i.valid_to IS NULL OR v_as_of<i.valid_to) AND o.valid_from<=v_as_of AND
          (o.valid_to IS NULL OR v_as_of<o.valid_to)
      ), directed AS (
        SELECT edge_id,edge_kind,edge_version,
          CASE WHEN p_direction='FORWARD' THEN endpoint_a ELSE endpoint_b END AS from_endpoint,
          CASE WHEN p_direction='FORWARD' THEN endpoint_b ELSE endpoint_a END AS to_endpoint,
          branch_position,valid_from,valid_to
        FROM graph_edges
      )
       SELECT d.*,
        CASE WHEN d.edge_kind='SPLITTER' THEN 'branch:'||d.edge_id
          ELSE d.edge_kind||':'||d.edge_id END AS branch_id,
        (SELECT jsonb_build_object('snapshotId',s.id,'portId',s.physical_port_id,
          'portRowVersion',s.d04_port_row_version,'equipmentId',s.d04_equipment_id,
          'equipmentRowVersion',s.d04_equipment_row_version,
          'equipmentTypeKey',s.equipment_type_key,'equipmentTypeVersion',s.equipment_type_version,
          'snapshotSchemaVersion',s.snapshot_schema_version,'payload',s.snapshot_payload,
          'snapshotHash',pg_catalog.encode(s.snapshot_hash,'hex'))
         FROM fiber.endpoint_port_ref pr JOIN fiber.d04_reference_snapshot s
           ON s.tenant_id=pr.tenant_id AND s.physical_port_id=pr.physical_port_id
         WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id=d.from_endpoint
           AND s.valid_from<=v_as_of AND (s.valid_to IS NULL OR v_as_of<s.valid_to)
         ORDER BY s.valid_from DESC LIMIT 1) AS from_d04_snapshot,
        (SELECT jsonb_build_object('snapshotId',s.id,'portId',s.physical_port_id,
          'portRowVersion',s.d04_port_row_version,'equipmentId',s.d04_equipment_id,
          'equipmentRowVersion',s.d04_equipment_row_version,
          'equipmentTypeKey',s.equipment_type_key,'equipmentTypeVersion',s.equipment_type_version,
          'snapshotSchemaVersion',s.snapshot_schema_version,'payload',s.snapshot_payload,
          'snapshotHash',pg_catalog.encode(s.snapshot_hash,'hex'))
         FROM fiber.endpoint_port_ref pr JOIN fiber.d04_reference_snapshot s
           ON s.tenant_id=pr.tenant_id AND s.physical_port_id=pr.physical_port_id
         WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id=d.to_endpoint
           AND s.valid_from<=v_as_of AND (s.valid_to IS NULL OR v_as_of<s.valid_to)
         ORDER BY s.valid_from DESC LIMIT 1) AS to_d04_snapshot
      FROM directed d
      WHERE d.from_endpoint=ANY(v_frontier)
        AND NOT ((d.edge_kind||':'||d.edge_id)=ANY(v_seen_edges))
      ORDER BY d.edge_kind,d.branch_position NULLS FIRST,d.edge_id,d.from_endpoint,d.to_endpoint
       LIMIT greatest(1,v_edge_budget-v_edge_count+1)
     LOOP
      IF v_edge_count>=v_edge_budget THEN
        v_truncated:=true;
        v_edge_truncated:=true;
        EXIT;
      END IF;
      v_edge_count:=v_edge_count+1;
      IF EXISTS (SELECT 1 FROM fiber.endpoint_port_ref pr
          WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id IN
            (v_edge.from_endpoint,v_edge.to_endpoint) AND NOT EXISTS (
              SELECT 1 FROM fiber.d04_reference_snapshot s
               WHERE s.tenant_id=pr.tenant_id AND s.physical_port_id=pr.physical_port_id
                 AND s.valid_from<=v_as_of AND (s.valid_to IS NULL OR v_as_of<s.valid_to))) THEN
        v_snapshot_missing:=true;
      END IF;
      IF EXISTS (SELECT 1 FROM fiber.endpoint_port_ref pr
          JOIN fiber.d04_reference_snapshot s ON s.tenant_id=pr.tenant_id
            AND s.physical_port_id=pr.physical_port_id
          WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id IN
            (v_edge.from_endpoint,v_edge.to_endpoint) AND s.valid_from<=v_as_of
            AND (s.valid_to IS NULL OR v_as_of<s.valid_to)
            AND s.snapshot_hash IS DISTINCT FROM extensions.digest(
              convert_to(s.snapshot_payload::text,'UTF8'),'sha256')) THEN
        v_snapshot_corrupt:=true;
      END IF;
      v_seen_edges:=array_append(v_seen_edges,v_edge.edge_kind||':'||v_edge.edge_id);
      v_segments:=v_segments||jsonb_build_array(jsonb_build_object(
        'edgeId',v_edge.edge_id,'edgeKind',v_edge.edge_kind,'edgeVersion',v_edge.edge_version,
        'fromEndpointId',v_edge.from_endpoint,'toEndpointId',v_edge.to_endpoint,
        'branchId',v_edge.branch_id,'branchPosition',v_edge.branch_position,
        'validFrom',v_edge.valid_from,'validTo',v_edge.valid_to,
        'fromD04Snapshot',v_edge.from_d04_snapshot,'toD04Snapshot',v_edge.to_d04_snapshot));
      IF p_destination_id IS NOT NULL AND v_edge.to_endpoint=v_destination_endpoint THEN
        v_destination_found:=true;
      END IF;
      IF v_edge.to_endpoint=ANY(v_seen_endpoints) THEN
        IF v_edge.to_endpoint=v_edge.from_endpoint OR v_edge.edge_kind<>'SPLITTER' THEN
          -- Splitter convergence is a valid many-branch-to-one-input relation;
          -- any other repeated vertex creates a cyclic/competing physical graph.
          v_cycle:=true;
        END IF;
      ELSE
        v_seen_endpoints:=array_append(v_seen_endpoints,v_edge.to_endpoint);
        v_next:=array_append(v_next,v_edge.to_endpoint);
        v_node_count:=v_node_count+1;
        IF v_node_count>=p_max_nodes THEN v_truncated:=true; EXIT; END IF;
      END IF;
    END LOOP;
    v_frontier:=ARRAY(SELECT DISTINCT endpoint_id FROM unnest(v_next) x(endpoint_id)
      ORDER BY endpoint_id);
    v_depth:=v_depth+1;
  END LOOP;
  v_scope_complete:=NOT v_truncated AND cardinality(v_frontier)=0 AND
    p_destination_id IS NULL;
  IF v_edge_count>=v_edge_budget THEN
    v_truncated:=true;
    v_edge_truncated:=true;
    v_scope_complete:=false;
  END IF;
  IF v_cycle OR v_duplicate_occupancy OR v_snapshot_corrupt THEN v_status:='CONFLICT';
  ELSIF v_snapshot_missing THEN v_status:='INCOMPLETE';
  ELSIF v_destination_found THEN v_status:='COMPLETE';
  ELSIF p_destination_id IS NOT NULL OR v_edge_count=0 THEN v_status:='DISCONNECTED';
  ELSIF v_scope_complete THEN v_status:='COMPLETE';
  ELSE v_status:='INCOMPLETE'; END IF;
  IF v_depth>=p_max_depth OR v_node_count>=p_max_nodes THEN
    v_truncated:=true;
    v_scope_complete:=false;
  END IF;
  IF v_snapshot_missing OR v_snapshot_corrupt THEN v_scope_complete:=false; END IF;
  IF v_truncated AND NOT v_cycle AND NOT v_duplicate_occupancy THEN v_status:='INCOMPLETE'; END IF;
  IF v_snapshot_corrupt THEN v_status:='CONFLICT'; END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('shardId',s.shard_id,'revision',COALESCE(r.revision,0))
      ORDER BY s.shard_id),'[]'::jsonb) INTO v_revision_vector
    FROM (SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
      FROM unnest(v_seen_endpoints) e(id)) s
    LEFT JOIN fiber.topology_revision_shard r ON r.tenant_id=p_tenant_id AND r.shard_id=s.shard_id;
  RETURN jsonb_build_object('traceId',extensions.gen_random_uuid(),'tenantId',p_tenant_id,
    'direction',p_direction,'startKind',p_start_kind,'startId',p_start_id,
    'destinationKind',p_destination_kind,'destinationId',p_destination_id,
    'asOf',p_as_of,'snapshotAt',v_snapshot,'status',v_status,'truncated',v_truncated,
    'scopeComplete',v_scope_complete,'segments',v_segments,
    'startD04Snapshot',v_start_d04_snapshot,
    'destinationD04Snapshot',v_destination_d04_snapshot,
    'observedEndpointIds',to_jsonb(v_seen_endpoints),
     'findings',CASE WHEN v_snapshot_corrupt THEN jsonb_build_array('D04_SNAPSHOT_INTEGRITY_CONFLICT')
       WHEN v_duplicate_occupancy THEN jsonb_build_array('DUPLICATE_CONNECTION_OCCUPANCY')
       WHEN v_snapshot_missing THEN jsonb_build_array('HISTORICAL_D04_SNAPSHOT_UNAVAILABLE')
      WHEN v_cycle THEN jsonb_build_array('CYCLE_CONFLICT')
      WHEN v_edge_truncated THEN jsonb_build_array('MAX_EDGES')
      WHEN v_truncated THEN jsonb_build_array('MAX_NODES_OR_DEPTH')
      WHEN v_status='DISCONNECTED' THEN jsonb_build_array('NO_ONWARD_CLAIM') ELSE '[]'::jsonb END,
    'visitedEndpointCount',v_node_count,'revisionVector',v_revision_vector);
END
$$;

CREATE FUNCTION fiber.issue_trace_observation(
  p_tenant_id uuid,p_principal_id uuid,p_trace jsonb,p_format_version integer,p_expires_at timestamptz
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_trace_id uuid; v_endpoints uuid[]; v_digest bytea; v_shard smallint;
  v_expected bigint; v_actual bigint; v_scope jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.trace');
  IF p_trace IS NULL OR p_format_version<>1 OR p_trace->>'tenantId'<>p_tenant_id::text OR
     p_trace->>'status'<>'COMPLETE' OR p_trace->>'scopeComplete'<>'true' OR
     p_trace->>'truncated'<>'false' OR p_trace->>'asOf' IS NOT NULL OR
     p_expires_at<=clock_timestamp() OR p_expires_at>clock_timestamp()+interval '15 minutes' THEN
    RAISE EXCEPTION 'trace observation is incomplete or invalid' USING ERRCODE='22023';
  END IF;
  v_trace_id:=(p_trace->>'traceId')::uuid;
  SELECT COALESCE(array_agg(DISTINCT endpoint_id::uuid ORDER BY endpoint_id::uuid),ARRAY[]::uuid[])
    INTO v_endpoints FROM jsonb_array_elements_text(p_trace->'observedEndpointIds') x(endpoint_id);
  IF cardinality(v_endpoints)=0 OR cardinality(v_endpoints)>10000 THEN
    RAISE EXCEPTION 'trace observation endpoint set is invalid' USING ERRCODE='22023';
  END IF;
  v_scope:=jsonb_build_object('direction',p_trace->'direction','startKind',p_trace->'startKind',
    'startId',p_trace->'startId','destinationKind',p_trace->'destinationKind',
    'destinationId',p_trace->'destinationId','snapshotAt',p_trace->'snapshotAt');
  v_digest:=extensions.digest(convert_to(jsonb_build_object('scope',v_scope,
    'endpoints',to_jsonb(v_endpoints),'revisionVector',p_trace->'revisionVector',
    'formatVersion',p_format_version)::text,'UTF8'),'sha256');

  -- Materialize zero-valued shards so absent rows can be locked and compared safely.
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,shard_id,0 FROM (
      SELECT DISTINCT (item->>'shardId')::smallint AS shard_id
      FROM jsonb_array_elements(p_trace->'revisionVector') item
    ) observed ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  FOR v_shard IN SELECT DISTINCT (item->>'shardId')::smallint
      FROM jsonb_array_elements(p_trace->'revisionVector') item ORDER BY 1
  LOOP
    SELECT revision INTO v_actual FROM fiber.topology_revision_shard
      WHERE tenant_id=p_tenant_id AND shard_id=v_shard FOR UPDATE;
    SELECT (item->>'revision')::bigint INTO v_expected
      FROM jsonb_array_elements(p_trace->'revisionVector') item
      WHERE (item->>'shardId')::smallint=v_shard;
    IF v_actual IS DISTINCT FROM v_expected THEN RETURN NULL; END IF;
  END LOOP;
  INSERT INTO fiber.trace_observation(tenant_id,trace_id,principal_id,format_version,scope,
      scope_digest,snapshot_at,complete,expires_at)
    VALUES(p_tenant_id,v_trace_id,p_principal_id,p_format_version,v_scope,v_digest,
      (p_trace->>'snapshotAt')::timestamptz,true,p_expires_at);
  INSERT INTO fiber.trace_observation_endpoint(tenant_id,trace_id,endpoint_id)
    SELECT p_tenant_id,v_trace_id,endpoint_id FROM unnest(v_endpoints) e(endpoint_id);
  INSERT INTO fiber.trace_observation_shard(tenant_id,trace_id,shard_id,revision)
    SELECT p_tenant_id,v_trace_id,(item->>'shardId')::smallint,(item->>'revision')::bigint
      FROM jsonb_array_elements(p_trace->'revisionVector') item;
  RETURN jsonb_build_object('digest',pg_catalog.encode(v_digest,'hex'));
END
$$;

CREATE FUNCTION fiber.validate_trace_observation(
  p_tenant_id uuid,p_principal_id uuid,p_trace_id uuid,p_digest text,
  p_anchor_endpoint_ids uuid[],p_affected_endpoint_ids uuid[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_observation fiber.trace_observation; v_shard smallint; v_expected bigint; v_actual bigint;
BEGIN
  SELECT * INTO v_observation FROM fiber.trace_observation
    WHERE tenant_id=p_tenant_id AND trace_id=p_trace_id FOR UPDATE;
   IF NOT FOUND OR v_observation.principal_id<>p_principal_id OR NOT v_observation.complete OR
      v_observation.consumed_at IS NOT NULL OR
     v_observation.format_version<>1 OR v_observation.expires_at<=clock_timestamp() OR
     pg_catalog.encode(v_observation.scope_digest,'hex')<>p_digest OR
     v_observation.scope->>'direction' IS NULL OR
     p_anchor_endpoint_ids IS NULL OR cardinality(p_anchor_endpoint_ids)=0 OR
     EXISTS (SELECT 1 FROM unnest(p_anchor_endpoint_ids) a(id)
       WHERE NOT EXISTS (SELECT 1 FROM fiber.trace_observation_endpoint e
         WHERE e.tenant_id=p_tenant_id AND e.trace_id=p_trace_id AND e.endpoint_id=a.id)) OR
     NOT EXISTS (SELECT 1 FROM unnest(COALESCE(p_affected_endpoint_ids,ARRAY[]::uuid[])) a(id)
       WHERE a.id=ANY(p_anchor_endpoint_ids)) THEN
    RAISE EXCEPTION 'trace observation is unavailable' USING ERRCODE='P0002';
  END IF;

  -- L4: lock every observed and affected endpoint before any L5 revision lock.
  PERFORM 1 FROM fiber.connection_endpoint e
    WHERE e.tenant_id=p_tenant_id AND e.id IN (
      SELECT endpoint_id FROM fiber.trace_observation_endpoint
        WHERE tenant_id=p_tenant_id AND trace_id=p_trace_id
      UNION SELECT unnest(COALESCE(p_affected_endpoint_ids,ARRAY[]::uuid[])))
    ORDER BY e.id FOR UPDATE;

  -- L5: lock the complete observed revision vector and affected endpoint shards in order.
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,shard_id,0 FROM (
      SELECT shard_id FROM fiber.trace_observation_shard
        WHERE tenant_id=p_tenant_id AND trace_id=p_trace_id
      UNION SELECT fiber.endpoint_revision_shard(id)
        FROM unnest(COALESCE(p_affected_endpoint_ids,ARRAY[]::uuid[])) x(id)
    ) required ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  FOR v_shard IN
    SELECT shard_id FROM (
      SELECT shard_id FROM fiber.trace_observation_shard
        WHERE tenant_id=p_tenant_id AND trace_id=p_trace_id
      UNION SELECT fiber.endpoint_revision_shard(id)
        FROM unnest(COALESCE(p_affected_endpoint_ids,ARRAY[]::uuid[])) x(id)
    ) required ORDER BY shard_id
  LOOP
    PERFORM 1 FROM fiber.topology_revision_shard
      WHERE tenant_id=p_tenant_id AND shard_id=v_shard FOR UPDATE;
  END LOOP;
  FOR v_shard,v_expected IN SELECT shard_id,revision FROM fiber.trace_observation_shard
      WHERE tenant_id=p_tenant_id AND trace_id=p_trace_id ORDER BY shard_id
  LOOP
    SELECT revision INTO v_actual FROM fiber.topology_revision_shard
      WHERE tenant_id=p_tenant_id AND shard_id=v_shard;
    IF v_actual IS DISTINCT FROM v_expected THEN
      RAISE EXCEPTION 'topology observation is stale' USING ERRCODE='PT412';
    END IF;
  END LOOP;
  UPDATE fiber.trace_observation SET consumed_at=clock_timestamp()
    WHERE tenant_id=p_tenant_id AND trace_id=p_trace_id AND consumed_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trace observation is unavailable' USING ERRCODE='P0002';
  END IF;
END
$$;

CREATE FUNCTION fiber.close_connection(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_claim_id uuid,
  p_expected_version bigint,p_idempotency_key text,p_request_hash bytea
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_claim fiber.connection_claim; v_endpoints uuid[]; v_existing uuid;
  v_closed_at timestamptz; v_status integer:=200; v_claim_kind text; v_permission text;
  v_endpoint uuid; v_port_id uuid; v_endpoint_version bigint;
BEGIN
  SELECT claim_kind INTO v_claim_kind FROM fiber.connection_claim
    WHERE tenant_id=p_tenant_id AND id=p_claim_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'claim is unavailable' USING ERRCODE='P0002'; END IF;
  v_permission:=CASE v_claim_kind WHEN 'PATCH' THEN 'fiber.patch'
    WHEN 'SPLICE' THEN 'fiber.splice' ELSE 'fiber.connect' END;
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,v_permission);
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,'POST:/fiber/connections/close',
    p_idempotency_key,p_request_hash,v_status);
  IF v_existing IS NOT NULL THEN
    SELECT * INTO v_claim FROM fiber.connection_claim WHERE tenant_id=p_tenant_id AND id=v_existing;
    IF NOT FOUND THEN RAISE EXCEPTION 'claim is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN jsonb_build_object('claimId',v_claim.id,'claimKind',v_claim.claim_kind,
      'status',v_claim.status,'version',v_claim.version,'validFrom',v_claim.valid_from,
      'validTo',v_claim.valid_to,'replayed',true);
  END IF;
  SELECT * INTO v_claim FROM fiber.connection_claim
   WHERE tenant_id=p_tenant_id AND id=p_claim_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'claim is unavailable' USING ERRCODE='P0002'; END IF;
  IF v_claim.version<>p_expected_version THEN
    RAISE EXCEPTION 'claim version is stale' USING ERRCODE='40001';
  END IF;
  IF v_claim.status<>'ACTIVE' THEN RAISE EXCEPTION 'claim is already closed' USING ERRCODE='23514'; END IF;
  SELECT array_agg(endpoint_id ORDER BY endpoint_id) INTO v_endpoints
    FROM fiber.connection_claim_endpoint WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id;
  PERFORM 1 FROM fiber.connection_endpoint e JOIN unnest(v_endpoints) x(id) ON x.id=e.id
    WHERE e.tenant_id=p_tenant_id ORDER BY e.id FOR UPDATE OF e;
  INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
    SELECT p_tenant_id,shard_id,0 FROM (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
        FROM unnest(v_endpoints) x(id)
    ) affected ON CONFLICT (tenant_id,shard_id) DO NOTHING;
  PERFORM 1 FROM fiber.topology_revision_shard r
    WHERE r.tenant_id=p_tenant_id AND r.shard_id IN (
      SELECT DISTINCT fiber.endpoint_revision_shard(id) FROM unnest(v_endpoints) x(id))
    ORDER BY r.shard_id FOR UPDATE;
  UPDATE fiber.connection_endpoint SET row_version=row_version+1
    WHERE tenant_id=p_tenant_id AND id=ANY(v_endpoints);
  PERFORM fiber.bump_topology_revisions(p_tenant_id,v_endpoints);
  SELECT * INTO v_claim FROM fiber.connection_claim
   WHERE tenant_id=p_tenant_id AND id=p_claim_id FOR UPDATE;
  IF NOT FOUND OR v_claim.version<>p_expected_version OR v_claim.status<>'ACTIVE' THEN
    RAISE EXCEPTION 'connection claim changed before close' USING ERRCODE='40001';
  END IF;
  PERFORM 1 FROM fiber.connection_claim_endpoint ce
    WHERE ce.tenant_id=p_tenant_id AND ce.claim_id=p_claim_id
    ORDER BY ce.endpoint_id FOR UPDATE;
  v_closed_at:=greatest(clock_timestamp(),v_claim.valid_from+interval '1 microsecond');
  UPDATE fiber.connection_claim SET status='CLOSED',version=version+1,valid_to=v_closed_at,
    closed_at=v_closed_at WHERE tenant_id=p_tenant_id AND id=p_claim_id;
  UPDATE fiber.connection_claim_endpoint SET claim_valid_to=v_closed_at,valid_to=v_closed_at
    WHERE tenant_id=p_tenant_id AND claim_id=p_claim_id;
  PERFORM fiber._record_change(p_tenant_id,p_principal_id,p_request_id,p_claim_id,
    v_claim.version+1,'fiber.connection.closed','connectivity.claim.changed.v1',
    ARRAY['status','validTo'],jsonb_build_object('claimId',p_claim_id,
      'claimKind',v_claim.claim_kind,'status','CLOSED'));
  FOR v_endpoint,v_port_id,v_endpoint_version IN
    SELECT DISTINCT pr.endpoint_id,pr.physical_port_id,e.row_version
      FROM fiber.endpoint_port_ref pr JOIN fiber.connection_endpoint e
        ON e.tenant_id=pr.tenant_id AND e.id=pr.endpoint_id
     WHERE pr.tenant_id=p_tenant_id AND pr.endpoint_id=ANY(v_endpoints)
     ORDER BY pr.physical_port_id
  LOOP
    PERFORM fiber._enqueue_active_port_connection_event(p_tenant_id,p_principal_id,p_request_id,
      v_port_id,v_endpoint,v_endpoint_version,p_claim_id,'CLOSED');
  END LOOP;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/connections/close',p_idempotency_key,v_status,p_claim_id);
  RETURN jsonb_build_object('claimId',p_claim_id,'claimKind',v_claim.claim_kind,
    'status','CLOSED','version',v_claim.version+1,'validFrom',v_claim.valid_from,
    'validTo',v_closed_at,'replayed',false);
END
$$;

CREATE FUNCTION fiber.get_port_occupancy(
  p_tenant_id uuid,p_principal_id uuid,p_port_id uuid,p_as_of timestamptz
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_port jsonb; v_endpoint uuid; v_snapshot jsonb; v_claims jsonb; v_assignments jsonb;
  v_snapshot_valid boolean:=false;
  v_as_of timestamptz:=COALESCE(p_as_of,clock_timestamp());
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.read');
  IF p_as_of>clock_timestamp() THEN
    RAISE EXCEPTION 'occupancy time is in the future' USING ERRCODE='22023';
  END IF;
  v_port:=physical.get_port(p_tenant_id,p_principal_id,p_port_id);
  IF v_port IS NULL THEN RETURN NULL; END IF;
  SELECT endpoint_id INTO v_endpoint
    FROM fiber.endpoint_port_ref WHERE tenant_id=p_tenant_id AND physical_port_id=p_port_id;
  SELECT jsonb_build_object('snapshotId',s.id,'portId',s.physical_port_id,
      'portRowVersion',s.d04_port_row_version,'equipmentId',s.d04_equipment_id,
      'equipmentRowVersion',s.d04_equipment_row_version,'equipmentTypeKey',s.equipment_type_key,
      'equipmentTypeVersion',s.equipment_type_version,'snapshotSchemaVersion',s.snapshot_schema_version,
      'payload',s.snapshot_payload,'snapshotHash',pg_catalog.encode(s.snapshot_hash,'hex'))
    INTO v_snapshot FROM fiber.d04_reference_snapshot s
    WHERE s.tenant_id=p_tenant_id AND s.physical_port_id=p_port_id AND
      s.valid_from<=v_as_of AND (s.valid_to IS NULL OR v_as_of<s.valid_to)
    ORDER BY s.valid_from DESC LIMIT 1;
  IF FOUND THEN
    v_snapshot_valid:=extensions.digest(
      convert_to((v_snapshot->'payload')::text,'UTF8'),'sha256')=
        decode(v_snapshot->>'snapshotHash','hex');
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('claimId',c.id,'claimKind',c.claim_kind,
      'status',c.status,'version',c.version,'validFrom',c.valid_from,'validTo',c.valid_to,
      'endpointRole',ce.role,'metadata',c.metadata) ORDER BY c.valid_from,c.id),'[]'::jsonb)
    INTO v_claims FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
   WHERE c.tenant_id=p_tenant_id AND ce.endpoint_id=v_endpoint
     AND c.valid_from<=v_as_of AND (c.valid_to IS NULL OR v_as_of<c.valid_to)
     AND ce.valid_from<=v_as_of AND (ce.valid_to IS NULL OR v_as_of<ce.valid_to);
  SELECT COALESCE(jsonb_agg(jsonb_build_object('groupId',a.group_id,'versionId',a.version_id,
      'assignmentId',a.id,'role',a.assignment_role,'outputPosition',a.output_position,
      'validFrom',a.valid_from,'validTo',a.valid_to,'portRowVersion',a.d04_port_row_version)
      ORDER BY a.valid_from,a.group_id,a.assignment_role,a.output_position),'[]'::jsonb)
    INTO v_assignments FROM fiber.splitter_port_assignment a
   WHERE a.tenant_id=p_tenant_id AND a.physical_port_id=p_port_id
     AND a.valid_from<=v_as_of AND (a.valid_to IS NULL OR v_as_of<a.valid_to);
  RETURN jsonb_build_object('portId',p_port_id,'asOf',p_as_of,'snapshotAt',clock_timestamp(),
    'currentD04Port',v_port,'historicalD04Snapshot',v_snapshot,
    'historicalD04SnapshotStatus',CASE WHEN v_snapshot_valid THEN 'AVAILABLE'
      ELSE 'HISTORICAL_D04_SNAPSHOT_UNAVAILABLE' END,
    'endpointId',v_endpoint,'claims',COALESCE(v_claims,'[]'::jsonb),
    'splitterAssignments',COALESCE(v_assignments,'[]'::jsonb),
    'physicalConnectionCount',jsonb_array_length(COALESCE(v_claims,'[]'::jsonb)),
    'splitterAssignmentCount',jsonb_array_length(COALESCE(v_assignments,'[]'::jsonb)));
END
$$;

ALTER FUNCTION fiber.trace_topology(uuid,uuid,text,uuid,text,text,uuid,timestamptz,integer,integer)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.issue_trace_observation(uuid,uuid,jsonb,integer,timestamptz)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.validate_trace_observation(uuid,uuid,uuid,text,uuid[],uuid[])
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._enqueue_active_port_connection_event(uuid,uuid,text,uuid,uuid,bigint,uuid,text)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.update_port_attributes_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,jsonb)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.get_port_occupancy(uuid,uuid,uuid,timestamptz) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._splitter_version_constraint_check(uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._splitter_version_constraint_trigger() OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.create_splitter_map(uuid,uuid,text,text,bytea,text,uuid,bigint,uuid,bigint,jsonb,text,integer)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.replace_splitter_map_version(uuid,uuid,text,uuid,bigint,text,bytea,uuid,bigint,jsonb,text,integer)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._connection_endpoint_for_strand(uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._prepare_connectivity_port(uuid,uuid,uuid,bigint,text) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._connection_endpoint_for_port(uuid,uuid,uuid,bigint,text) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._connection_constraint_check(uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._connection_constraint_trigger() OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._endpoint_reference_constraint_check(uuid,uuid) OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber._endpoint_reference_constraint_trigger() OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[])
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.create_splice_assembly(uuid,uuid,text,text,bytea,text,uuid,bigint)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.close_connection(uuid,uuid,text,uuid,bigint,text,bytea)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.retire_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea)
  OWNER TO fm_d05_command_owner;
ALTER FUNCTION fiber.retire_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea)
  OWNER TO fm_d05_command_owner;

SET LOCAL ROLE fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber._splitter_version_constraint_check(uuid,uuid),
  fiber.trace_topology(uuid,uuid,text,uuid,text,text,uuid,timestamptz,integer,integer),
  fiber.issue_trace_observation(uuid,uuid,jsonb,integer,timestamptz),
  fiber.validate_trace_observation(uuid,uuid,uuid,text,uuid[],uuid[]),
  fiber._enqueue_active_port_connection_event(uuid,uuid,text,uuid,uuid,bigint,uuid,text),
  fiber.update_port_attributes_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,jsonb),
  fiber._splitter_version_constraint_trigger(),
  fiber.create_splitter_map(uuid,uuid,text,text,bytea,text,uuid,bigint,uuid,bigint,jsonb,text,integer),
  fiber.replace_splitter_map_version(uuid,uuid,text,uuid,bigint,text,bytea,uuid,bigint,jsonb,text,integer),
  fiber._connection_endpoint_for_strand(uuid,uuid),
  fiber._prepare_connectivity_port(uuid,uuid,uuid,bigint,text),
  fiber._connection_endpoint_for_port(uuid,uuid,uuid,bigint,text),
  fiber._connection_constraint_check(uuid,uuid),fiber._connection_constraint_trigger(),
  fiber._endpoint_reference_constraint_check(uuid,uuid),fiber._endpoint_reference_constraint_trigger(),
  fiber.get_port_occupancy(uuid,uuid,uuid,timestamptz),
  fiber.create_splice_assembly(uuid,uuid,text,text,bytea,text,uuid,bigint),
  fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[]),
  fiber.close_connection(uuid,uuid,text,uuid,bigint,text,bytea),
  fiber.retire_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea),
  fiber.retire_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber._splitter_version_constraint_check(uuid,uuid),
  fiber._splitter_version_constraint_trigger(),
  fiber._connection_endpoint_for_strand(uuid,uuid),
  fiber._prepare_connectivity_port(uuid,uuid,uuid,bigint,text),
  fiber._connection_endpoint_for_port(uuid,uuid,uuid,bigint,text),
  fiber._connection_constraint_check(uuid,uuid),fiber._connection_constraint_trigger(),
  fiber._endpoint_reference_constraint_check(uuid,uuid),fiber._endpoint_reference_constraint_trigger()
  TO fm_d05_command_owner;
GRANT EXECUTE ON FUNCTION fiber.create_splitter_map(uuid,uuid,text,text,bytea,text,uuid,bigint,uuid,bigint,jsonb,text,integer)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.replace_splitter_map_version(uuid,uuid,text,uuid,bigint,text,bytea,uuid,bigint,jsonb,text,integer)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.trace_topology(uuid,uuid,text,uuid,text,text,uuid,timestamptz,integer,integer)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.issue_trace_observation(uuid,uuid,jsonb,integer,timestamptz)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.update_port_attributes_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea,jsonb)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.get_port_occupancy(uuid,uuid,uuid,timestamptz)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.create_splice_assembly(uuid,uuid,text,text,bytea,text,uuid,bigint)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[])
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.close_connection(uuid,uuid,text,uuid,bigint,text,bytea)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.retire_port_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea)
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.retire_splitter_equipment_with_connectivity(uuid,uuid,text,uuid,bigint,text,bytea)
  TO fm_d05_runtime;
RESET ROLE;
