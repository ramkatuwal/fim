-- Up Migration
-- P02 G2 Amendment 002-R2: complete lifecycle-impact review, confirmation, token, and guards.
-- All preview tables contain transient technical evidence only; operational D05 history is immutable.

GRANT EXECUTE ON FUNCTION extensions.gen_random_bytes(integer),
  extensions.hmac(bytea,bytea,text),extensions.digest(bytea,text)
  TO fm_d05_command_owner;

CREATE TABLE fiber.cable_lifecycle_guard (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  cable_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  PRIMARY KEY (tenant_id,cable_id),
  FOREIGN KEY (tenant_id,cable_id) REFERENCES fiber.cable(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);
INSERT INTO fiber.cable_lifecycle_guard(tenant_id,cable_id)
  SELECT tenant_id,id FROM fiber.cable ORDER BY tenant_id,id
  ON CONFLICT DO NOTHING;
ALTER TABLE fiber.cable_lifecycle_guard ENABLE ROW LEVEL SECURITY;
ALTER TABLE fiber.cable_lifecycle_guard FORCE ROW LEVEL SECURITY;
CREATE POLICY cable_lifecycle_guard_tenant_policy ON fiber.cable_lifecycle_guard
  USING (tenant_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid)
  WITH CHECK (tenant_id=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid);
REVOKE ALL ON fiber.cable_lifecycle_guard FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login;
GRANT SELECT,INSERT,UPDATE ON fiber.cable_lifecycle_guard TO fm_d05_command_owner;

CREATE TABLE fiber.lifecycle_impact_preview (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  preview_id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  principal_id uuid NOT NULL,
  operation text NOT NULL CHECK (operation IN ('REPLACE_STRAND','REPLACE_CABLE','RETIRE_CABLE')),
  target_kind text NOT NULL CHECK (target_kind IN ('STRAND','CABLE')),
  target_cable_id uuid,
  target_strand_id uuid,
  parent_cable_id uuid NOT NULL,
  target_row_version bigint NOT NULL CHECK (target_row_version>0),
  parent_cable_row_version bigint NOT NULL CHECK (parent_cable_row_version>0),
  impact_digest bytea NOT NULL CHECK (octet_length(impact_digest)=32),
  token_nonce bytea NOT NULL CHECK (octet_length(token_nonce)=32),
  status text NOT NULL DEFAULT 'ENUMERATING'
    CHECK (status IN ('ENUMERATING','COMPLETE','CONFIRMED','CONSUMED','STALE','FAILED','EXPIRED')),
  claim_count bigint NOT NULL CHECK (claim_count>=0),
  endpoint_count bigint NOT NULL CHECK (endpoint_count>=0),
  splitter_effect_count bigint NOT NULL CHECK (splitter_effect_count>=0),
  page_count integer NOT NULL CHECK (page_count>=1),
  page_size integer NOT NULL DEFAULT 200 CHECK (page_size=200),
  acknowledged_page integer NOT NULL DEFAULT 0 CHECK (acknowledged_page>=0),
  expires_at timestamptz NOT NULL,
  details_expires_at timestamptz NOT NULL,
  token_expires_at timestamptz,
  confirmed_at timestamptz,
  consumed_at timestamptz,
  response_snapshot jsonb CHECK (response_snapshot IS NULL OR jsonb_typeof(response_snapshot)='object'),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  replay_until timestamptz NOT NULL,
  PRIMARY KEY (tenant_id,preview_id),
  FOREIGN KEY (tenant_id,target_cable_id) REFERENCES fiber.cable(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,target_strand_id) REFERENCES fiber.strand(tenant_id,id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id,parent_cable_id) REFERENCES fiber.cable(tenant_id,id) ON DELETE RESTRICT,
  CHECK ((target_kind='CABLE' AND target_cable_id IS NOT NULL AND target_strand_id IS NULL
           AND operation IN ('REPLACE_CABLE','RETIRE_CABLE')) OR
         (target_kind='STRAND' AND target_strand_id IS NOT NULL AND target_cable_id IS NULL
           AND operation='REPLACE_STRAND')),
  CHECK (acknowledged_page<=page_count),
  CHECK (expires_at>created_at),
  CHECK (details_expires_at>created_at),
  CHECK ((status IN ('CONFIRMED','CONSUMED'))=(confirmed_at IS NOT NULL)),
  CHECK ((status='CONSUMED')=(consumed_at IS NOT NULL)),
  CHECK ((token_expires_at IS NULL)=(status NOT IN ('CONFIRMED','CONSUMED')))
);
CREATE INDEX lifecycle_impact_expiry_idx
  ON fiber.lifecycle_impact_preview(tenant_id,expires_at,preview_id);
CREATE INDEX lifecycle_impact_replay_idx
  ON fiber.lifecycle_impact_preview(tenant_id,replay_until,preview_id);

CREATE TABLE fiber.lifecycle_impact_claim (
  tenant_id uuid NOT NULL,
  preview_id uuid NOT NULL,
  claim_id uuid NOT NULL,
  claim_kind text NOT NULL CHECK (claim_kind IN ('TERMINATION','PATCH','SPLICE')),
  claim_version bigint NOT NULL CHECK (claim_version>0),
  claim_valid_from timestamptz NOT NULL,
  patch_identifier text,
  splice_assembly_id uuid,
  splice_assembly_code text,
  sibling_joint_claim_ids uuid[] NOT NULL DEFAULT ARRAY[]::uuid[],
  PRIMARY KEY (tenant_id,preview_id,claim_id),
  FOREIGN KEY (tenant_id,preview_id) REFERENCES fiber.lifecycle_impact_preview(tenant_id,preview_id)
    ON DELETE CASCADE,
  FOREIGN KEY (tenant_id,claim_id) REFERENCES fiber.connection_claim(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);
CREATE INDEX lifecycle_impact_claim_page_idx
  ON fiber.lifecycle_impact_claim(tenant_id,preview_id,claim_id);

CREATE TABLE fiber.lifecycle_impact_endpoint (
  tenant_id uuid NOT NULL,
  preview_id uuid NOT NULL,
  claim_id uuid NOT NULL,
  endpoint_role text NOT NULL CHECK (endpoint_role IN ('A','B')),
  endpoint_id uuid NOT NULL,
  endpoint_kind text NOT NULL CHECK (endpoint_kind IN ('STRAND_END','D04_PORT')),
  endpoint_row_version bigint NOT NULL CHECK (endpoint_row_version>0),
  endpoint_valid_from timestamptz NOT NULL,
  strand_end_id uuid,
  strand_id uuid,
  cable_id uuid,
  cable_code text,
  tube_id uuid,
  tube_number text,
  strand_number text,
  end_code text,
  physical_port_id uuid,
  d04_port_row_version bigint,
  d04_port_key text,
  d04_port_label text,
  PRIMARY KEY (tenant_id,preview_id,claim_id,endpoint_role),
  FOREIGN KEY (tenant_id,preview_id,claim_id)
    REFERENCES fiber.lifecycle_impact_claim(tenant_id,preview_id,claim_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id,endpoint_id) REFERENCES fiber.connection_endpoint(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,strand_end_id) REFERENCES fiber.strand_end(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK ((endpoint_kind='STRAND_END' AND strand_end_id IS NOT NULL AND strand_id IS NOT NULL
          AND physical_port_id IS NULL AND d04_port_row_version IS NULL) OR
         (endpoint_kind='D04_PORT' AND physical_port_id IS NOT NULL
          AND d04_port_row_version IS NOT NULL AND strand_end_id IS NULL AND strand_id IS NULL))
);
CREATE INDEX lifecycle_impact_endpoint_page_idx
  ON fiber.lifecycle_impact_endpoint(tenant_id,preview_id,claim_id,endpoint_role);

CREATE TABLE fiber.lifecycle_impact_splitter_effect (
  tenant_id uuid NOT NULL,
  preview_id uuid NOT NULL,
  source_claim_id uuid NOT NULL,
  assignment_id uuid NOT NULL,
  group_id uuid NOT NULL,
  group_row_version bigint NOT NULL,
  version_id uuid NOT NULL,
  version_number integer NOT NULL,
  endpoint_id uuid NOT NULL,
  physical_port_id uuid NOT NULL,
  assignment_role text NOT NULL CHECK (assignment_role IN ('INPUT','OUTPUT')),
  output_position integer,
  d04_port_row_version bigint NOT NULL,
  assignment_valid_from timestamptz NOT NULL,
  PRIMARY KEY (tenant_id,preview_id,source_claim_id,assignment_id),
  FOREIGN KEY (tenant_id,preview_id,source_claim_id)
    REFERENCES fiber.lifecycle_impact_claim(tenant_id,preview_id,claim_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id,group_id) REFERENCES fiber.splitter_map_group(tenant_id,id)
    ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,version_id,group_id)
    REFERENCES fiber.splitter_map_version(tenant_id,id,group_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY (tenant_id,assignment_id,physical_port_id)
    REFERENCES fiber.splitter_port_assignment(tenant_id,id,physical_port_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT
);
CREATE INDEX lifecycle_impact_splitter_page_idx
  ON fiber.lifecycle_impact_splitter_effect(tenant_id,preview_id,source_claim_id,assignment_id);

CREATE TABLE fiber.lifecycle_impact_page_ack (
  tenant_id uuid NOT NULL,
  preview_id uuid NOT NULL,
  page_number integer NOT NULL CHECK (page_number>0),
  page_digest bytea NOT NULL CHECK (octet_length(page_digest)=32),
  acknowledged_by uuid NOT NULL,
  acknowledged_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  PRIMARY KEY (tenant_id,preview_id,page_number),
  FOREIGN KEY (tenant_id,preview_id) REFERENCES fiber.lifecycle_impact_preview(tenant_id,preview_id)
    ON DELETE CASCADE ON UPDATE RESTRICT
);

DO $$
DECLARE v_table text;
BEGIN
  FOREACH v_table IN ARRAY ARRAY[
    'lifecycle_impact_preview','lifecycle_impact_claim','lifecycle_impact_endpoint',
    'lifecycle_impact_splitter_effect','lifecycle_impact_page_ack'
  ] LOOP
    EXECUTE pg_catalog.format('ALTER TABLE fiber.%I ENABLE ROW LEVEL SECURITY',v_table);
    EXECUTE pg_catalog.format('ALTER TABLE fiber.%I FORCE ROW LEVEL SECURITY',v_table);
    EXECUTE pg_catalog.format(
      'CREATE POLICY %I ON fiber.%I USING (tenant_id=NULLIF(pg_catalog.current_setting(''app.tenant_id'',true),'''')::uuid) WITH CHECK (tenant_id=NULLIF(pg_catalog.current_setting(''app.tenant_id'',true),'''')::uuid)',
      v_table||'_tenant_policy',v_table);
    EXECUTE pg_catalog.format('REVOKE ALL ON fiber.%I FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login',v_table);
  END LOOP;
END $$;
GRANT SELECT,INSERT,UPDATE,DELETE ON fiber.lifecycle_impact_preview,
  fiber.lifecycle_impact_claim,fiber.lifecycle_impact_endpoint,
  fiber.lifecycle_impact_splitter_effect,fiber.lifecycle_impact_page_ack TO fm_d05_command_owner;
-- PostgreSQL requires UPDATE privilege to take FOR UPDATE row locks on the parent tube.
GRANT UPDATE ON fiber.tube TO fm_d05_command_owner;

SET LOCAL ROLE fm_d05_command_owner;

CREATE FUNCTION fiber._canonical_impact_array(p_values text[])
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path=pg_catalog AS $$
  SELECT '['||COALESCE(pg_catalog.string_agg(pg_catalog.to_json(v)::text,',' ORDER BY ord),'')||']'
    FROM pg_catalog.unnest(p_values) WITH ORDINALITY AS entries(v,ord)
$$;

CREATE FUNCTION fiber._constant_time_bytea_equal(p_left bytea,p_right bytea)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path=pg_catalog AS $$
DECLARE v_diff integer:=0; v_index integer;
BEGIN
  IF pg_catalog.octet_length(p_left)<>pg_catalog.octet_length(p_right) THEN RETURN false; END IF;
  FOR v_index IN 0..pg_catalog.octet_length(p_left)-1 LOOP
    v_diff:=v_diff | (pg_catalog.get_byte(p_left,v_index) # pg_catalog.get_byte(p_right,v_index));
  END LOOP;
  RETURN v_diff=0;
END $$;

CREATE FUNCTION fiber._ensure_cable_lifecycle_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid THEN
    RAISE EXCEPTION 'tenant resource is unavailable' USING ERRCODE='42501';
  END IF;
  INSERT INTO fiber.cable_lifecycle_guard(tenant_id,cable_id)
    VALUES(NEW.tenant_id,NEW.id) ON CONFLICT DO NOTHING;
  RETURN NEW;
END $$;
ALTER FUNCTION fiber._ensure_cable_lifecycle_guard() OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber._ensure_cable_lifecycle_guard() FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login;
GRANT EXECUTE ON FUNCTION fiber._ensure_cable_lifecycle_guard() TO fm_schema_owner;
RESET ROLE;
SET LOCAL ROLE fm_schema_owner;
CREATE TRIGGER cable_lifecycle_guard_after_insert
  AFTER INSERT ON fiber.cable FOR EACH ROW EXECUTE FUNCTION fiber._ensure_cable_lifecycle_guard();
REVOKE EXECUTE ON FUNCTION fiber._ensure_cable_lifecycle_guard() FROM fm_schema_owner;
RESET ROLE;
SET LOCAL ROLE fm_d05_command_owner;

CREATE FUNCTION fiber._lock_cable_lifecycle_guard(
  p_tenant_id uuid,p_cable_id uuid,p_exclusive boolean
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF p_tenant_id IS NULL OR p_cable_id IS NULL OR
     NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'cable lifecycle guard is unavailable' USING ERRCODE='42501';
  END IF;
  IF p_exclusive THEN
    PERFORM 1 FROM fiber.cable_lifecycle_guard g
      WHERE g.tenant_id=p_tenant_id AND g.cable_id=p_cable_id FOR UPDATE;
  ELSE
    PERFORM 1 FROM fiber.cable_lifecycle_guard g
      WHERE g.tenant_id=p_tenant_id AND g.cable_id=p_cable_id FOR KEY SHARE;
  END IF;
  IF NOT FOUND THEN RAISE EXCEPTION 'cable lifecycle guard is unavailable' USING ERRCODE='P0002'; END IF;
END $$;

CREATE FUNCTION fiber._lock_claim_lifecycle_guards(
  p_tenant_id uuid,p_strand_end_ids uuid[]
) RETURNS uuid[] LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_cables uuid[]:=ARRAY[]::uuid[]; v_cables_after uuid[];
  v_distinct_end_count integer;
BEGIN
  IF p_tenant_id IS NULL OR p_strand_end_ids IS NULL OR
     NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'strand lifecycle guard set is unavailable' USING ERRCODE='42501';
  END IF;
  SELECT count(DISTINCT se.id)::integer,
         COALESCE(array_agg(DISTINCT se.cable_id ORDER BY se.cable_id),ARRAY[]::uuid[])
    INTO v_distinct_end_count,v_cables
    FROM fiber.strand_end se WHERE se.tenant_id=p_tenant_id AND se.id=ANY(p_strand_end_ids);
  IF v_distinct_end_count<>cardinality(ARRAY(SELECT DISTINCT x FROM unnest(p_strand_end_ids) x)) THEN
    RAISE EXCEPTION 'strand endpoint is unavailable' USING ERRCODE='P0002';
  END IF;
  PERFORM 1 FROM fiber.cable_lifecycle_guard g WHERE g.tenant_id=p_tenant_id
    AND g.cable_id=ANY(v_cables) ORDER BY g.cable_id FOR KEY SHARE;
  SELECT COALESCE(array_agg(DISTINCT se.cable_id ORDER BY se.cable_id),ARRAY[]::uuid[])
    INTO v_cables_after FROM fiber.strand_end se
   WHERE se.tenant_id=p_tenant_id AND se.id=ANY(p_strand_end_ids);
  IF v_cables IS DISTINCT FROM v_cables_after THEN
    RAISE EXCEPTION 'strand parent set changed during guard preflight' USING ERRCODE='PT412';
  END IF;
  RETURN v_cables;
END $$;

CREATE FUNCTION fiber._lifecycle_affected_strands(
  p_tenant_id uuid,p_operation text,p_target_id uuid
) RETURNS TABLE(strand_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT s.id FROM fiber.strand s
   WHERE s.tenant_id=p_tenant_id AND
     ((p_operation='REPLACE_STRAND' AND s.id=p_target_id) OR
      (p_operation IN ('REPLACE_CABLE','RETIRE_CABLE') AND s.cable_id=p_target_id))
   ORDER BY s.id
$$;

CREATE FUNCTION fiber._lifecycle_impact_digest_live(
  p_tenant_id uuid,p_operation text,p_target_id uuid
) RETURNS bytea LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_target_kind text; v_target_version bigint; v_parent_cable_id uuid;
  v_parent_cable_version bigint; v_claim_count bigint; v_endpoint_count bigint;
  v_effect_count bigint; v_header text; v_rows text; v_canonical text;
BEGIN
  IF p_operation='REPLACE_STRAND' THEN
    SELECT 'STRAND',s.row_version,s.cable_id,c.row_version
      INTO v_target_kind,v_target_version,v_parent_cable_id,v_parent_cable_version
      FROM fiber.strand s JOIN fiber.cable c ON c.tenant_id=s.tenant_id AND c.id=s.cable_id
     WHERE s.tenant_id=p_tenant_id AND s.id=p_target_id AND s.status='ACTIVE';
  ELSIF p_operation IN ('REPLACE_CABLE','RETIRE_CABLE') THEN
    SELECT 'CABLE',c.row_version,c.id,c.row_version
      INTO v_target_kind,v_target_version,v_parent_cable_id,v_parent_cable_version
      FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_target_id AND c.status<>'RETIRED';
  ELSE
    RAISE EXCEPTION 'lifecycle operation is invalid' USING ERRCODE='22023';
  END IF;
  IF NOT FOUND THEN RAISE EXCEPTION 'lifecycle target is unavailable' USING ERRCODE='P0002'; END IF;

  WITH affected_strands AS (
    SELECT strand_id FROM fiber._lifecycle_affected_strands(p_tenant_id,p_operation,p_target_id)
  ), affected_claims AS (
    SELECT DISTINCT c.id,c.claim_kind,c.version,c.valid_from
      FROM fiber.connection_claim c
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
      JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
      JOIN affected_strands a ON a.strand_id=sr.strand_id
     WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
  ), impacted_ports AS (
    SELECT DISTINCT c.id AS claim_id,pr.physical_port_id
      FROM affected_claims c
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id AND ce.claim_id=c.id
      JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
  ), relevant_groups AS (
    SELECT DISTINCT p.claim_id,a.group_id
      FROM impacted_ports p JOIN fiber.splitter_port_assignment a
        ON a.tenant_id=p_tenant_id AND a.physical_port_id=p.physical_port_id AND a.valid_to IS NULL
  ), endpoint_rows AS (
    SELECT ce.claim_id FROM affected_claims c
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id AND ce.claim_id=c.id AND ce.valid_to IS NULL
  ), counts AS (
    SELECT (SELECT count(*) FROM affected_claims) AS claims,
           (SELECT count(*) FROM endpoint_rows) AS endpoints,
           (SELECT count(*) FROM relevant_groups rg JOIN fiber.splitter_port_assignment a
             ON a.tenant_id=p_tenant_id AND a.group_id=rg.group_id AND a.valid_to IS NULL) AS effects
  )
  SELECT claims,endpoints,effects INTO v_claim_count,v_endpoint_count,v_effect_count FROM counts;

  v_header:=fiber._canonical_impact_array(ARRAY[
    'fiber-lifecycle-impact-v1',p_tenant_id::text,p_operation,v_target_kind,p_target_id::text,
    v_target_version::text,v_parent_cable_id::text,v_parent_cable_version::text,
    v_claim_count::text,v_endpoint_count::text,v_effect_count::text]);

  WITH affected_strands AS (
    SELECT strand_id FROM fiber._lifecycle_affected_strands(p_tenant_id,p_operation,p_target_id)
  ), affected_claims AS (
    SELECT DISTINCT c.id,c.claim_kind,c.version,c.valid_from
      FROM fiber.connection_claim c
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
      JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
      JOIN affected_strands a ON a.strand_id=sr.strand_id
     WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
  ), claim_tuples AS (
    SELECT 1 AS rank,c.id::text AS key_a,''::text AS key_b,
      fiber._canonical_impact_array(ARRAY['claim',c.id::text,c.claim_kind,c.version::text,
        pg_catalog.to_char(c.valid_from AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        COALESCE(p.patch_identifier,''),COALESCE(sj.assembly_id::text,''),
        COALESCE(sa.assembly_code,''),
        COALESCE((SELECT pg_catalog.string_agg(sibling.claim_id::text,',' ORDER BY sibling.claim_id)
          FROM fiber.splice_joint sibling JOIN fiber.connection_claim sc
            ON sc.tenant_id=sibling.tenant_id AND sc.id=sibling.claim_id
         WHERE sibling.tenant_id=p_tenant_id AND sibling.assembly_id=sj.assembly_id
           AND sibling.claim_id<>c.id AND sc.status='ACTIVE'), '')]) AS tuple_json
      FROM affected_claims c
      LEFT JOIN fiber.patch p ON p.tenant_id=p_tenant_id AND p.claim_id=c.id
      LEFT JOIN fiber.splice_joint sj ON sj.tenant_id=p_tenant_id AND sj.claim_id=c.id
      LEFT JOIN fiber.splice_assembly sa ON sa.tenant_id=sj.tenant_id AND sa.id=sj.assembly_id
  ), endpoint_tuples AS (
    SELECT 2 AS rank,ce.claim_id::text AS key_a,ce.role AS key_b,
      fiber._canonical_impact_array(ARRAY['endpoint',ce.claim_id::text,ce.role,e.id::text,e.kind,
        e.row_version::text,pg_catalog.to_char(ce.valid_from AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        COALESCE(se.id::text,''),COALESCE(se.strand_id::text,''),
        COALESCE(s.cable_id::text,''),COALESCE(c.cable_code,''),COALESCE(t.id::text,''),
        COALESCE(t.tube_number,''),COALESCE(s.strand_number,''),COALESCE(se.end_code,''),
        COALESCE(pr.physical_port_id::text,''),COALESCE(pr.d04_port_row_version::text,''),
        COALESCE(pr.d04_snapshot->>'portKey',''),COALESCE(pr.d04_snapshot->>'label','')]) AS tuple_json
      FROM affected_claims ac
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id AND ce.claim_id=ac.id AND ce.valid_to IS NULL
      JOIN fiber.connection_endpoint e ON e.tenant_id=ce.tenant_id AND e.id=ce.endpoint_id
      LEFT JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=e.tenant_id AND sr.endpoint_id=e.id
      LEFT JOIN fiber.strand_end se ON se.tenant_id=sr.tenant_id AND se.id=sr.strand_end_id
      LEFT JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
      LEFT JOIN fiber.tube t ON t.tenant_id=s.tenant_id AND t.id=s.tube_id
      LEFT JOIN fiber.cable c ON c.tenant_id=s.tenant_id AND c.id=s.cable_id
      LEFT JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=e.tenant_id AND pr.endpoint_id=e.id
  ), impacted_ports AS (
    SELECT DISTINCT ac.id AS claim_id,pr.physical_port_id
      FROM affected_claims ac
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id AND ce.claim_id=ac.id AND ce.valid_to IS NULL
      JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
  ), relevant_groups AS (
    SELECT DISTINCT p.claim_id,a.group_id
      FROM impacted_ports p JOIN fiber.splitter_port_assignment a
        ON a.tenant_id=p_tenant_id AND a.physical_port_id=p.physical_port_id AND a.valid_to IS NULL
  ), splitter_tuples AS (
    SELECT 3 AS rank,rg.claim_id::text AS key_a,a.id::text AS key_b,
      fiber._canonical_impact_array(ARRAY['splitter',rg.claim_id::text,g.id::text,g.row_version::text,
        v.id::text,v.version_number::text,a.id::text,a.endpoint_id::text,a.physical_port_id::text,
        a.assignment_role,COALESCE(a.output_position::text,''),a.d04_port_row_version::text,
        pg_catalog.to_char(a.valid_from AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')]) AS tuple_json
      FROM relevant_groups rg
      JOIN fiber.splitter_port_assignment a ON a.tenant_id=p_tenant_id AND a.group_id=rg.group_id AND a.valid_to IS NULL
      JOIN fiber.splitter_map_group g ON g.tenant_id=a.tenant_id AND g.id=a.group_id
      JOIN fiber.splitter_map_version v ON v.tenant_id=a.tenant_id AND v.id=a.version_id
  )
  SELECT pg_catalog.string_agg(tuple_json,',' ORDER BY rank,key_a,key_b)
    INTO v_rows FROM (
      SELECT * FROM claim_tuples UNION ALL SELECT * FROM endpoint_tuples
      UNION ALL SELECT * FROM splitter_tuples
    ) tuples;
  v_canonical:='['||v_header||CASE WHEN v_rows IS NULL THEN '' ELSE ','||v_rows END||']';
  RETURN extensions.digest(pg_catalog.convert_to(v_canonical,'UTF8'),'sha256');
END $$;

CREATE FUNCTION fiber._lifecycle_claim_context(p_tenant_id uuid,p_claim_id uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object(
    'patchIdentifier',p.patch_identifier,
    'spliceAssemblyId',sj.assembly_id,
    'spliceAssemblyCode',sa.assembly_code,
    'siblingJointClaimIds',COALESCE((SELECT jsonb_agg(sibling.claim_id ORDER BY sibling.claim_id)
      FROM fiber.splice_joint sibling JOIN fiber.connection_claim sc
        ON sc.tenant_id=sibling.tenant_id AND sc.id=sibling.claim_id
     WHERE sibling.tenant_id=p_tenant_id AND sibling.assembly_id=sj.assembly_id
       AND sibling.claim_id<>p_claim_id AND sc.status='ACTIVE'),'[]'::jsonb)))
  FROM (SELECT p_tenant_id AS tenant_id,p_claim_id AS id) input
  LEFT JOIN fiber.patch p ON p.tenant_id=input.tenant_id AND p.claim_id=input.id
  LEFT JOIN fiber.splice_joint sj ON sj.tenant_id=input.tenant_id AND sj.claim_id=input.id
  LEFT JOIN fiber.splice_assembly sa ON sa.tenant_id=sj.tenant_id AND sa.id=sj.assembly_id
$$;

CREATE FUNCTION fiber._lifecycle_token_mac(p_preview fiber.lifecycle_impact_preview)
RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT extensions.hmac(pg_catalog.convert_to(fiber._canonical_impact_array(ARRAY[
    'lifecycle-token-v1',p_preview.tenant_id::text,p_preview.principal_id::text,
    p_preview.operation,p_preview.target_kind,
    COALESCE(p_preview.target_cable_id::text,p_preview.target_strand_id::text,''),
    p_preview.target_row_version::text,p_preview.parent_cable_id::text,
    p_preview.parent_cable_row_version::text,pg_catalog.encode(p_preview.impact_digest,'hex'),
    p_preview.claim_count::text,p_preview.endpoint_count::text,p_preview.splitter_effect_count::text,
    p_preview.page_count::text,
    pg_catalog.to_char(p_preview.confirmed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    pg_catalog.to_char(p_preview.token_expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    p_preview.preview_id::text]),'UTF8'),p_preview.token_nonce,'sha256')
$$;

CREATE FUNCTION fiber._lifecycle_cursor_mac(
  p_preview fiber.lifecycle_impact_preview,p_page_number integer,p_after_claim_id uuid
) RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT extensions.hmac(pg_catalog.convert_to(fiber._canonical_impact_array(ARRAY[
    'lifecycle-cursor-v1',p_preview.tenant_id::text,p_preview.principal_id::text,
    p_preview.preview_id::text,pg_catalog.encode(p_preview.impact_digest,'hex'),
    p_page_number::text,COALESCE(p_after_claim_id::text,'')]),'UTF8'),p_preview.token_nonce,'sha256')
$$;

CREATE FUNCTION fiber._lifecycle_page_receipt_mac(
  p_preview fiber.lifecycle_impact_preview,p_page_number integer,p_page_digest bytea,
  p_after_claim_id uuid
) RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT extensions.hmac(pg_catalog.convert_to(fiber._canonical_impact_array(ARRAY[
    'lifecycle-page-receipt-v1',p_preview.tenant_id::text,p_preview.principal_id::text,
    p_preview.preview_id::text,pg_catalog.encode(p_preview.impact_digest,'hex'),
    p_page_number::text,pg_catalog.encode(p_page_digest,'hex'),
    COALESCE(p_after_claim_id::text,'')]),'UTF8'),p_preview.token_nonce,'sha256')
$$;

CREATE FUNCTION fiber._lifecycle_page_digest(
  p_preview fiber.lifecycle_impact_preview,p_page_number integer,p_claim_ids uuid[],p_after_claim_id uuid
) RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT extensions.digest(pg_catalog.convert_to(fiber._canonical_impact_array(ARRAY[
    'lifecycle-page-v1',p_preview.tenant_id::text,p_preview.principal_id::text,
    p_preview.preview_id::text,pg_catalog.encode(p_preview.impact_digest,'hex'),
    p_page_number::text,COALESCE(p_after_claim_id::text,''),
    COALESCE(pg_catalog.array_to_string(p_claim_ids,','),'')]),'UTF8'),'sha256')
$$;

CREATE FUNCTION fiber._lifecycle_token(p_preview fiber.lifecycle_impact_preview)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT 'v1.'||p_preview.preview_id::text||'.'||pg_catalog.encode(fiber._lifecycle_token_mac(p_preview),'hex')
$$;

CREATE FUNCTION fiber._lifecycle_preview_id_from_token(p_impact_token text)
RETURNS uuid LANGUAGE plpgsql IMMUTABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_parts text[]; v_preview_id uuid;
BEGIN
  IF p_impact_token IS NULL OR length(p_impact_token)>256 THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END IF;
  v_parts:=pg_catalog.string_to_array(p_impact_token,'.');
  IF cardinality(v_parts)<>3 OR v_parts[1]<>'v1' OR v_parts[3] !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END IF;
  BEGIN v_preview_id:=v_parts[2]::uuid;
  EXCEPTION WHEN others THEN RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002'; END;
  RETURN v_preview_id;
END $$;

CREATE FUNCTION fiber._lifecycle_affected_claim_ids(
  p_tenant_id uuid,p_operation text,p_target_id uuid
) RETURNS TABLE(claim_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT DISTINCT c.id
    FROM fiber.connection_claim c
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
    JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
    JOIN fiber._lifecycle_affected_strands(p_tenant_id,p_operation,p_target_id) affected
      ON affected.strand_id=sr.strand_id
   WHERE c.tenant_id=p_tenant_id AND c.status='ACTIVE' AND ce.valid_to IS NULL
   ORDER BY c.id
$$;

CREATE FUNCTION fiber._lifecycle_preview_summary(p_preview fiber.lifecycle_impact_preview)
RETURNS jsonb LANGUAGE sql IMMUTABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
  SELECT jsonb_build_object('previewId',p_preview.preview_id,'operation',p_preview.operation,
    'targetKind',p_preview.target_kind,'targetId',COALESCE(p_preview.target_cable_id,p_preview.target_strand_id),
    'targetVersion',p_preview.target_row_version,'parentCableId',p_preview.parent_cable_id,
    'parentCableVersion',p_preview.parent_cable_row_version,'impactDigest',encode(p_preview.impact_digest,'hex'),
    'claimCount',p_preview.claim_count,'endpointCount',p_preview.endpoint_count,
    'splitterEffectCount',p_preview.splitter_effect_count,'pageCount',p_preview.page_count,
    'pageSize',p_preview.page_size,'expiresAt',p_preview.expires_at)
$$;

CREATE FUNCTION fiber.start_lifecycle_impact_preview(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_idempotency_key text,
  p_request_hash bytea,p_operation text,p_target_id uuid,p_expected_version bigint
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text; v_existing uuid; v_target_kind text; v_target_cable_id uuid;
  v_target_strand_id uuid; v_target_version bigint; v_parent_version bigint;
  v_claim_count bigint; v_endpoint_count bigint; v_effect_count bigint;
  v_page_count integer; v_preview_id uuid:=extensions.gen_random_uuid();
  v_digest bytea; v_preview fiber.lifecycle_impact_preview;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_tenant_id IS NULL OR p_principal_id IS NULL OR p_target_id IS NULL OR
     p_expected_version IS NULL OR p_expected_version<1 OR p_idempotency_key IS NULL OR
     length(p_idempotency_key) NOT BETWEEN 1 AND 128 OR p_request_hash IS NULL OR
     octet_length(p_request_hash)<>32 OR p_operation IS NULL OR
     p_operation NOT IN ('REPLACE_STRAND','REPLACE_CABLE','RETIRE_CABLE') THEN
    RAISE EXCEPTION 'lifecycle impact preview request is invalid' USING ERRCODE='22023';
  END IF;
  IF p_operation='REPLACE_STRAND' THEN
    v_route:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/strands/'||p_target_id||'/lifecycle-impact';
  ELSE
    v_route:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_target_id||'/lifecycle-impact';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_idempotency_key,p_request_hash,201);
  IF v_existing IS NOT NULL THEN
    SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.preview_id=v_existing AND p.principal_id=p_principal_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN fiber._lifecycle_preview_summary(v_preview);
  END IF;
  IF p_operation='REPLACE_STRAND' THEN
    v_target_kind:='STRAND';
    v_target_strand_id:=p_target_id;
    SELECT s.cable_id,s.row_version,c.row_version INTO v_target_cable_id,v_target_version,v_parent_version
      FROM fiber.strand s JOIN fiber.cable c ON c.tenant_id=s.tenant_id AND c.id=s.cable_id
     WHERE s.tenant_id=p_tenant_id AND s.id=p_target_id AND s.status='ACTIVE' AND c.status<>'RETIRED';
  ELSE
    v_target_kind:='CABLE';
    v_target_cable_id:=p_target_id;
    SELECT c.row_version,c.row_version INTO v_target_version,v_parent_version
      FROM fiber.cable c WHERE c.tenant_id=p_tenant_id AND c.id=p_target_id AND c.status<>'RETIRED';
  END IF;
  IF NOT FOUND THEN RAISE EXCEPTION 'lifecycle target is unavailable' USING ERRCODE='P0002'; END IF;
  IF v_target_version<>p_expected_version THEN
    RAISE EXCEPTION 'lifecycle target version is stale' USING ERRCODE='PT412';
  END IF;
  SELECT count(*)::bigint INTO v_claim_count
    FROM fiber._lifecycle_affected_claim_ids(p_tenant_id,p_operation,p_target_id);
  SELECT count(*)::bigint INTO v_endpoint_count
    FROM fiber._lifecycle_affected_claim_ids(p_tenant_id,p_operation,p_target_id) affected
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id AND ce.claim_id=affected.claim_id
   WHERE ce.valid_to IS NULL;
  WITH affected_ports AS (
    SELECT DISTINCT pr.physical_port_id,a.claim_id
      FROM fiber._lifecycle_affected_claim_ids(p_tenant_id,p_operation,p_target_id) a
      JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id AND ce.claim_id=a.claim_id AND ce.valid_to IS NULL
      JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
  ), relevant_groups AS (
    SELECT DISTINCT p.claim_id,spa.group_id
      FROM affected_ports p JOIN fiber.splitter_port_assignment spa
        ON spa.tenant_id=p_tenant_id AND spa.physical_port_id=p.physical_port_id AND spa.valid_to IS NULL
  )
  SELECT count(*)::bigint INTO v_effect_count
    FROM relevant_groups g JOIN fiber.splitter_port_assignment spa
      ON spa.tenant_id=p_tenant_id AND spa.group_id=g.group_id AND spa.valid_to IS NULL;
  v_page_count:=greatest(1,ceil(v_claim_count::numeric/200)::integer);
  v_digest:=fiber._lifecycle_impact_digest_live(p_tenant_id,p_operation,p_target_id);
  INSERT INTO fiber.lifecycle_impact_preview(
    tenant_id,preview_id,principal_id,operation,target_kind,target_cable_id,target_strand_id,
    parent_cable_id,target_row_version,parent_cable_row_version,impact_digest,token_nonce,
    status,claim_count,endpoint_count,splitter_effect_count,page_count,page_size,
    acknowledged_page,expires_at,details_expires_at,replay_until)
  VALUES(p_tenant_id,v_preview_id,p_principal_id,p_operation,v_target_kind,
    CASE WHEN v_target_kind='CABLE' THEN p_target_id END,
    CASE WHEN v_target_kind='STRAND' THEN p_target_id END,
    v_target_cable_id,v_target_version,v_parent_version,v_digest,extensions.gen_random_bytes(32),
    'ENUMERATING',v_claim_count,v_endpoint_count,v_effect_count,v_page_count,200,0,
    pg_catalog.clock_timestamp()+interval '15 minutes',pg_catalog.clock_timestamp()+interval '15 minutes',
    pg_catalog.clock_timestamp()+interval '24 hours');

  INSERT INTO fiber.lifecycle_impact_claim(
    tenant_id,preview_id,claim_id,claim_kind,claim_version,claim_valid_from,
    patch_identifier,splice_assembly_id,splice_assembly_code,sibling_joint_claim_ids)
  SELECT p_tenant_id,v_preview_id,c.id,c.claim_kind,c.version,c.valid_from,p.patch_identifier,
         sj.assembly_id,sa.assembly_code,
         COALESCE((SELECT array_agg(sibling.claim_id ORDER BY sibling.claim_id)
           FROM fiber.splice_joint sibling JOIN fiber.connection_claim sc
             ON sc.tenant_id=sibling.tenant_id AND sc.id=sibling.claim_id
          WHERE sibling.tenant_id=p_tenant_id AND sibling.assembly_id=sj.assembly_id
            AND sibling.claim_id<>c.id AND sc.status='ACTIVE'),ARRAY[]::uuid[])
    FROM fiber._lifecycle_affected_claim_ids(p_tenant_id,p_operation,p_target_id) affected
    JOIN fiber.connection_claim c ON c.tenant_id=p_tenant_id AND c.id=affected.claim_id
    LEFT JOIN fiber.patch p ON p.tenant_id=c.tenant_id AND p.claim_id=c.id
    LEFT JOIN fiber.splice_joint sj ON sj.tenant_id=c.tenant_id AND sj.claim_id=c.id
    LEFT JOIN fiber.splice_assembly sa ON sa.tenant_id=sj.tenant_id AND sa.id=sj.assembly_id
   ORDER BY c.id;

  INSERT INTO fiber.lifecycle_impact_endpoint(
    tenant_id,preview_id,claim_id,endpoint_role,endpoint_id,endpoint_kind,
    endpoint_row_version,endpoint_valid_from,strand_end_id,strand_id,cable_id,cable_code,
    tube_id,tube_number,strand_number,end_code,physical_port_id,d04_port_row_version,d04_port_key,d04_port_label)
  SELECT p_tenant_id,v_preview_id,ce.claim_id,ce.role,e.id,e.kind,e.row_version,ce.valid_from,
         se.id,se.strand_id,s.cable_id,c.cable_code,t.id,t.tube_number,s.strand_number,
         se.end_code,pr.physical_port_id,pr.d04_port_row_version,
         pr.d04_snapshot->>'portKey',pr.d04_snapshot->>'label'
    FROM fiber.lifecycle_impact_claim ic
    JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=ic.tenant_id AND ce.claim_id=ic.claim_id
      AND ce.valid_to IS NULL
    JOIN fiber.connection_endpoint e ON e.tenant_id=ce.tenant_id AND e.id=ce.endpoint_id
    LEFT JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=e.tenant_id AND sr.endpoint_id=e.id
    LEFT JOIN fiber.strand_end se ON se.tenant_id=sr.tenant_id AND se.id=sr.strand_end_id
    LEFT JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
    LEFT JOIN fiber.tube t ON t.tenant_id=s.tenant_id AND t.id=s.tube_id
    LEFT JOIN fiber.cable c ON c.tenant_id=s.tenant_id AND c.id=s.cable_id
    LEFT JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=e.tenant_id AND pr.endpoint_id=e.id
   WHERE ic.tenant_id=p_tenant_id AND ic.preview_id=v_preview_id
   ORDER BY ce.claim_id,ce.role;

  WITH affected_ports AS (
    SELECT DISTINCT ie.claim_id,ie.physical_port_id
      FROM fiber.lifecycle_impact_endpoint ie
     WHERE ie.tenant_id=p_tenant_id AND ie.preview_id=v_preview_id AND ie.physical_port_id IS NOT NULL
  ), relevant_groups AS (
    SELECT DISTINCT p.claim_id,spa.group_id FROM affected_ports p
      JOIN fiber.splitter_port_assignment spa ON spa.tenant_id=p_tenant_id
       AND spa.physical_port_id=p.physical_port_id AND spa.valid_to IS NULL
  )
  INSERT INTO fiber.lifecycle_impact_splitter_effect(
    tenant_id,preview_id,source_claim_id,assignment_id,group_id,group_row_version,
    version_id,version_number,endpoint_id,physical_port_id,assignment_role,output_position,
    d04_port_row_version,assignment_valid_from)
  SELECT p_tenant_id,v_preview_id,rg.claim_id,a.id,g.id,g.row_version,v.id,v.version_number,
         a.endpoint_id,a.physical_port_id,a.assignment_role,a.output_position,
         a.d04_port_row_version,a.valid_from
    FROM relevant_groups rg
    JOIN fiber.splitter_port_assignment a ON a.tenant_id=p_tenant_id AND a.group_id=rg.group_id AND a.valid_to IS NULL
    JOIN fiber.splitter_map_group g ON g.tenant_id=a.tenant_id AND g.id=a.group_id
    JOIN fiber.splitter_map_version v ON v.tenant_id=a.tenant_id AND v.id=a.version_id
   ORDER BY rg.claim_id,g.id,a.id;

  SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
   WHERE p.tenant_id=p_tenant_id AND p.preview_id=v_preview_id;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,201,v_preview_id);
  RETURN fiber._lifecycle_preview_summary(v_preview);
END $$;

CREATE FUNCTION fiber.get_lifecycle_impact_page(
  p_tenant_id uuid,p_principal_id uuid,p_preview_id uuid,p_cursor text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_preview fiber.lifecycle_impact_preview; v_parts text[]; v_page_number integer:=1;
  v_after_claim_id uuid; v_mac bytea; v_expected_mac bytea; v_all_ids uuid[]:=ARRAY[]::uuid[];
  v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_more boolean:=false; v_last_id uuid;
  v_page_digest bytea; v_receipt text; v_next_cursor text; v_items jsonb:='[]'::jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_preview_id IS NULL OR NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid
       IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002';
  END IF;
  SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
   WHERE p.tenant_id=p_tenant_id AND p.preview_id=p_preview_id
     AND p.principal_id=p_principal_id;
  IF NOT FOUND OR v_preview.expires_at<=pg_catalog.clock_timestamp() OR
     v_preview.status NOT IN ('ENUMERATING','COMPLETE') THEN
    RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002';
  END IF;
  IF p_cursor IS NOT NULL THEN
    IF length(p_cursor)>256 THEN
      RAISE EXCEPTION 'lifecycle page cursor is unavailable' USING ERRCODE='P0002';
    END IF;
    v_parts:=pg_catalog.string_to_array(p_cursor,'.');
    IF cardinality(v_parts)<>5 OR v_parts[1]<>'c1' OR v_parts[2]<>p_preview_id::text OR
       v_parts[5] !~ '^[0-9a-f]{64}$' THEN
      RAISE EXCEPTION 'lifecycle page cursor is unavailable' USING ERRCODE='P0002';
    END IF;
    BEGIN
      v_page_number:=v_parts[3]::integer;
      v_after_claim_id:=NULLIF(v_parts[4],'')::uuid;
      v_mac:=decode(v_parts[5],'hex');
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'lifecycle page cursor is unavailable' USING ERRCODE='P0002';
    END;
    v_expected_mac:=fiber._lifecycle_cursor_mac(v_preview,v_page_number,v_after_claim_id);
    IF v_page_number<2 OR NOT fiber._constant_time_bytea_equal(v_mac,v_expected_mac) THEN
      RAISE EXCEPTION 'lifecycle page cursor is unavailable' USING ERRCODE='P0002';
    END IF;
  END IF;
  IF v_page_number<1 OR v_page_number>v_preview.page_count OR
     v_page_number>v_preview.acknowledged_page+1 OR
     (v_page_number=1 AND v_after_claim_id IS NOT NULL) OR
     (v_page_number>1 AND v_after_claim_id IS NULL) THEN
    RAISE EXCEPTION 'lifecycle page sequence is stale' USING ERRCODE='PT412';
  END IF;

  SELECT COALESCE(array_agg(page.claim_id ORDER BY page.claim_id),ARRAY[]::uuid[])
    INTO v_all_ids
    FROM (SELECT c.claim_id FROM fiber.lifecycle_impact_claim c
           WHERE c.tenant_id=p_tenant_id AND c.preview_id=p_preview_id
             AND (v_after_claim_id IS NULL OR c.claim_id>v_after_claim_id)
           ORDER BY c.claim_id LIMIT v_preview.page_size+1) page;
  v_more:=cardinality(v_all_ids)>v_preview.page_size;
  v_claim_ids:=COALESCE(v_all_ids[1:v_preview.page_size],ARRAY[]::uuid[]);
  IF cardinality(v_claim_ids)>0 THEN v_last_id:=v_claim_ids[cardinality(v_claim_ids)]; END IF;
  v_page_digest:=fiber._lifecycle_page_digest(v_preview,v_page_number,v_claim_ids,v_after_claim_id);
  v_expected_mac:=fiber._lifecycle_page_receipt_mac(v_preview,v_page_number,v_page_digest,v_after_claim_id);
  v_receipt:='r1.'||p_preview_id::text||'.'||v_page_number::text||'.'||encode(v_page_digest,'hex')||'.'||
    COALESCE(v_after_claim_id::text,'start')||'.'||encode(v_expected_mac,'hex');

  SELECT COALESCE(jsonb_agg(item ORDER BY claim_id),'[]'::jsonb) INTO v_items
    FROM (
      SELECT c.claim_id,
        jsonb_build_object('claimId',c.claim_id,'claimKind',c.claim_kind,'version',c.claim_version,
          'validFrom',c.claim_valid_from,'relatedContext',jsonb_strip_nulls(jsonb_build_object(
            'patchIdentifier',c.patch_identifier,'spliceAssemblyId',c.splice_assembly_id,
            'spliceAssemblyCode',c.splice_assembly_code,'siblingJointClaimIds',to_jsonb(c.sibling_joint_claim_ids))),
          'endpoints',(SELECT COALESCE(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
              'role',e.endpoint_role,'endpointId',e.endpoint_id,'kind',e.endpoint_kind,
              'rowVersion',e.endpoint_row_version,'validFrom',e.endpoint_valid_from,
              'strandEndId',e.strand_end_id,'strandId',e.strand_id,'cableId',e.cable_id,
              'cableCode',e.cable_code,'tubeId',e.tube_id,'tubeNumber',e.tube_number,
              'strandNumber',e.strand_number,'endCode',e.end_code,'physicalPortId',e.physical_port_id,
              'd04PortRowVersion',e.d04_port_row_version,'d04PortKey',e.d04_port_key,
              'd04PortLabel',e.d04_port_label)) ORDER BY e.endpoint_role),'[]'::jsonb)
            FROM fiber.lifecycle_impact_endpoint e WHERE e.tenant_id=c.tenant_id
              AND e.preview_id=c.preview_id AND e.claim_id=c.claim_id),
          'splitterEffects',(SELECT COALESCE(jsonb_agg(jsonb_build_object(
              'groupId',se.group_id,'groupRowVersion',se.group_row_version,
              'versionId',se.version_id,'versionNumber',se.version_number,
              'assignmentId',se.assignment_id,'endpointId',se.endpoint_id,
              'physicalPortId',se.physical_port_id,'role',se.assignment_role,
              'outputPosition',se.output_position,'d04PortRowVersion',se.d04_port_row_version,
              'validFrom',se.assignment_valid_from) ORDER BY se.group_id,se.assignment_id),'[]'::jsonb)
            FROM fiber.lifecycle_impact_splitter_effect se WHERE se.tenant_id=c.tenant_id
              AND se.preview_id=c.preview_id AND se.source_claim_id=c.claim_id)) AS item
        FROM fiber.lifecycle_impact_claim c
       WHERE c.tenant_id=p_tenant_id AND c.preview_id=p_preview_id AND c.claim_id=ANY(v_claim_ids)
    ) page_items;

  IF v_more THEN
    v_expected_mac:=fiber._lifecycle_cursor_mac(v_preview,v_page_number+1,v_last_id);
    v_next_cursor:='c1.'||p_preview_id::text||'.'||(v_page_number+1)::text||'.'||v_last_id::text||'.'||encode(v_expected_mac,'hex');
  END IF;
  RETURN jsonb_build_object('previewId',p_preview_id,'operation',v_preview.operation,
    'pageNumber',v_page_number,'pageCount',v_preview.page_count,'pageSize',v_preview.page_size,
    'claimCount',v_preview.claim_count,'endpointCount',v_preview.endpoint_count,
    'splitterEffectCount',v_preview.splitter_effect_count,'impactDigest',encode(v_preview.impact_digest,'hex'),
    'pageDigest',encode(v_page_digest,'hex'),'pageReceipt',v_receipt,'items',v_items,
    'nextCursor',v_next_cursor,'hasMore',v_more);
END $$;

CREATE FUNCTION fiber.acknowledge_lifecycle_impact_page(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_preview_id uuid,
  p_page_number integer,p_page_digest text,p_page_receipt text,p_idempotency_key text,p_request_hash bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text; v_existing uuid; v_preview fiber.lifecycle_impact_preview;
  v_parts text[]; v_receipt_preview uuid; v_receipt_page integer; v_receipt_digest bytea;
  v_after_claim_id uuid; v_supplied_mac bytea; v_expected_mac bytea; v_ack_digest bytea;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_preview_id IS NULL OR p_page_number IS NULL OR p_page_number<1 OR
     p_page_digest IS NULL OR p_page_digest !~ '^[0-9a-f]{64}$' OR
     p_page_receipt IS NULL OR length(p_page_receipt)>256 OR
     p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 OR
     p_request_hash IS NULL OR octet_length(p_request_hash)<>32 THEN
    RAISE EXCEPTION 'lifecycle page acknowledgement is invalid' USING ERRCODE='22023';
  END IF;
  v_route:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/lifecycle-impacts/'||p_preview_id||
    '/pages/'||p_page_number||'/acknowledge';
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_idempotency_key,p_request_hash,200);
  IF v_existing IS NOT NULL THEN
    SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.preview_id=v_existing AND p.principal_id=p_principal_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN jsonb_build_object('previewId',v_preview.preview_id,'acknowledgedPage',p_page_number,
      'pageCount',v_preview.page_count,'complete',p_page_number=v_preview.page_count);
  END IF;
  SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
   WHERE p.tenant_id=p_tenant_id AND p.preview_id=p_preview_id AND p.principal_id=p_principal_id
   FOR UPDATE;
  IF NOT FOUND OR v_preview.expires_at<=pg_catalog.clock_timestamp() OR
     v_preview.status NOT IN ('ENUMERATING','COMPLETE') THEN
    RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002';
  END IF;
  v_parts:=pg_catalog.string_to_array(p_page_receipt,'.');
  IF cardinality(v_parts)<>6 OR v_parts[1]<>'r1' OR v_parts[2]<>p_preview_id::text OR
     v_parts[3]<>p_page_number::text OR v_parts[4]<>p_page_digest OR
     v_parts[6] !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'lifecycle page receipt is unavailable' USING ERRCODE='P0002';
  END IF;
  BEGIN
    v_receipt_preview:=v_parts[2]::uuid;
    v_receipt_page:=v_parts[3]::integer;
    v_receipt_digest:=decode(v_parts[4],'hex');
    v_after_claim_id:=NULLIF(v_parts[5],'start')::uuid;
    v_supplied_mac:=decode(v_parts[6],'hex');
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'lifecycle page receipt is unavailable' USING ERRCODE='P0002';
  END;
  IF v_receipt_preview<>p_preview_id OR v_receipt_page<>p_page_number OR
     NOT fiber._constant_time_bytea_equal(v_receipt_digest,decode(p_page_digest,'hex')) THEN
    RAISE EXCEPTION 'lifecycle page receipt is unavailable' USING ERRCODE='P0002';
  END IF;
  v_expected_mac:=fiber._lifecycle_page_receipt_mac(v_preview,p_page_number,v_receipt_digest,v_after_claim_id);
  IF NOT fiber._constant_time_bytea_equal(v_supplied_mac,v_expected_mac) THEN
    RAISE EXCEPTION 'lifecycle page receipt is unavailable' USING ERRCODE='P0002';
  END IF;
  IF p_page_number>v_preview.acknowledged_page+1 OR p_page_number>v_preview.page_count THEN
    RAISE EXCEPTION 'lifecycle page acknowledgement is out of sequence' USING ERRCODE='PT412';
  END IF;
  IF p_page_number<=v_preview.acknowledged_page THEN
    SELECT page_digest INTO v_ack_digest FROM fiber.lifecycle_impact_page_ack a
     WHERE a.tenant_id=p_tenant_id AND a.preview_id=p_preview_id AND a.page_number=p_page_number;
    IF NOT FOUND OR NOT fiber._constant_time_bytea_equal(v_ack_digest,v_receipt_digest) THEN
      RAISE EXCEPTION 'lifecycle page acknowledgement conflicts with prior review' USING ERRCODE='23505';
    END IF;
    UPDATE fiber.lifecycle_impact_preview SET replay_until=greatest(replay_until,
        pg_catalog.clock_timestamp()+interval '24 hours')
     WHERE tenant_id=p_tenant_id AND preview_id=p_preview_id RETURNING * INTO v_preview;
  ELSE
    INSERT INTO fiber.lifecycle_impact_page_ack(
      tenant_id,preview_id,page_number,page_digest,acknowledged_by)
    VALUES(p_tenant_id,p_preview_id,p_page_number,v_receipt_digest,p_principal_id);
    UPDATE fiber.lifecycle_impact_preview SET acknowledged_page=p_page_number,
        replay_until=greatest(replay_until,pg_catalog.clock_timestamp()+interval '24 hours'),
        status=CASE WHEN p_page_number=page_count THEN 'COMPLETE' ELSE 'ENUMERATING' END
     WHERE tenant_id=p_tenant_id AND preview_id=p_preview_id RETURNING * INTO v_preview;
  END IF;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,200,p_preview_id);
  RETURN jsonb_build_object('previewId',p_preview_id,'acknowledgedPage',v_preview.acknowledged_page,
    'pageCount',v_preview.page_count,'complete',p_page_number=v_preview.page_count);
END $$;

CREATE FUNCTION fiber.confirm_lifecycle_impact_preview(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_preview_id uuid,
  p_idempotency_key text,p_request_hash bytea
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text; v_reserved boolean; v_hash bytea; v_response_status integer; v_resource_id uuid;
  v_preview fiber.lifecycle_impact_preview; v_actual_digest bytea; v_token text; v_now timestamptz;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_preview_id IS NULL OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 OR
     p_request_hash IS NULL OR octet_length(p_request_hash)<>32 THEN
    RAISE EXCEPTION 'lifecycle confirmation is invalid' USING ERRCODE='22023';
  END IF;
  v_route:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/lifecycle-impacts/'||p_preview_id||'/confirm';
  v_reserved:=infra.reserve_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,p_request_hash,pg_catalog.clock_timestamp()+interval '24 hours');
  IF NOT v_reserved THEN
    SELECT request_hash,response_status,resource_ref INTO v_hash,v_response_status,v_resource_id
      FROM infra.read_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_idempotency_key);
    IF v_hash IS DISTINCT FROM p_request_hash OR v_resource_id IS DISTINCT FROM p_preview_id OR
       v_response_status IS NULL OR v_response_status NOT IN (201,412) THEN
      RAISE EXCEPTION 'idempotency conflict' USING ERRCODE='23505';
    END IF;
    SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.preview_id=p_preview_id AND p.principal_id=p_principal_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002'; END IF;
    IF v_response_status=412 THEN
      RETURN jsonb_build_object('previewId',p_preview_id,'status','STALE',
        'errorCode','SERVICE_IMPACT_CHANGED');
    END IF;
    RETURN jsonb_build_object('previewId',p_preview_id,'status','CONFIRMED',
      'impactDigest',encode(v_preview.impact_digest,'hex'),'confirmedAt',v_preview.confirmed_at,
      'tokenExpiresAt',v_preview.token_expires_at,'impactToken',fiber._lifecycle_token(v_preview));
  END IF;

  SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
   WHERE p.tenant_id=p_tenant_id AND p.preview_id=p_preview_id AND p.principal_id=p_principal_id
   FOR UPDATE;
  IF NOT FOUND OR v_preview.expires_at<=pg_catalog.clock_timestamp() THEN
    RAISE EXCEPTION 'lifecycle preview is unavailable' USING ERRCODE='P0002';
  END IF;
  IF v_preview.status='CONFIRMED' THEN
    RAISE EXCEPTION 'lifecycle preview already confirmed; replay with the original idempotency key'
      USING ERRCODE='23505';
  ELSIF v_preview.status='CONSUMED' THEN
    RAISE EXCEPTION 'lifecycle preview already consumed' USING ERRCODE='23505';
  ELSIF v_preview.status<>'COMPLETE' OR v_preview.acknowledged_page<>v_preview.page_count THEN
    RAISE EXCEPTION 'complete impact review is required before confirmation' USING ERRCODE='PT412';
  END IF;
  v_actual_digest:=fiber._lifecycle_impact_digest_live(p_tenant_id,v_preview.operation,
    COALESCE(v_preview.target_cable_id,v_preview.target_strand_id));
  IF NOT fiber._constant_time_bytea_equal(v_actual_digest,v_preview.impact_digest) THEN
    UPDATE fiber.lifecycle_impact_preview SET status='STALE',
        details_expires_at=pg_catalog.clock_timestamp(),
        replay_until=greatest(replay_until,pg_catalog.clock_timestamp()+interval '24 hours')
     WHERE tenant_id=p_tenant_id AND preview_id=p_preview_id;
    PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
      p_idempotency_key,412,p_preview_id);
    RETURN jsonb_build_object('previewId',p_preview_id,'status','STALE',
      'errorCode','SERVICE_IMPACT_CHANGED','replayed',false);
  END IF;
  v_now:=pg_catalog.clock_timestamp();
  UPDATE fiber.lifecycle_impact_preview SET status='CONFIRMED',confirmed_at=v_now,
      token_expires_at=v_now+interval '5 minutes',
      details_expires_at=v_now+interval '5 minutes',
      replay_until=greatest(replay_until,v_now+interval '24 hours')
   WHERE tenant_id=p_tenant_id AND preview_id=p_preview_id RETURNING * INTO v_preview;
  v_token:=fiber._lifecycle_token(v_preview);
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,
    p_idempotency_key,201,p_preview_id);
  RETURN jsonb_build_object('previewId',p_preview_id,'status',v_preview.status,
    'impactDigest',encode(v_preview.impact_digest,'hex'),'confirmedAt',v_preview.confirmed_at,
    'tokenExpiresAt',v_preview.token_expires_at,'impactToken',v_token);
END $$;

CREATE FUNCTION fiber._lock_and_verify_lifecycle_impact_token(
  p_tenant_id uuid,p_principal_id uuid,p_impact_token text,p_operation text,
  p_target_id uuid,p_expected_version bigint
) RETURNS fiber.lifecycle_impact_preview
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_parts text[]; v_preview fiber.lifecycle_impact_preview;
  v_supplied_mac bytea; v_expected_mac bytea; v_target_id uuid;
BEGIN
  IF p_impact_token IS NULL OR length(p_impact_token)>256 THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END IF;
  v_parts:=pg_catalog.string_to_array(p_impact_token,'.');
  IF cardinality(v_parts)<>3 OR v_parts[1]<>'v1' OR v_parts[3] !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END IF;
  BEGIN
    v_target_id:=v_parts[2]::uuid;
    v_supplied_mac:=decode(v_parts[3],'hex');
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END;
  SELECT * INTO v_preview FROM fiber.lifecycle_impact_preview p
   WHERE p.tenant_id=p_tenant_id AND p.preview_id=v_target_id AND p.principal_id=p_principal_id
   FOR UPDATE;
  IF NOT FOUND OR v_preview.status<>'CONFIRMED' OR
     v_preview.token_expires_at IS NULL OR v_preview.token_expires_at<=pg_catalog.clock_timestamp() OR
     v_preview.operation<>p_operation OR
     COALESCE(v_preview.target_cable_id,v_preview.target_strand_id)<>p_target_id OR
     v_preview.target_row_version<>p_expected_version THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END IF;
  v_expected_mac:=fiber._lifecycle_token_mac(v_preview);
  IF NOT fiber._constant_time_bytea_equal(v_supplied_mac,v_expected_mac) THEN
    RAISE EXCEPTION 'lifecycle impact is unavailable' USING ERRCODE='P0002';
  END IF;
  RETURN v_preview;
END $$;

CREATE FUNCTION fiber._lock_lifecycle_splitter_groups(
  p_tenant_id uuid,p_preview_id uuid,p_operation text,p_target_id uuid
) RETURNS uuid[] LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_groups_before uuid[]:=ARRAY[]::uuid[]; v_groups_after uuid[]:=ARRAY[]::uuid[];
BEGIN
  SELECT COALESCE(array_agg(DISTINCT group_id ORDER BY group_id),ARRAY[]::uuid[])
    INTO v_groups_before FROM (
      SELECT e.group_id FROM fiber.lifecycle_impact_splitter_effect e
       WHERE e.tenant_id=p_tenant_id AND e.preview_id=p_preview_id
      UNION
      SELECT a.group_id FROM fiber._lifecycle_affected_claim_ids(p_tenant_id,p_operation,p_target_id) impacted
       JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id
         AND ce.claim_id=impacted.claim_id AND ce.valid_to IS NULL
       JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
       JOIN fiber.splitter_port_assignment a ON a.tenant_id=pr.tenant_id
         AND a.physical_port_id=pr.physical_port_id AND a.valid_to IS NULL
    ) candidate_groups;
  PERFORM 1 FROM fiber.splitter_map_group g WHERE g.tenant_id=p_tenant_id
    AND g.id=ANY(v_groups_before) ORDER BY g.id FOR UPDATE;
  SELECT COALESCE(array_agg(DISTINCT group_id ORDER BY group_id),ARRAY[]::uuid[])
    INTO v_groups_after FROM (
      SELECT e.group_id FROM fiber.lifecycle_impact_splitter_effect e
       WHERE e.tenant_id=p_tenant_id AND e.preview_id=p_preview_id
      UNION
      SELECT a.group_id FROM fiber._lifecycle_affected_claim_ids(p_tenant_id,p_operation,p_target_id) impacted
       JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=p_tenant_id
         AND ce.claim_id=impacted.claim_id AND ce.valid_to IS NULL
       JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
       JOIN fiber.splitter_port_assignment a ON a.tenant_id=pr.tenant_id
         AND a.physical_port_id=pr.physical_port_id AND a.valid_to IS NULL
    ) candidate_groups;
  IF v_groups_before IS DISTINCT FROM v_groups_after THEN
    RAISE EXCEPTION 'splitter impact set changed during lifecycle preflight' USING ERRCODE='PT412';
  END IF;
  RETURN v_groups_before;
END $$;

CREATE FUNCTION fiber._lifecycle_audit_and_outbox(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_object_id uuid,p_version bigint,
  p_expected_target_version bigint,p_lifecycle_operation_id uuid,
  p_audit_event text,p_outbox_event text,p_changed_fields text[],p_payload jsonb,
  p_preview_id uuid,p_reviewed_digest bytea,p_actual_digest bytea,
  p_claim_count bigint,p_endpoint_count bigint,p_splitter_effect_count bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_event_id uuid:=extensions.gen_random_uuid(); v_operation_id uuid:=fiber._current_operation_id();
  v_audit jsonb; v_outbox jsonb;
BEGIN
  v_audit:=jsonb_build_object('actorRef',p_principal_id,'changedFields',to_jsonb(p_changed_fields),
    'eventType',p_audit_event,'objectRef',p_object_id,'requestId',p_request_id,'schemaVersion',1,
    'operationId',v_operation_id,'lifecycleOperationId',p_lifecycle_operation_id,
    'expectedTargetVersion',p_expected_target_version,'rowVersion',p_version,
    'impactPreviewId',p_preview_id,'reviewedImpactDigest',encode(p_reviewed_digest,'hex'),
    'actualImpactDigest',encode(p_actual_digest,'hex'),'impactClaimCount',p_claim_count,
    'impactEndpointCount',p_endpoint_count,'impactSplitterEffectCount',p_splitter_effect_count);
  PERFORM audit.append_event('TENANT',p_tenant_id,p_audit_event,1,p_principal_id::text,
    p_object_id::text,p_request_id,convert_to(v_audit::text,'UTF8'));
  v_outbox:=jsonb_build_object('eventId',v_event_id,'eventType',p_outbox_event,
    'tenantId',p_tenant_id,'aggregateId',p_object_id,'aggregateVersion',p_version,
    'operationId',v_operation_id,'requestId',p_request_id,'correlationId',p_request_id,
    'causationId',v_operation_id,'actorRef',p_principal_id,
    'payload',p_payload||jsonb_build_object('auditEventType',p_audit_event,
      'changedFields',to_jsonb(p_changed_fields),'rowVersion',p_version),'schemaVersion',1);
  PERFORM infra.enqueue_outbox_event(v_event_id,'D05',p_object_id,p_version,
    p_outbox_event,1,'TENANT',p_tenant_id,convert_to(v_outbox::text,'UTF8'));
END $$;

CREATE FUNCTION fiber._close_active_claims_for_lifecycle_preview(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_strand_ids uuid[],
  p_operation_id uuid,p_inventory_object_id uuid,p_operation text,p_target_id uuid,
  p_expected_impact_digest bytea
) RETURNS uuid[] LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_claim_ids_after uuid[];
  v_endpoint_ids uuid[]:=ARRAY[]::uuid[]; v_endpoint_ids_after uuid[];
  v_closed_at timestamptz; v_claim fiber.connection_claim;
  v_endpoint uuid; v_port_id uuid; v_endpoint_version bigint;
  v_actual_digest bytea;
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

  IF cardinality(v_endpoint_ids)>0 THEN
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
  END IF;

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
    RAISE EXCEPTION 'lifecycle affected claim set changed during preflight' USING ERRCODE='PT412';
  END IF;
  v_actual_digest:=fiber._lifecycle_impact_digest_live(p_tenant_id,p_operation,p_target_id);
  IF v_actual_digest IS DISTINCT FROM p_expected_impact_digest THEN
    RAISE EXCEPTION 'lifecycle impact changed after confirmation' USING ERRCODE='PT412';
  END IF;
  IF cardinality(v_claim_ids)=0 THEN RETURN v_claim_ids; END IF;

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

CREATE FUNCTION fiber.purge_expired_lifecycle_impact_previews(
  p_tenant_id uuid,p_batch_size integer
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_previous_tenant text; v_deleted_claims integer:=0; v_deleted_effects integer:=0;
  v_deleted_acks integer:=0; v_deleted_headers integer:=0;
BEGIN
  IF p_tenant_id IS NULL OR p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 10000 THEN
    RAISE EXCEPTION 'lifecycle preview cleanup request is invalid' USING ERRCODE='22023';
  END IF;
  v_previous_tenant:=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'');
  PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
  UPDATE fiber.lifecycle_impact_preview SET status='EXPIRED'
   WHERE tenant_id=p_tenant_id AND status IN ('ENUMERATING','COMPLETE')
     AND expires_at<=pg_catalog.clock_timestamp();
  WITH selected AS (
    SELECT e.ctid FROM fiber.lifecycle_impact_endpoint e
      JOIN fiber.lifecycle_impact_preview p ON p.tenant_id=e.tenant_id AND p.preview_id=e.preview_id
     WHERE e.tenant_id=p_tenant_id AND p.details_expires_at<=pg_catalog.clock_timestamp()
     ORDER BY e.preview_id,e.claim_id,e.endpoint_role LIMIT p_batch_size FOR UPDATE OF e SKIP LOCKED
  )
  DELETE FROM fiber.lifecycle_impact_endpoint e USING selected s WHERE e.ctid=s.ctid;
  WITH selected AS (
    SELECT c.ctid FROM fiber.lifecycle_impact_claim c
      JOIN fiber.lifecycle_impact_preview p ON p.tenant_id=c.tenant_id AND p.preview_id=c.preview_id
     WHERE c.tenant_id=p_tenant_id AND p.details_expires_at<=pg_catalog.clock_timestamp()
     ORDER BY c.preview_id,c.claim_id LIMIT p_batch_size FOR UPDATE OF c SKIP LOCKED
  )
  DELETE FROM fiber.lifecycle_impact_claim c USING selected s WHERE c.ctid=s.ctid;
  GET DIAGNOSTICS v_deleted_claims=ROW_COUNT;
  WITH selected AS (
    SELECT e.ctid FROM fiber.lifecycle_impact_splitter_effect e
      JOIN fiber.lifecycle_impact_preview p ON p.tenant_id=e.tenant_id AND p.preview_id=e.preview_id
     WHERE e.tenant_id=p_tenant_id AND p.details_expires_at<=pg_catalog.clock_timestamp()
     ORDER BY e.preview_id,e.source_claim_id,e.assignment_id
     LIMIT p_batch_size FOR UPDATE OF e SKIP LOCKED
  )
  DELETE FROM fiber.lifecycle_impact_splitter_effect e USING selected s WHERE e.ctid=s.ctid;
  GET DIAGNOSTICS v_deleted_effects=ROW_COUNT;
  WITH selected AS (
    SELECT a.ctid FROM fiber.lifecycle_impact_page_ack a
      JOIN fiber.lifecycle_impact_preview p ON p.tenant_id=a.tenant_id AND p.preview_id=a.preview_id
     WHERE a.tenant_id=p_tenant_id AND p.details_expires_at<=pg_catalog.clock_timestamp()
     ORDER BY a.preview_id,a.page_number LIMIT p_batch_size FOR UPDATE OF a SKIP LOCKED
  )
  DELETE FROM fiber.lifecycle_impact_page_ack a USING selected s WHERE a.ctid=s.ctid;
  GET DIAGNOSTICS v_deleted_acks=ROW_COUNT;
  WITH selected AS (
    SELECT p.ctid FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.replay_until<=pg_catalog.clock_timestamp()
       AND NOT EXISTS(SELECT 1 FROM fiber.lifecycle_impact_claim c
         WHERE c.tenant_id=p.tenant_id AND c.preview_id=p.preview_id)
       AND NOT EXISTS(SELECT 1 FROM fiber.lifecycle_impact_endpoint e
          WHERE e.tenant_id=p.tenant_id AND e.preview_id=p.preview_id)
       AND NOT EXISTS(SELECT 1 FROM fiber.lifecycle_impact_splitter_effect e
          WHERE e.tenant_id=p.tenant_id AND e.preview_id=p.preview_id)
        AND NOT EXISTS(SELECT 1 FROM fiber.lifecycle_impact_page_ack a
          WHERE a.tenant_id=p.tenant_id AND a.preview_id=p.preview_id)
     ORDER BY p.replay_until,p.preview_id LIMIT p_batch_size FOR UPDATE SKIP LOCKED
  )
  DELETE FROM fiber.lifecycle_impact_preview p USING selected s WHERE p.ctid=s.ctid;
  GET DIAGNOSTICS v_deleted_headers=ROW_COUNT;
  PERFORM pg_catalog.set_config('app.tenant_id',COALESCE(v_previous_tenant,''),true);
  RETURN jsonb_build_object('deletedClaimSnapshots',v_deleted_claims,
    'deletedSplitterEffects',v_deleted_effects,'deletedPageAcknowledgements',v_deleted_acks,
    'deletedPreviews',v_deleted_headers);
END $$;

-- Forward-only migration. Preview state is disposable; D05 business history is never purged.

REVOKE ALL ON FUNCTION fiber._canonical_impact_array(text[]),
  fiber._constant_time_bytea_equal(bytea,bytea),fiber._ensure_cable_lifecycle_guard(),
  fiber._lock_cable_lifecycle_guard(uuid,uuid,boolean),fiber._lock_claim_lifecycle_guards(uuid,uuid[]),
  fiber._lifecycle_affected_strands(uuid,text,uuid),fiber._lifecycle_affected_claim_ids(uuid,text,uuid),
  fiber._lifecycle_impact_digest_live(uuid,text,uuid),fiber._lifecycle_claim_context(uuid,uuid),
  fiber._lifecycle_token_mac(fiber.lifecycle_impact_preview),
  fiber._lifecycle_preview_id_from_token(text),
  fiber._lifecycle_cursor_mac(fiber.lifecycle_impact_preview,integer,uuid),
  fiber._lifecycle_page_receipt_mac(fiber.lifecycle_impact_preview,integer,bytea,uuid),
  fiber._lifecycle_page_digest(fiber.lifecycle_impact_preview,integer,uuid[],uuid),
  fiber._lifecycle_token(fiber.lifecycle_impact_preview),
  fiber._lifecycle_preview_summary(fiber.lifecycle_impact_preview),
  fiber._close_active_claims_for_lifecycle_preview(uuid,uuid,text,uuid[],uuid,uuid,text,uuid,bytea),
  fiber._lock_and_verify_lifecycle_impact_token(uuid,uuid,text,text,uuid,bigint),
  fiber._lock_lifecycle_splitter_groups(uuid,uuid,text,uuid),
  fiber._lifecycle_audit_and_outbox(uuid,uuid,text,uuid,bigint,bigint,uuid,text,text,text[],jsonb,uuid,bytea,bytea,bigint,bigint,bigint)
  FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login;
GRANT EXECUTE ON FUNCTION fiber._canonical_impact_array(text[]),
  fiber._constant_time_bytea_equal(bytea,bytea),fiber._ensure_cable_lifecycle_guard(),
  fiber._lock_cable_lifecycle_guard(uuid,uuid,boolean),fiber._lock_claim_lifecycle_guards(uuid,uuid[]),
  fiber._lifecycle_affected_strands(uuid,text,uuid),fiber._lifecycle_affected_claim_ids(uuid,text,uuid),
  fiber._lifecycle_impact_digest_live(uuid,text,uuid),fiber._lifecycle_claim_context(uuid,uuid),
  fiber._lifecycle_token_mac(fiber.lifecycle_impact_preview),
  fiber._lifecycle_preview_id_from_token(text),
  fiber._lifecycle_cursor_mac(fiber.lifecycle_impact_preview,integer,uuid),
  fiber._lifecycle_page_receipt_mac(fiber.lifecycle_impact_preview,integer,bytea,uuid),
  fiber._lifecycle_page_digest(fiber.lifecycle_impact_preview,integer,uuid[],uuid),
  fiber._lifecycle_token(fiber.lifecycle_impact_preview),
  fiber._lifecycle_preview_summary(fiber.lifecycle_impact_preview),
  fiber._close_active_claims_for_lifecycle_preview(uuid,uuid,text,uuid[],uuid,uuid,text,uuid,bytea),
  fiber._lock_and_verify_lifecycle_impact_token(uuid,uuid,text,text,uuid,bigint),
  fiber._lock_lifecycle_splitter_groups(uuid,uuid,text,uuid),
  fiber._lifecycle_audit_and_outbox(uuid,uuid,text,uuid,bigint,bigint,uuid,text,text,text[],jsonb,uuid,bytea,bytea,bigint,bigint,bigint)
  TO fm_d05_command_owner;

REVOKE ALL ON FUNCTION fiber.start_lifecycle_impact_preview(uuid,uuid,text,text,bytea,text,uuid,bigint),
  fiber.get_lifecycle_impact_page(uuid,uuid,uuid,text),
  fiber.acknowledge_lifecycle_impact_page(uuid,uuid,text,uuid,integer,text,text,text,bytea),
  fiber.confirm_lifecycle_impact_preview(uuid,uuid,text,uuid,text,bytea),
  fiber.purge_expired_lifecycle_impact_previews(uuid,integer),
  fiber.create_cable_inventory(uuid,uuid,text,uuid,bigint,text,bytea,jsonb),
  fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[])
  FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login;
REVOKE ALL ON FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text),
  fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text),
  fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text)
  FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login;
GRANT EXECUTE ON FUNCTION fiber.start_lifecycle_impact_preview(uuid,uuid,text,text,bytea,text,uuid,bigint),
  fiber.get_lifecycle_impact_page(uuid,uuid,uuid,text),
  fiber.acknowledge_lifecycle_impact_page(uuid,uuid,text,uuid,integer,text,text,text,bytea),
  fiber.confirm_lifecycle_impact_preview(uuid,uuid,text,uuid,text,bytea),
  fiber.create_cable_inventory(uuid,uuid,text,uuid,bigint,text,bytea,jsonb),
  fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[])
  TO fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.purge_expired_lifecycle_impact_previews(uuid,integer)
  TO fm_worker_login;

-- Forward-only migration: cleanup purges only expired technical previews; claims and history are retained.

CREATE FUNCTION fiber.retire_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_reason text,p_impact_token text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/retire';
  v_existing uuid; v_row fiber.cable; v_preview fiber.lifecycle_impact_preview;
  v_response jsonb; v_strand_ids uuid[]:=ARRAY[]::uuid[];
  v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_operation_id uuid:=extensions.gen_random_uuid();
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_hash IS NULL OR octet_length(p_hash)<>32 OR p_expected_version IS NULL OR
     p_expected_version<1 OR p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'cable retirement request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,200);
  IF v_existing IS NOT NULL THEN
    SELECT response_snapshot INTO v_response FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.preview_id=fiber._lifecycle_preview_id_from_token(p_impact_token)
       AND p.principal_id=p_principal_id AND p.operation='RETIRE_CABLE';
    IF v_response IS NULL THEN RAISE EXCEPTION 'idempotent lifecycle result is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN v_response;
  END IF;
  v_preview:=fiber._lock_and_verify_lifecycle_impact_token(p_tenant_id,p_principal_id,
    p_impact_token,'RETIRE_CABLE',p_cable_id,p_expected_version);
  PERFORM fiber._lock_cable_lifecycle_guard(p_tenant_id,p_cable_id,true);
  SELECT c.* INTO v_row FROM fiber.cable c
   WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'cable is unavailable' USING ERRCODE='P0002'; END IF;
  IF v_row.row_version<>p_expected_version OR v_row.status='RETIRED' THEN
    RAISE EXCEPTION 'cable version or lifecycle changed' USING ERRCODE='PT412';
  END IF;
  PERFORM fiber._lock_lifecycle_splitter_groups(
    p_tenant_id,v_preview.preview_id,v_preview.operation,p_cable_id);
  SELECT COALESCE(array_agg(s.id ORDER BY s.id),ARRAY[]::uuid[]) INTO v_strand_ids
    FROM fiber.strand s WHERE s.tenant_id=p_tenant_id AND s.cable_id=p_cable_id;
  v_claim_ids:=fiber._close_active_claims_for_lifecycle_preview(p_tenant_id,p_principal_id,
    p_request_id,v_strand_ids,v_operation_id,p_cable_id,v_preview.operation,p_cable_id,
    v_preview.impact_digest);
  UPDATE fiber.cable SET status='RETIRED',retired_at=pg_catalog.clock_timestamp(),
      retirement_reason=btrim(p_reason),row_version=row_version+1,
      updated_by_ref=p_principal_id,updated_at=pg_catalog.clock_timestamp()
   WHERE tenant_id=p_tenant_id AND id=p_cable_id RETURNING * INTO v_row;
  PERFORM fiber._lifecycle_audit_and_outbox(p_tenant_id,p_principal_id,p_request_id,v_row.id,
    v_row.row_version,p_expected_version,v_operation_id,'fiber.cable.retired','plant.changed.v1',
    ARRAY['status','retiredAt','retirementReason','claims'],
    jsonb_build_object('cableId',v_row.id,'status',v_row.status,'reason',v_row.retirement_reason,
      'closedClaimIds',to_jsonb(v_claim_ids),'operationId',v_operation_id),
    v_preview.preview_id,v_preview.impact_digest,v_preview.impact_digest,
    v_preview.claim_count,v_preview.endpoint_count,v_preview.splitter_effect_count);
  v_response:=fiber._cable_json(p_tenant_id,v_row.id)||jsonb_build_object(
    'closedClaimIds',to_jsonb(v_claim_ids),'replayed',false);
  UPDATE fiber.lifecycle_impact_preview SET status='CONSUMED',consumed_at=pg_catalog.clock_timestamp(),
      details_expires_at=pg_catalog.clock_timestamp(),replay_until=greatest(replay_until,
        pg_catalog.clock_timestamp()+interval '24 hours'),response_snapshot=v_response
   WHERE tenant_id=p_tenant_id AND preview_id=v_preview.preview_id;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,200,v_row.id);
  RETURN v_response;
END $$;

CREATE FUNCTION fiber.replace_strand(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_strand_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_tube_id uuid,p_strand_number text,p_color text,p_fiber_type text,
  p_provenance jsonb,p_reason text,p_impact_token text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/strands/'||p_strand_id||'/replace';
  v_existing uuid; v_preview fiber.lifecycle_impact_preview; v_old fiber.strand; v_new fiber.strand;
  v_cable fiber.cable; v_tube fiber.tube; v_operation uuid:=extensions.gen_random_uuid();
  v_claim_ids uuid[]:=ARRAY[]::uuid[]; v_response jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_hash IS NULL OR octet_length(p_hash)<>32 OR p_expected_version IS NULL OR p_expected_version<1 OR
     p_tube_id IS NULL OR p_strand_number IS NULL OR length(btrim(p_strand_number)) NOT BETWEEN 1 AND 64 OR
     lower(btrim(p_strand_number)) !~ '^[a-z0-9][a-z0-9._-]{0,63}$' OR
     (p_color IS NOT NULL AND length(btrim(p_color))>32) OR
     p_fiber_type NOT IN ('SINGLE_MODE','MULTI_MODE','UNKNOWN') OR
     jsonb_typeof(COALESCE(p_provenance,'{}'::jsonb))<>'object' OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'strand replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_existing IS NOT NULL THEN
    SELECT response_snapshot INTO v_response FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.preview_id=fiber._lifecycle_preview_id_from_token(p_impact_token)
       AND p.principal_id=p_principal_id AND p.operation='REPLACE_STRAND';
    IF v_response IS NULL THEN RAISE EXCEPTION 'idempotent lifecycle result is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN v_response;
  END IF;
  v_preview:=fiber._lock_and_verify_lifecycle_impact_token(p_tenant_id,p_principal_id,
    p_impact_token,'REPLACE_STRAND',p_strand_id,p_expected_version);
  PERFORM fiber._lock_cable_lifecycle_guard(p_tenant_id,v_preview.parent_cable_id,true);
  SELECT c.* INTO v_cable FROM fiber.cable c
   WHERE c.tenant_id=p_tenant_id AND c.id=v_preview.parent_cable_id FOR UPDATE;
  IF NOT FOUND OR v_cable.row_version<>v_preview.parent_cable_row_version OR v_cable.status='RETIRED' THEN
    RAISE EXCEPTION 'parent cable changed during strand replacement' USING ERRCODE='PT412';
  END IF;
  SELECT t.* INTO v_tube FROM fiber.tube t
   WHERE t.tenant_id=p_tenant_id AND t.id=p_tube_id AND t.cable_id=v_cable.id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'replacement tube is unavailable' USING ERRCODE='23503'; END IF;
  SELECT s.* INTO v_old FROM fiber.strand s
   WHERE s.tenant_id=p_tenant_id AND s.id=p_strand_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'strand is unavailable' USING ERRCODE='P0002'; END IF;
  IF v_old.row_version<>p_expected_version OR v_old.cable_id<>v_cable.id OR v_old.status<>'ACTIVE' OR
     EXISTS(SELECT 1 FROM fiber.strand_replacement r
       WHERE r.tenant_id=p_tenant_id AND r.predecessor_strand_id=p_strand_id) THEN
    RAISE EXCEPTION 'strand version or lifecycle changed' USING ERRCODE='PT412';
  END IF;
  PERFORM fiber._lock_lifecycle_splitter_groups(
    p_tenant_id,v_preview.preview_id,v_preview.operation,p_strand_id);
  v_claim_ids:=fiber._close_active_claims_for_lifecycle_preview(p_tenant_id,p_principal_id,
    p_request_id,ARRAY[p_strand_id],v_operation,p_strand_id,v_preview.operation,p_strand_id,
    v_preview.impact_digest);
  INSERT INTO fiber.strand(tenant_id,cable_id,tube_id,strand_number,strand_number_key,color,fiber_type,provenance)
  VALUES(p_tenant_id,v_old.cable_id,p_tube_id,btrim(p_strand_number),lower(btrim(p_strand_number)),
    NULLIF(btrim(p_color),''),p_fiber_type,COALESCE(p_provenance,'{}'::jsonb)) RETURNING * INTO v_new;
  UPDATE fiber.strand SET status='RETIRED',row_version=row_version+1
   WHERE tenant_id=p_tenant_id AND id=p_strand_id RETURNING * INTO v_old;
  INSERT INTO fiber.strand_replacement(tenant_id,predecessor_strand_id,successor_strand_id,
    reason,operation_id,actor_ref)
  VALUES(p_tenant_id,p_strand_id,v_new.id,btrim(p_reason),v_operation,p_principal_id);
  UPDATE fiber.cable SET row_version=row_version+1,updated_by_ref=p_principal_id,
    updated_at=pg_catalog.clock_timestamp() WHERE tenant_id=p_tenant_id AND id=v_old.cable_id
    RETURNING * INTO v_cable;
  PERFORM fiber._lifecycle_audit_and_outbox(p_tenant_id,p_principal_id,p_request_id,v_old.id,
    v_old.row_version,p_expected_version,v_operation,'fiber.strand.replaced','plant.changed.v1',
    ARRAY['status','successorStrandId','claims'],
    jsonb_build_object('strandId',p_strand_id,'successorStrandId',v_new.id,
      'closedClaimIds',to_jsonb(v_claim_ids),'operationId',v_operation),
    v_preview.preview_id,v_preview.impact_digest,v_preview.impact_digest,
    v_preview.claim_count,v_preview.endpoint_count,v_preview.splitter_effect_count);
  v_response:=jsonb_build_object('strand',fiber.get_strand(p_tenant_id,p_principal_id,v_new.id),
    'predecessorStrandId',p_strand_id,'operationId',v_operation,
    'closedClaimIds',to_jsonb(v_claim_ids),'replayed',false);
  UPDATE fiber.lifecycle_impact_preview SET status='CONSUMED',consumed_at=pg_catalog.clock_timestamp(),
      details_expires_at=pg_catalog.clock_timestamp(),replay_until=greatest(replay_until,
        pg_catalog.clock_timestamp()+interval '24 hours'),response_snapshot=v_response
   WHERE tenant_id=p_tenant_id AND preview_id=v_preview.preview_id;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,v_new.id);
  RETURN v_response;
END $$;

CREATE FUNCTION fiber.replace_cable(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_successor jsonb,p_reason text,p_impact_token text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/replace';
  v_existing uuid; v_preview fiber.lifecycle_impact_preview; v_old fiber.cable; v_new fiber.cable;
  v_new_id uuid; v_operation uuid:=extensions.gen_random_uuid(); v_code text; v_name text; v_type text;
  v_route_json jsonb; v_place_id uuid; v_support_id uuid; v_specs jsonb; v_provenance jsonb;
  v_inventory jsonb; v_strand_ids uuid[]:=ARRAY[]::uuid[]; v_claim_ids uuid[]:=ARRAY[]::uuid[];
  v_response jsonb;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.lifecycle');
  IF p_hash IS NULL OR octet_length(p_hash)<>32 OR p_expected_version IS NULL OR p_expected_version<1 OR
     p_successor IS NULL OR jsonb_typeof(p_successor)<>'object' OR EXISTS(
       SELECT 1 FROM jsonb_object_keys(p_successor) k WHERE k NOT IN
         ('cableCode','name','cableType','route','placeId','supportAssetId','specifications','provenance','inventory')) OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'cable replacement request is invalid' USING ERRCODE='22023';
  END IF;
  v_existing:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_existing IS NOT NULL THEN
    SELECT response_snapshot INTO v_response FROM fiber.lifecycle_impact_preview p
     WHERE p.tenant_id=p_tenant_id AND p.preview_id=fiber._lifecycle_preview_id_from_token(p_impact_token)
       AND p.principal_id=p_principal_id AND p.operation='REPLACE_CABLE';
    IF v_response IS NULL THEN RAISE EXCEPTION 'idempotent lifecycle result is unavailable' USING ERRCODE='P0002'; END IF;
    RETURN v_response;
  END IF;
  v_preview:=fiber._lock_and_verify_lifecycle_impact_token(p_tenant_id,p_principal_id,
    p_impact_token,'REPLACE_CABLE',p_cable_id,p_expected_version);
  PERFORM fiber._lock_cable_lifecycle_guard(p_tenant_id,p_cable_id,true);
  SELECT c.* INTO v_old FROM fiber.cable c
   WHERE c.tenant_id=p_tenant_id AND c.id=p_cable_id FOR UPDATE;
  IF NOT FOUND OR v_old.row_version<>p_expected_version OR v_old.status='RETIRED' THEN
    RAISE EXCEPTION 'cable version or lifecycle changed' USING ERRCODE='PT412';
  END IF;
  IF EXISTS(SELECT 1 FROM fiber.cable_replacement r
       WHERE r.tenant_id=p_tenant_id AND r.predecessor_cable_id=p_cable_id) THEN
    RAISE EXCEPTION 'cable already has a successor' USING ERRCODE='23514';
  END IF;
  PERFORM fiber._lock_lifecycle_splitter_groups(
    p_tenant_id,v_preview.preview_id,v_preview.operation,p_cable_id);
  SELECT COALESCE(array_agg(s.id ORDER BY s.id),ARRAY[]::uuid[]) INTO v_strand_ids
    FROM fiber.strand s WHERE s.tenant_id=p_tenant_id AND s.cable_id=p_cable_id;
  v_claim_ids:=fiber._close_active_claims_for_lifecycle_preview(p_tenant_id,p_principal_id,
    p_request_id,v_strand_ids,v_operation,p_cable_id,v_preview.operation,p_cable_id,
    v_preview.impact_digest);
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
    reason,operation_id,actor_ref)
  VALUES(p_tenant_id,p_cable_id,v_new_id,btrim(p_reason),v_operation,p_principal_id);
  v_old:=fiber._retire_replaced_cable(p_tenant_id,p_principal_id,p_cable_id,btrim(p_reason),v_operation,p_request_id);
  PERFORM fiber._lifecycle_audit_and_outbox(p_tenant_id,p_principal_id,p_request_id,p_cable_id,
    v_old.row_version,p_expected_version,v_operation,'fiber.cable.replaced','plant.changed.v1',
    ARRAY['status','successorCableId','claims'],
    jsonb_build_object('cableId',p_cable_id,'successorCableId',v_new_id,
      'closedClaimIds',to_jsonb(v_claim_ids),'operationId',v_operation),
    v_preview.preview_id,v_preview.impact_digest,v_preview.impact_digest,
    v_preview.claim_count,v_preview.endpoint_count,v_preview.splitter_effect_count);
  v_response:=jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_new_id),
    'predecessorCableId',p_cable_id,'operationId',v_operation,
    'closedClaimIds',to_jsonb(v_claim_ids),
    'inventory',COALESCE(v_inventory->'tubes','[]'::jsonb),'replayed',false);
  UPDATE fiber.lifecycle_impact_preview SET status='CONSUMED',consumed_at=pg_catalog.clock_timestamp(),
      details_expires_at=pg_catalog.clock_timestamp(),replay_until=greatest(replay_until,
        pg_catalog.clock_timestamp()+interval '24 hours'),response_snapshot=v_response
   WHERE tenant_id=p_tenant_id AND preview_id=v_preview.preview_id;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,v_route,p_key,201,v_new_id);
  RETURN v_response;
END $$;

CREATE OR REPLACE FUNCTION fiber.create_cable_inventory(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_cable_id uuid,p_expected_version bigint,
  p_key text,p_hash bytea,p_inventory jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_cable fiber.cable; v_inserted jsonb;
  v_route text:='POST:/api/v1/tenants/'||p_tenant_id||'/fiber/cables/'||p_cable_id||'/inventory';
  v_replay uuid;
BEGIN
  PERFORM fiber._assert_authorized(p_tenant_id,p_principal_id,'fiber.cable.create');
  v_replay:=fiber._reserve_command(p_tenant_id,p_principal_id,v_route,p_key,p_hash,201);
  IF v_replay IS NOT NULL THEN
    RETURN jsonb_build_object('cable',fiber._cable_json(p_tenant_id,v_replay),'replayed',true);
  END IF;
  -- L1 lifecycle guard precedes the cable root so destructive lifecycle cannot race new ends.
  PERFORM fiber._lock_cable_lifecycle_guard(p_tenant_id,p_cable_id,false);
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
END $$;

CREATE OR REPLACE FUNCTION fiber.create_connection(
  p_tenant_id uuid,p_principal_id uuid,p_request_id text,p_idempotency_key text,p_request_hash bytea,
  p_claim_kind text,p_end_a_kind text,p_end_a_id uuid,p_end_a_version bigint,
  p_end_b_kind text,p_end_b_id uuid,p_end_b_version bigint,p_metadata jsonb,
  p_trace_id uuid,p_trace_digest text,p_trace_anchor_ids uuid[]
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_claim_id uuid; v_a uuid; v_b uuid; v_existing uuid; v_start timestamptz;
  v_status integer:=201; v_permission text; v_result jsonb; v_assembly_id uuid;
  v_port jsonb; v_port_b jsonb; v_strand_version bigint; v_endpoint uuid;
  v_strand_end_ids uuid[]:=ARRAY[]::uuid[];
BEGIN
  v_permission:=CASE p_claim_kind WHEN 'SPLICE' THEN 'fiber.splice'
    WHEN 'PATCH' THEN 'fiber.patch' WHEN 'TERMINATION' THEN 'fiber.connect' ELSE NULL END;
  IF v_permission IS NULL OR p_end_a_kind IS NULL OR p_end_b_kind IS NULL OR
     p_metadata IS NULL OR jsonb_typeof(p_metadata)<>'object' OR
     octet_length(p_metadata::text)>8192 OR p_request_hash IS NULL OR octet_length(p_request_hash)<>32 OR
     p_end_a_kind NOT IN ('STRAND_END','D04_PORT') OR p_end_b_kind NOT IN ('STRAND_END','D04_PORT') THEN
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
  IF p_end_a_kind='STRAND_END' THEN v_strand_end_ids:=array_append(v_strand_end_ids,p_end_a_id); END IF;
  IF p_end_b_kind='STRAND_END' THEN v_strand_end_ids:=array_append(v_strand_end_ids,p_end_b_id); END IF;
  -- L1 shared guards for every parent cable precede D04 target locks and D05 endpoint locks.
  IF cardinality(v_strand_end_ids)>0 THEN
    PERFORM fiber._lock_claim_lifecycle_guards(p_tenant_id,v_strand_end_ids);
    IF p_end_a_kind='STRAND_END' THEN
      SELECT s.row_version INTO v_strand_version
        FROM fiber.strand_end se JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
       WHERE se.tenant_id=p_tenant_id AND se.id=p_end_a_id AND s.status='ACTIVE';
      IF NOT FOUND THEN RAISE EXCEPTION 'strand end is unavailable' USING ERRCODE='23503'; END IF;
      IF p_trace_id IS NOT NULL AND p_end_a_version IS NOT NULL AND
         v_a IS NULL AND v_strand_version<>p_end_a_version THEN
        RAISE EXCEPTION 'unobserved strand endpoint version is stale' USING ERRCODE='PT412';
      END IF;
    END IF;
    IF p_end_b_kind='STRAND_END' THEN
      SELECT s.row_version INTO v_strand_version
        FROM fiber.strand_end se JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
       WHERE se.tenant_id=p_tenant_id AND se.id=p_end_b_id AND s.status='ACTIVE';
      IF NOT FOUND THEN RAISE EXCEPTION 'strand end is unavailable' USING ERRCODE='23503'; END IF;
      IF p_trace_id IS NOT NULL AND p_end_b_version IS NOT NULL AND
         v_b IS NULL AND v_strand_version<>p_end_b_version THEN
        RAISE EXCEPTION 'unobserved strand endpoint version is stale' USING ERRCODE='PT412';
      END IF;
    END IF;
  END IF;
  -- L2: lock and revalidate D04 targets before endpoint/shard/claim locks.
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
  ELSE
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_end_a_id);
    v_a:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,p_end_a_id,
      (v_port->>'rowVersion')::bigint,p_request_id);
  END IF;
  IF p_end_b_kind='STRAND_END' THEN
    v_b:=fiber._connection_endpoint_for_strand(p_tenant_id,p_end_b_id);
  ELSE
    v_port:=physical.get_port(p_tenant_id,p_principal_id,p_end_b_id);
    v_b:=fiber._connection_endpoint_for_port(p_tenant_id,p_principal_id,p_end_b_id,
      (v_port->>'rowVersion')::bigint,p_request_id);
  END IF;
  IF v_a=v_b OR (p_claim_kind='TERMINATION' AND NOT
       ((p_end_a_kind='STRAND_END' AND p_end_b_kind='D04_PORT') OR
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
       WHERE se.tenant_id=p_tenant_id AND se.id=p_end_a_id AND s.status='ACTIVE';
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
       WHERE se.tenant_id=p_tenant_id AND se.id=p_end_b_id AND s.status='ACTIVE';
      IF v_strand_version IS DISTINCT FROM p_end_b_version THEN
        RAISE EXCEPTION 'unobserved strand endpoint version is stale' USING ERRCODE='PT412';
      END IF;
    END IF;
  ELSE
    PERFORM 1 FROM fiber.connection_endpoint e WHERE e.tenant_id=p_tenant_id AND e.id=ANY(ARRAY[v_a,v_b])
      ORDER BY e.id FOR UPDATE;
    INSERT INTO fiber.topology_revision_shard(tenant_id,shard_id,revision)
      SELECT p_tenant_id,shard_id,0 FROM (
        SELECT DISTINCT fiber.endpoint_revision_shard(id) AS shard_id
          FROM unnest(ARRAY[v_a,v_b]) x(id)
      ) affected ON CONFLICT (tenant_id,shard_id) DO NOTHING;
    PERFORM 1 FROM fiber.topology_revision_shard r WHERE r.tenant_id=p_tenant_id
      AND r.shard_id IN (SELECT DISTINCT fiber.endpoint_revision_shard(id)
        FROM unnest(ARRAY[v_a,v_b]) x(id)) ORDER BY r.shard_id FOR UPDATE;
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
      IF NOT EXISTS(SELECT 1 FROM fiber.splice_assembly a WHERE a.tenant_id=p_tenant_id
        AND a.id=v_assembly_id AND a.status='ACTIVE') THEN
        RAISE EXCEPTION 'splice assembly is unavailable' USING ERRCODE='23503';
      END IF;
    ELSE
      INSERT INTO fiber.splice_assembly(tenant_id,assembly_code,assembly_code_key,created_by_ref)
        VALUES(p_tenant_id,'splice-'||v_claim_id::text,'splice-'||replace(v_claim_id::text,'-',''),p_principal_id)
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
    INSERT INTO fiber.patch(tenant_id,claim_id,endpoint_a_id,endpoint_b_id,patch_identifier,provenance)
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
      (SELECT physical_port_id FROM fiber.endpoint_port_ref WHERE tenant_id=p_tenant_id AND endpoint_id=v_endpoint),
      v_endpoint,(SELECT row_version FROM fiber.connection_endpoint
        WHERE tenant_id=p_tenant_id AND id=v_endpoint),v_claim_id,'ACTIVE');
  END LOOP;
  PERFORM infra.complete_idempotency('TENANT',p_tenant_id,p_principal_id,
    'POST:/fiber/connections',p_idempotency_key,v_status,v_claim_id);
  RETURN jsonb_build_object('claimId',v_claim_id,'claimKind',p_claim_kind,'status','ACTIVE',
    'version',1,'validFrom',v_start,'metadata',p_metadata,'assemblyId',v_assembly_id,'replayed',false);
END $$;

REVOKE ALL ON FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text,text),
  fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text,text),
  fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text,text)
  FROM PUBLIC,fm_api_login,fm_d05_runtime,fm_worker_login;
GRANT EXECUTE ON FUNCTION fiber.retire_cable(uuid,uuid,text,uuid,bigint,text,bytea,text,text),
  fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text,text),
  fiber.replace_cable(uuid,uuid,text,uuid,bigint,text,bytea,jsonb,text,text)
  TO fm_d05_runtime;
RESET ROLE;

-- Forward-only migration. Cleanup removes only expired technical previews.
