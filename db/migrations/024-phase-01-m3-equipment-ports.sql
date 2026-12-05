-- Up Migration
-- M3 D04 equipment, port, installation, replacement, and reserved D05 contracts.
GRANT CREATE ON SCHEMA physical TO fm_d04_command_owner;

ALTER TABLE physical.equipment_installation
  ADD COLUMN reason text CHECK (reason IS NULL OR length(reason) <= 1000);

CREATE FUNCTION physical._equipment_json(p physical.equipment)
RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object(
    'equipmentId', (p).id,
    'tenantId', (p).tenant_id,
    'equipmentTypeKey', (p).equipment_type_key,
    'equipmentTypeVersion', (p).equipment_type_version,
    'displayName', (p).display_name,
    'manufacturer', (p).manufacturer,
    'model', (p).model,
    'serialNumber', (p).serial_number,
    'assetTag', (p).asset_tag,
    'parentEquipmentId', (p).parent_equipment_id,
    'specifications', (p).specifications,
    'specificationSchemaVersion', (p).specification_schema_version,
    'lifecycle', (p).lifecycle,
    'connectivityState', (p).connectivity_state,
    'currentInstallation', (
      SELECT jsonb_build_object(
        'installationId', i.installation_id,
        'locationId', i.location_id,
        'siteId', l.site_id,
        'installedAt', i.installed_at,
        'reason', i.reason,
        'installedBy', i.installed_by_ref,
        'rowVersion', i.row_version
      )
        FROM physical.equipment_installation i
        JOIN physical.location l ON l.tenant_id = i.tenant_id AND l.id = i.location_id
       WHERE i.tenant_id = (p).tenant_id AND i.equipment_id = (p).id AND i.removed_at IS NULL
       LIMIT 1
    ),
    'rowVersion', (p).row_version,
    'createdAt', (p).created_at,
    'updatedAt', (p).updated_at
  ))
$$;
ALTER FUNCTION physical._equipment_json(physical.equipment) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical._port_json(p physical.physical_port)
RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object(
    'portId', (p).id,
    'tenantId', (p).tenant_id,
    'equipmentId', (p).equipment_id,
    'portKey', (p).port_key,
    'label', (p).label,
    'portType', (p).port_type,
    'connector', (p).connector,
    'direction', (p).direction,
    'fiberMode', (p).fiber_mode,
    'wavelengthNm', (p).wavelength_nm,
    'reachM', (p).reach_m,
    'opticalProvenance', (p).optical_provenance,
    'lifecycle', (p).lifecycle,
    'connectivityState', (p).connectivity_state,
    'rowVersion', (p).row_version,
    'createdAt', (p).created_at,
    'updatedAt', (p).updated_at
  ))
$$;
ALTER FUNCTION physical._port_json(physical.physical_port) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical._assert_specifications(p_specifications jsonb)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  IF p_specifications IS NULL OR jsonb_typeof(p_specifications) <> 'object' OR
     octet_length(p_specifications::text) > 32768 OR EXISTS (
       SELECT 1 FROM jsonb_object_keys(p_specifications) AS keys(key)
        WHERE key NOT IN ('dimensionsMm', 'weightKg', 'powerInput', 'rackUnits', 'notes', 'attributes')
     ) THEN
    RAISE EXCEPTION 'equipment specifications are invalid' USING ERRCODE = '22023';
  END IF;
  IF p_specifications ? 'attributes' AND (
    jsonb_typeof(p_specifications->'attributes') <> 'object' OR EXISTS (
      SELECT 1 FROM jsonb_each(p_specifications->'attributes') AS a
       WHERE jsonb_typeof(a.value) NOT IN ('string', 'number', 'boolean')
    )
  ) THEN
    RAISE EXCEPTION 'equipment specification attributes must be scalar values' USING ERRCODE = '22023';
  END IF;
END
$$;
ALTER FUNCTION physical._assert_specifications(jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_equipment_types(p_tenant_id uuid, p_principal_id uuid)
RETURNS SETOF jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.read');
  RETURN QUERY
  SELECT jsonb_build_object(
    'typeKey', v.type_key,
    'typeVersion', v.type_version,
    'displayName', v.display_name,
    'category', v.category,
    'capabilities', v.capabilities,
    'catalogVersion', v.catalog_version,
    'assignable', c.assignable
  )
    FROM physical.equipment_type_current c
    JOIN physical.equipment_type_version v
      ON v.type_key = c.type_key AND v.type_version = c.type_version
   WHERE c.assignable
   ORDER BY v.type_key, v.type_version;
END
$$;
ALTER FUNCTION physical.list_equipment_types(uuid, uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_equipment(
  p_tenant_id uuid,
  p_principal_id uuid,
  p_query text,
  p_lifecycle text,
  p_type_key text,
  p_site_id uuid,
  p_location_id uuid,
  p_limit integer,
  p_after uuid
) RETURNS TABLE(resource jsonb, last_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.read');
  IF p_limit < 1 OR p_limit > 100 THEN
    RAISE EXCEPTION 'invalid page limit' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT physical._equipment_json(e), e.id
    FROM physical.equipment e
   WHERE e.tenant_id = p_tenant_id
     AND (p_query IS NULL OR e.display_name ILIKE '%' || p_query || '%'
          OR e.asset_tag ILIKE '%' || p_query || '%' OR e.serial_number ILIKE '%' || p_query || '%')
     AND (p_lifecycle IS NULL OR e.lifecycle = p_lifecycle)
     AND (p_type_key IS NULL OR e.equipment_type_key = p_type_key)
     AND (p_after IS NULL OR e.id > p_after)
     AND (p_location_id IS NULL OR EXISTS (
       SELECT 1 FROM physical.equipment_installation i
        WHERE i.tenant_id = e.tenant_id AND i.equipment_id = e.id
          AND i.location_id = p_location_id AND i.removed_at IS NULL
     ))
     AND (p_site_id IS NULL OR EXISTS (
       SELECT 1 FROM physical.equipment_installation i
       JOIN physical.location l ON l.tenant_id = i.tenant_id AND l.id = i.location_id
        WHERE i.tenant_id = e.tenant_id AND i.equipment_id = e.id
          AND l.site_id = p_site_id AND i.removed_at IS NULL
     ))
   ORDER BY e.id
   LIMIT p_limit + 1;
END
$$;
ALTER FUNCTION physical.list_equipment(uuid, uuid, text, text, text, uuid, uuid, integer, uuid)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.get_equipment(p_tenant_id uuid, p_principal_id uuid, p_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_result jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.read');
  SELECT physical._equipment_json(e) INTO v_result
    FROM physical.equipment e WHERE e.tenant_id = p_tenant_id AND e.id = p_id;
  RETURN v_result;
END
$$;
ALTER FUNCTION physical.get_equipment(uuid, uuid, uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_equipment_installations(
  p_tenant_id uuid, p_principal_id uuid, p_equipment_id uuid
) RETURNS SETOF jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.read');
  IF NOT EXISTS (SELECT 1 FROM physical.equipment e
    WHERE e.tenant_id = p_tenant_id AND e.id = p_equipment_id) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT jsonb_build_object(
    'installationId', i.installation_id,
    'tenantId', i.tenant_id,
    'equipmentId', i.equipment_id,
    'locationId', i.location_id,
    'siteId', l.site_id,
    'installedAt', i.installed_at,
    'removedAt', i.removed_at,
    'reason', i.reason,
    'installedBy', i.installed_by_ref,
    'removedBy', i.removed_by_ref,
    'rowVersion', i.row_version
  )
    FROM physical.equipment_installation i
    JOIN physical.location l ON l.tenant_id = i.tenant_id AND l.id = i.location_id
   WHERE i.tenant_id = p_tenant_id AND i.equipment_id = p_equipment_id
   ORDER BY i.installed_at DESC, i.installation_id;
END
$$;
ALTER FUNCTION physical.list_equipment_installations(uuid, uuid, uuid)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.create_equipment(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text,
  p_key text, p_hash bytea, p_type_key text, p_display_name text,
  p_manufacturer text, p_model text, p_serial_number text, p_asset_tag text,
  p_parent_equipment_id uuid, p_specifications jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_row physical.equipment;
  v_replay_id uuid;
  v_type_version integer;
  v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.create');
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/equipment', p_key, p_hash, 201);
  IF v_replay_id IS NOT NULL THEN
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    -- Catalog migrations take the exclusive form of this lock before changing
    -- equipment_type_current; hold the shared form through version pinning/insert.
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(2064334436, 1);
    SELECT c.type_version INTO v_type_version
      FROM physical.equipment_type_current c
     WHERE c.type_key = p_type_key AND c.assignable;
    IF NOT FOUND THEN RAISE EXCEPTION 'equipment type is unavailable' USING ERRCODE = '22023'; END IF;
    PERFORM physical._assert_specifications(COALESCE(p_specifications, '{}'::jsonb));
    IF p_parent_equipment_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM physical.equipment parent
       WHERE parent.tenant_id = p_tenant_id AND parent.id = p_parent_equipment_id
         AND parent.lifecycle NOT IN ('RETIRED', 'REPLACED')
    ) THEN
      RAISE EXCEPTION 'equipment parent is unavailable' USING ERRCODE = '23503';
    END IF;
    INSERT INTO physical.equipment(
      tenant_id, equipment_type_key, equipment_type_version, display_name,
      manufacturer, model, serial_number, asset_tag, asset_tag_key,
      parent_equipment_id, specifications, specification_schema_version
    ) VALUES (
      p_tenant_id, p_type_key, v_type_version, p_display_name,
      p_manufacturer, p_model, p_serial_number, p_asset_tag,
      CASE WHEN p_asset_tag IS NULL THEN NULL ELSE lower(p_asset_tag) END,
      p_parent_equipment_id, COALESCE(p_specifications, '{}'::jsonb), 1
    ) RETURNING * INTO v_row;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      v_row.id, v_row.row_version, 'equipment.created',
      ARRAY['equipmentTypeKey', 'equipmentTypeVersion', 'displayName', 'manufacturer',
        'model', 'serialNumber', 'assetTag', 'parentEquipmentId', 'specifications'],
      jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', v_row.id,
        'equipmentTypeKey', v_row.equipment_type_key,
        'equipmentTypeVersion', v_row.equipment_type_version, 'lifecycle', v_row.lifecycle));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/equipment', p_key, 201, v_row.id);
  END IF;
  RETURN physical._equipment_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.create_equipment(uuid, uuid, text, text, bytea, text, text,
  text, text, text, text, uuid, jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.update_equipment(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_display_name text, p_manufacturer text,
  p_model text, p_serial_number text, p_asset_tag text,
  p_parent_equipment_id uuid, p_specifications jsonb
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.equipment;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.update');
  SELECT e.* INTO v_row FROM physical.equipment e
   WHERE e.tenant_id = p_tenant_id AND e.id = p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version <> p_expected_version THEN
    RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
  END IF;
  IF v_row.lifecycle IN ('RETIRED', 'REPLACED') THEN
    RAISE EXCEPTION 'terminal equipment is immutable' USING ERRCODE = '23514';
  END IF;
  PERFORM physical._assert_specifications(COALESCE(p_specifications, '{}'::jsonb));
  IF p_parent_equipment_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM physical.equipment parent
     WHERE parent.tenant_id = p_tenant_id AND parent.id = p_parent_equipment_id
       AND parent.lifecycle NOT IN ('RETIRED', 'REPLACED')
  ) THEN
    RAISE EXCEPTION 'equipment parent is unavailable' USING ERRCODE = '23503';
  END IF;
  UPDATE physical.equipment e SET
    display_name = p_display_name,
    manufacturer = p_manufacturer,
    model = p_model,
    serial_number = p_serial_number,
    asset_tag = p_asset_tag,
    asset_tag_key = CASE WHEN p_asset_tag IS NULL THEN NULL ELSE lower(p_asset_tag) END,
    parent_equipment_id = p_parent_equipment_id,
    specifications = COALESCE(p_specifications, '{}'::jsonb),
    row_version = row_version + 1,
    updated_at = now()
   WHERE e.tenant_id = p_tenant_id AND e.id = p_id RETURNING e.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
    p_id, v_row.row_version, 'equipment.updated',
    ARRAY['displayName', 'manufacturer', 'model', 'serialNumber', 'assetTag',
      'parentEquipmentId', 'specifications'],
    jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', p_id));
  RETURN physical._equipment_json(v_row);
END
$$;
ALTER FUNCTION physical.update_equipment(uuid, uuid, text, uuid, bigint, text, text,
  text, text, text, uuid, jsonb) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.change_equipment_lifecycle(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_lifecycle text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.equipment; v_replay_id uuid; v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.lifecycle');
  IF p_lifecycle NOT IN ('PROPOSED', 'INSTALLED', 'STORED', 'RESTRICTED', 'RETIRED', 'REPLACED') THEN
    RAISE EXCEPTION 'invalid equipment lifecycle' USING ERRCODE = '23514';
  END IF;
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/lifecycle',
    p_key, p_hash, 200);
  IF v_replay_id IS NOT NULL THEN
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
    IF v_row.row_version <> p_expected_version THEN
      RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
    END IF;
    IF NOT (
      (v_row.lifecycle = 'PROPOSED' AND p_lifecycle = 'RETIRED') OR
      (v_row.lifecycle = 'INSTALLED' AND p_lifecycle = 'RESTRICTED') OR
      (v_row.lifecycle = 'RESTRICTED' AND p_lifecycle = 'INSTALLED') OR
      (v_row.lifecycle IN ('STORED', 'RESTRICTED') AND p_lifecycle = 'RETIRED')
    ) THEN
      RAISE EXCEPTION 'invalid equipment lifecycle transition' USING ERRCODE = '23514';
    END IF;
    IF v_row.lifecycle = 'RESTRICTED' AND p_lifecycle = 'INSTALLED' AND NOT EXISTS (
      SELECT 1 FROM physical.equipment_installation i
       WHERE i.tenant_id = p_tenant_id AND i.equipment_id = p_id AND i.removed_at IS NULL
    ) THEN
      RAISE EXCEPTION 'restricted equipment has no current installation' USING ERRCODE = '23514';
    END IF;
    UPDATE physical.equipment e SET lifecycle = p_lifecycle,
      row_version = row_version + 1, updated_at = now()
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id RETURNING e.* INTO v_row;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      p_id, v_row.row_version, 'equipment.lifecycle.changed', ARRAY['lifecycle'],
      jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', p_id,
        'lifecycle', p_lifecycle));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/lifecycle',
      p_key, 200, v_row.id);
  END IF;
  RETURN physical._equipment_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.change_equipment_lifecycle(uuid, uuid, text, uuid, bigint, text, bytea, text)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.install_equipment(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_location_id uuid,
  p_installed_at timestamptz, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_row physical.equipment;
  v_current physical.equipment_installation;
  v_install_at timestamptz := COALESCE(p_installed_at, now());
  v_event_type text;
  v_replay_id uuid;
  v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.install');
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/installations',
    p_key, p_hash, 200);
  IF v_replay_id IS NOT NULL THEN
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
    IF v_row.row_version <> p_expected_version THEN
      RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
    END IF;
    IF v_row.lifecycle NOT IN ('PROPOSED', 'INSTALLED', 'STORED') THEN
      RAISE EXCEPTION 'equipment is unavailable for installation' USING ERRCODE = '23514';
    END IF;
    PERFORM 1 FROM physical.location l
    JOIN physical.site s ON s.tenant_id = l.tenant_id AND s.id = l.site_id
     WHERE l.tenant_id = p_tenant_id AND l.id = p_location_id
       AND l.status = 'ACTIVE' AND s.status = 'ACTIVE'
     FOR UPDATE OF l, s;
    IF NOT FOUND THEN RAISE EXCEPTION 'installation location is unavailable' USING ERRCODE = '23503'; END IF;
    SELECT i.* INTO v_current FROM physical.equipment_installation i
     WHERE i.tenant_id = p_tenant_id AND i.equipment_id = p_id AND i.removed_at IS NULL
     FOR UPDATE;
    IF FOUND THEN
      IF v_current.location_id = p_location_id THEN
        RAISE EXCEPTION 'equipment is already installed at this location' USING ERRCODE = '23514';
      END IF;
      UPDATE physical.equipment_installation i SET removed_at = v_install_at,
        removed_by_ref = p_principal_id, reason = COALESCE(p_reason, i.reason),
        row_version = row_version + 1, updated_at = now()
       WHERE i.installation_id = v_current.installation_id;
      v_event_type := 'equipment.moved';
    ELSE
      IF v_row.lifecycle NOT IN ('PROPOSED', 'STORED') THEN
        RAISE EXCEPTION 'equipment has no installable lifecycle' USING ERRCODE = '23514';
      END IF;
      v_event_type := 'equipment.installed';
    END IF;
    INSERT INTO physical.equipment_installation(
      tenant_id, equipment_id, location_id, installed_at, installed_by_ref, reason
    ) VALUES (p_tenant_id, p_id, p_location_id, v_install_at, p_principal_id, p_reason);
    UPDATE physical.equipment e SET lifecycle = 'INSTALLED',
      row_version = row_version + 1, updated_at = now()
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id RETURNING e.* INTO v_row;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      p_id, v_row.row_version, v_event_type,
      CASE WHEN v_event_type = 'equipment.moved' THEN ARRAY['locationId'] ELSE ARRAY['lifecycle', 'locationId'] END,
      jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', p_id,
        'locationId', p_location_id, 'lifecycle', v_row.lifecycle));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/installations',
      p_key, 200, v_row.id);
  END IF;
  RETURN physical._equipment_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.install_equipment(uuid, uuid, text, uuid, bigint, text, bytea, uuid, timestamptz, text)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.remove_equipment(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_row physical.equipment;
  v_current physical.equipment_installation;
  v_replay_id uuid;
  v_replayed boolean := false;
  v_removed_at timestamptz := now();
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.install');
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/removal',
    p_key, p_hash, 200);
  IF v_replay_id IS NOT NULL THEN
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    SELECT e.* INTO v_row FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
    IF v_row.row_version <> p_expected_version THEN
      RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
    END IF;
    IF v_row.lifecycle NOT IN ('INSTALLED', 'RESTRICTED') THEN
      RAISE EXCEPTION 'equipment has no removable installation' USING ERRCODE = '23514';
    END IF;
    SELECT i.* INTO v_current FROM physical.equipment_installation i
     WHERE i.tenant_id = p_tenant_id AND i.equipment_id = p_id AND i.removed_at IS NULL
     FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'current equipment installation is unavailable' USING ERRCODE = '23514'; END IF;
    IF v_removed_at <= v_current.installed_at THEN
      v_removed_at := v_current.installed_at + interval '1 microsecond';
    END IF;
    UPDATE physical.equipment_installation i SET removed_at = v_removed_at,
      removed_by_ref = p_principal_id, reason = COALESCE(p_reason, i.reason),
      row_version = row_version + 1, updated_at = now()
     WHERE i.installation_id = v_current.installation_id;
    UPDATE physical.equipment e SET lifecycle = 'STORED',
      row_version = row_version + 1, updated_at = now()
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id RETURNING e.* INTO v_row;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      p_id, v_row.row_version, 'equipment.removed', ARRAY['lifecycle', 'locationId'],
      jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', p_id,
        'locationId', v_current.location_id, 'lifecycle', v_row.lifecycle));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/removal',
      p_key, 200, v_row.id);
  END IF;
  RETURN physical._equipment_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.remove_equipment(uuid, uuid, text, uuid, bigint, text, bytea, text)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.list_ports(p_tenant_id uuid, p_principal_id uuid, p_equipment_id uuid)
RETURNS SETOF jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.read');
  RETURN QUERY SELECT physical._port_json(p) FROM physical.physical_port p
   WHERE p.tenant_id = p_tenant_id AND p.equipment_id = p_equipment_id
   ORDER BY p.port_key, p.id;
END
$$;
ALTER FUNCTION physical.list_ports(uuid, uuid, uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.get_port(p_tenant_id uuid, p_principal_id uuid, p_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_result jsonb;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.read');
  SELECT physical._port_json(p) INTO v_result
    FROM physical.physical_port p WHERE p.tenant_id = p_tenant_id AND p.id = p_id;
  RETURN v_result;
END
$$;
ALTER FUNCTION physical.get_port(uuid, uuid, uuid) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.validate_port_for_connectivity(
  p_tenant_id uuid, p_principal_id uuid, p_port_id uuid, p_expected_version bigint
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_port physical.physical_port;
  v_equipment physical.equipment;
  v_reason_codes text[] := ARRAY[]::text[];
  v_eligible boolean;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.read');
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.read');
  SELECT p.* INTO v_port FROM physical.physical_port p
   WHERE p.tenant_id = p_tenant_id AND p.id = p_port_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('eligible', false, 'reasonCodes', jsonb_build_array('NOT_FOUND'));
  END IF;
  SELECT e.* INTO v_equipment FROM physical.equipment e
   WHERE e.tenant_id = p_tenant_id AND e.id = v_port.equipment_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('eligible', false, 'reasonCodes', jsonb_build_array('EQUIPMENT_NOT_FOUND'));
  END IF;
  IF v_port.row_version <> p_expected_version THEN v_reason_codes := array_append(v_reason_codes, 'STALE_PORT'); END IF;
  IF v_port.lifecycle <> 'ACTIVE' THEN v_reason_codes := array_append(v_reason_codes, 'PORT_NOT_ACTIVE'); END IF;
  IF v_port.port_type <> 'OPTICAL' THEN v_reason_codes := array_append(v_reason_codes, 'PORT_NOT_OPTICAL'); END IF;
  IF v_equipment.lifecycle <> 'INSTALLED' THEN v_reason_codes := array_append(v_reason_codes, 'EQUIPMENT_NOT_INSTALLED'); END IF;
  v_eligible := cardinality(v_reason_codes) = 0;
  RETURN jsonb_build_object(
    'eligible', v_eligible,
    'reasonCodes', to_jsonb(v_reason_codes),
    'portId', v_port.id,
    'portVersion', v_port.row_version,
    'equipmentId', v_equipment.id,
    'equipmentVersion', v_equipment.row_version,
    'equipmentTypeKey', v_equipment.equipment_type_key,
    'equipmentTypeVersion', v_equipment.equipment_type_version,
    'portType', v_port.port_type,
    'connector', v_port.connector,
    'direction', v_port.direction,
    'fiberMode', v_port.fiber_mode,
    'wavelengthNm', v_port.wavelength_nm,
    'reachM', v_port.reach_m
  );
END
$$;
ALTER FUNCTION physical.validate_port_for_connectivity(uuid, uuid, uuid, bigint)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.create_port(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text,
  p_equipment_id uuid, p_key text, p_hash bytea,
  p_port_key text, p_label text, p_port_type text, p_connector text,
  p_direction text, p_fiber_mode text, p_wavelength_nm integer,
  p_reach_m integer, p_optical_provenance text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.physical_port; v_replay_id uuid; v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.create');
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_equipment_id || '/ports',
    p_key, p_hash, 201);
  IF v_replay_id IS NOT NULL THEN
    SELECT p.* INTO v_row FROM physical.physical_port p
     WHERE p.tenant_id = p_tenant_id AND p.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    PERFORM 1 FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = p_equipment_id
       AND e.lifecycle NOT IN ('RETIRED', 'REPLACED')
     FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'equipment is unavailable for port creation' USING ERRCODE = '23503'; END IF;
    INSERT INTO physical.physical_port(
      tenant_id, equipment_id, port_key, label, port_type, connector, direction,
      fiber_mode, wavelength_nm, reach_m, optical_provenance
    ) VALUES (
      p_tenant_id, p_equipment_id, p_port_key, p_label, p_port_type,
      COALESCE(p_connector, 'UNKNOWN'), COALESCE(p_direction, 'UNKNOWN'),
      COALESCE(p_fiber_mode, 'UNKNOWN'), p_wavelength_nm, p_reach_m, p_optical_provenance
    ) RETURNING * INTO v_row;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      v_row.id, v_row.row_version, 'physical_port.created',
      ARRAY['equipmentId', 'portKey', 'label', 'portType', 'connector', 'direction',
        'fiberMode', 'wavelengthNm', 'reachM', 'opticalProvenance'],
      jsonb_build_object('tenantId', p_tenant_id, 'portId', v_row.id,
        'equipmentId', p_equipment_id, 'portKey', v_row.port_key, 'portType', v_row.port_type));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_equipment_id || '/ports',
      p_key, 201, v_row.id);
  END IF;
  RETURN physical._port_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.create_port(uuid, uuid, text, uuid, text, bytea, text, text,
  text, text, text, text, integer, integer, text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.update_port(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_port_key text, p_label text, p_port_type text,
  p_connector text, p_direction text, p_fiber_mode text, p_wavelength_nm integer,
  p_reach_m integer, p_optical_provenance text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.physical_port;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.update');
  SELECT p.* INTO v_row FROM physical.physical_port p
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_row.row_version <> p_expected_version THEN
    RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
  END IF;
  IF v_row.lifecycle IN ('RETIRED', 'REPLACED') THEN
    RAISE EXCEPTION 'terminal port is immutable' USING ERRCODE = '23514';
  END IF;
  UPDATE physical.physical_port p SET
    port_key = p_port_key,
    label = p_label,
    port_type = p_port_type,
    connector = COALESCE(p_connector, 'UNKNOWN'),
    direction = COALESCE(p_direction, 'UNKNOWN'),
    fiber_mode = COALESCE(p_fiber_mode, 'UNKNOWN'),
    wavelength_nm = p_wavelength_nm,
    reach_m = p_reach_m,
    optical_provenance = p_optical_provenance,
    row_version = row_version + 1,
    updated_at = now()
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id RETURNING p.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
    p_id, v_row.row_version, 'physical_port.updated',
    ARRAY['portKey', 'label', 'portType', 'connector', 'direction', 'fiberMode',
      'wavelengthNm', 'reachM', 'opticalProvenance'],
    jsonb_build_object('tenantId', p_tenant_id, 'portId', p_id));
  RETURN physical._port_json(v_row);
END
$$;
ALTER FUNCTION physical.update_port(uuid, uuid, text, uuid, bigint, text, text, text,
  text, text, text, integer, integer, text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.change_port_lifecycle(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_lifecycle text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.physical_port; v_replay_id uuid; v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.lifecycle');
  IF p_lifecycle NOT IN ('PROPOSED', 'ACTIVE', 'RESTRICTED', 'RETIRED', 'REPLACED') THEN
    RAISE EXCEPTION 'invalid port lifecycle' USING ERRCODE = '23514';
  END IF;
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/ports/' || p_id || '/lifecycle', p_key, p_hash, 200);
  IF v_replay_id IS NOT NULL THEN
    SELECT p.* INTO v_row FROM physical.physical_port p
     WHERE p.tenant_id = p_tenant_id AND p.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    SELECT p.* INTO v_row FROM physical.physical_port p
     WHERE p.tenant_id = p_tenant_id AND p.id = p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
    IF v_row.row_version <> p_expected_version THEN
      RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
    END IF;
    IF NOT (
      (v_row.lifecycle = 'PROPOSED' AND p_lifecycle IN ('ACTIVE', 'RETIRED')) OR
      (v_row.lifecycle = 'ACTIVE' AND p_lifecycle IN ('RESTRICTED', 'RETIRED')) OR
      (v_row.lifecycle = 'RESTRICTED' AND p_lifecycle IN ('ACTIVE', 'RETIRED'))
    ) THEN
      RAISE EXCEPTION 'invalid port lifecycle transition' USING ERRCODE = '23514';
    END IF;
    UPDATE physical.physical_port p SET lifecycle = p_lifecycle,
      row_version = row_version + 1, updated_at = now()
     WHERE p.tenant_id = p_tenant_id AND p.id = p_id RETURNING p.* INTO v_row;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      p_id, v_row.row_version, 'physical_port.lifecycle.changed', ARRAY['lifecycle'],
      jsonb_build_object('tenantId', p_tenant_id, 'portId', p_id, 'lifecycle', p_lifecycle));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/ports/' || p_id || '/lifecycle',
      p_key, 200, v_row.id);
  END IF;
  RETURN physical._port_json(v_row) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.change_port_lifecycle(uuid, uuid, text, uuid, bigint, text, bytea, text)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.replace_equipment(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_type_key text,
  p_display_name text, p_manufacturer text, p_model text, p_serial_number text,
  p_asset_tag text, p_parent_equipment_id uuid, p_specifications jsonb,
  p_copy_ports boolean, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_predecessor physical.equipment;
  v_successor physical.equipment;
  v_replay_id uuid;
  v_type_version integer;
  v_copied_ports integer := 0;
  v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'equipment.replace');
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/replacement',
    p_key, p_hash, 201);
  IF v_replay_id IS NOT NULL THEN
    SELECT e.* INTO v_successor FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    SELECT e.* INTO v_predecessor FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
    IF v_predecessor.row_version <> p_expected_version THEN
      RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
    END IF;
    IF v_predecessor.lifecycle = 'REPLACED' THEN
      RAISE EXCEPTION 'equipment is unavailable for replacement' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM physical.equipment_installation i
      WHERE i.tenant_id = p_tenant_id AND i.equipment_id = p_id AND i.removed_at IS NULL) THEN
      RAISE EXCEPTION 'installed equipment must be removed before replacement' USING ERRCODE = '23514';
    END IF;
    IF p_parent_equipment_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM physical.equipment parent
       WHERE parent.tenant_id = p_tenant_id AND parent.id = p_parent_equipment_id
         AND parent.lifecycle NOT IN ('RETIRED', 'REPLACED')
    ) THEN
      RAISE EXCEPTION 'equipment parent is unavailable' USING ERRCODE = '23503';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(2064334436, 1);
    SELECT c.type_version INTO v_type_version
      FROM physical.equipment_type_current c
     WHERE c.type_key = p_type_key AND c.assignable;
    IF NOT FOUND THEN RAISE EXCEPTION 'equipment type is unavailable' USING ERRCODE = '22023'; END IF;
    PERFORM physical._assert_specifications(COALESCE(p_specifications, '{}'::jsonb));
    INSERT INTO physical.equipment(
      tenant_id, equipment_type_key, equipment_type_version, display_name,
      manufacturer, model, serial_number, asset_tag, asset_tag_key,
      parent_equipment_id, specifications, specification_schema_version
    ) VALUES (
      p_tenant_id, p_type_key, v_type_version, p_display_name,
      p_manufacturer, p_model, p_serial_number, p_asset_tag,
      CASE WHEN p_asset_tag IS NULL THEN NULL ELSE lower(p_asset_tag) END,
      p_parent_equipment_id, COALESCE(p_specifications, '{}'::jsonb), 1
    ) RETURNING * INTO v_successor;
    IF p_copy_ports THEN
      INSERT INTO physical.physical_port(
        tenant_id, equipment_id, port_key, label, port_type, connector, direction,
        fiber_mode, wavelength_nm, reach_m, optical_provenance
      )
      SELECT p_tenant_id, v_successor.id, p.port_key, p.label, p.port_type,
        p.connector, p.direction, p.fiber_mode, p.wavelength_nm, p.reach_m, p.optical_provenance
        FROM physical.physical_port p
       WHERE p.tenant_id = p_tenant_id AND p.equipment_id = p_id
       ORDER BY p.port_key;
      GET DIAGNOSTICS v_copied_ports = ROW_COUNT;
    END IF;
    INSERT INTO physical.equipment_replacement(
      tenant_id, predecessor_equipment_id, successor_equipment_id, reason, actor_ref
    ) VALUES (p_tenant_id, p_id, v_successor.id, p_reason, p_principal_id);
    UPDATE physical.equipment e SET lifecycle = 'REPLACED',
      row_version = row_version + 1, updated_at = now()
     WHERE e.tenant_id = p_tenant_id AND e.id = p_id RETURNING e.* INTO v_predecessor;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      p_id, v_predecessor.row_version, 'equipment.replaced',
      ARRAY['lifecycle', 'replacementId', 'copyPorts'],
      jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', p_id,
        'successorEquipmentId', v_successor.id, 'equipmentTypeKey', v_predecessor.equipment_type_key,
        'equipmentTypeVersion', v_predecessor.equipment_type_version,
        'copyPorts', p_copy_ports, 'copiedPortCount', v_copied_ports));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/equipment/' || p_id || '/replacement',
      p_key, 201, v_successor.id);
  END IF;
  RETURN physical._equipment_json(v_successor) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.replace_equipment(uuid, uuid, text, uuid, bigint, text, bytea, text,
  text, text, text, text, text, uuid, jsonb, boolean, text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.replace_port(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_key text, p_hash bytea, p_equipment_id uuid,
  p_port_key text, p_label text, p_port_type text, p_connector text,
  p_direction text, p_fiber_mode text, p_wavelength_nm integer,
  p_reach_m integer, p_optical_provenance text, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
  v_predecessor physical.physical_port;
  v_successor physical.physical_port;
  v_replay_id uuid;
  v_equipment_id uuid;
  v_replayed boolean := false;
BEGIN
  PERFORM physical._assert_authorized(p_tenant_id, p_principal_id, 'physical_port.replace');
  v_replay_id := physical._reserve_command(p_tenant_id, p_principal_id,
    'POST:/api/v1/tenants/' || p_tenant_id || '/ports/' || p_id || '/replacement',
    p_key, p_hash, 201);
  IF v_replay_id IS NOT NULL THEN
    SELECT p.* INTO v_successor FROM physical.physical_port p
     WHERE p.tenant_id = p_tenant_id AND p.id = v_replay_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'idempotent resource missing' USING ERRCODE = 'P0002'; END IF;
    v_replayed := true;
  ELSE
    SELECT p.* INTO v_predecessor FROM physical.physical_port p
     WHERE p.tenant_id = p_tenant_id AND p.id = p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
    IF v_predecessor.row_version <> p_expected_version THEN
      RAISE EXCEPTION 'stale version' USING ERRCODE = '40001';
    END IF;
    IF v_predecessor.lifecycle = 'REPLACED' THEN
      RAISE EXCEPTION 'port is unavailable for replacement' USING ERRCODE = '23514';
    END IF;
    v_equipment_id := COALESCE(p_equipment_id, v_predecessor.equipment_id);
    PERFORM 1 FROM physical.equipment e
     WHERE e.tenant_id = p_tenant_id AND e.id = v_equipment_id
       AND e.lifecycle NOT IN ('RETIRED', 'REPLACED')
     FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'replacement equipment is unavailable' USING ERRCODE = '23503'; END IF;
    INSERT INTO physical.physical_port(
      tenant_id, equipment_id, port_key, label, port_type, connector, direction,
      fiber_mode, wavelength_nm, reach_m, optical_provenance
    ) VALUES (
      p_tenant_id, v_equipment_id, p_port_key, p_label, p_port_type,
      COALESCE(p_connector, 'UNKNOWN'), COALESCE(p_direction, 'UNKNOWN'),
      COALESCE(p_fiber_mode, 'UNKNOWN'), p_wavelength_nm, p_reach_m, p_optical_provenance
    ) RETURNING * INTO v_successor;
    INSERT INTO physical.port_replacement(
      tenant_id, predecessor_port_id, successor_port_id, reason, actor_ref
    ) VALUES (p_tenant_id, p_id, v_successor.id, p_reason, p_principal_id);
    UPDATE physical.physical_port p SET lifecycle = 'REPLACED',
      row_version = row_version + 1, updated_at = now()
     WHERE p.tenant_id = p_tenant_id AND p.id = p_id RETURNING p.* INTO v_predecessor;
    PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
      p_id, v_predecessor.row_version, 'physical_port.replaced',
      ARRAY['lifecycle', 'replacementId'],
      jsonb_build_object('tenantId', p_tenant_id, 'portId', p_id, 'successorPortId', v_successor.id));
    PERFORM infra.complete_idempotency('TENANT', p_tenant_id, p_principal_id,
      'POST:/api/v1/tenants/' || p_tenant_id || '/ports/' || p_id || '/replacement',
      p_key, 201, v_successor.id);
  END IF;
  RETURN physical._port_json(v_successor) || jsonb_build_object('replayed', v_replayed);
END
$$;
ALTER FUNCTION physical.replace_port(uuid, uuid, text, uuid, bigint, text, bytea, uuid,
  text, text, text, text, text, text, integer, integer, text, text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.guard_replacement_relation_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
  RAISE EXCEPTION 'replacement relations are immutable' USING ERRCODE = '42501';
END
$$;
ALTER FUNCTION physical.guard_replacement_relation_immutable() OWNER TO fm_d04_command_owner;
CREATE TRIGGER equipment_replacement_immutable_guard
BEFORE UPDATE OR DELETE ON physical.equipment_replacement
FOR EACH ROW EXECUTE FUNCTION physical.guard_replacement_relation_immutable();
CREATE TRIGGER port_replacement_immutable_guard
BEFORE UPDATE OR DELETE ON physical.port_replacement
FOR EACH ROW EXECUTE FUNCTION physical.guard_replacement_relation_immutable();
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_replacement_relation_immutable() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_replacement_relation_immutable() TO fm_d04_command_owner;
RESET ROLE;

-- D05-only contracts remain private. Phase 01 creates no D05 role/grant or HTTP route.
CREATE FUNCTION physical.mark_connectivity_reference(
  p_tenant_id uuid, p_principal_id uuid, p_target_kind text, p_target_id uuid,
  p_expected_version bigint, p_request_id text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_version bigint; v_event_type text;
BEGIN
  IF p_tenant_id IS DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '')::uuid OR
     p_principal_id IS DISTINCT FROM NULLIF(current_setting('app.principal_id', true), '')::uuid THEN
    RAISE EXCEPTION 'reference marker context is invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_catalog.set_config('app.d04_internal_operation', 'MARK_REFERENCE', true);
  CASE p_target_kind
    WHEN 'SITE' THEN
      UPDATE physical.site SET connectivity_state = 'REFERENCEABLE', row_version = row_version + 1, updated_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_target_id AND row_version = p_expected_version
         AND connectivity_state = 'UNREFERENCED' AND status = 'ACTIVE'
       RETURNING row_version INTO v_version;
      v_event_type := 'site.reference_marked';
    WHEN 'LOCATION' THEN
      UPDATE physical.location SET connectivity_state = 'REFERENCEABLE', row_version = row_version + 1, updated_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_target_id AND row_version = p_expected_version
         AND connectivity_state = 'UNREFERENCED' AND status = 'ACTIVE'
       RETURNING row_version INTO v_version;
      v_event_type := 'location.reference_marked';
    WHEN 'SUPPORT_ASSET' THEN
      UPDATE physical.support_asset SET connectivity_state = 'REFERENCEABLE', row_version = row_version + 1, updated_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_target_id AND row_version = p_expected_version
         AND connectivity_state = 'UNREFERENCED' AND status = 'ACTIVE'
       RETURNING row_version INTO v_version;
      v_event_type := 'support_asset.reference_marked';
    WHEN 'EQUIPMENT' THEN
      UPDATE physical.equipment SET connectivity_state = 'REFERENCEABLE', row_version = row_version + 1, updated_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_target_id AND row_version = p_expected_version
         AND connectivity_state = 'UNREFERENCED' AND lifecycle = 'INSTALLED'
       RETURNING row_version INTO v_version;
      v_event_type := 'equipment.reference_marked';
    WHEN 'PORT' THEN
      UPDATE physical.physical_port SET connectivity_state = 'REFERENCEABLE', row_version = row_version + 1, updated_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_target_id AND row_version = p_expected_version
         AND connectivity_state = 'UNREFERENCED' AND lifecycle = 'ACTIVE'
         AND port_type = 'OPTICAL'
       RETURNING row_version INTO v_version;
      v_event_type := 'physical_port.reference_marked';
    ELSE
      RAISE EXCEPTION 'reference target kind is invalid' USING ERRCODE = '42501';
  END CASE;
  IF v_version IS NULL THEN RAISE EXCEPTION 'reference target is unavailable or stale' USING ERRCODE = '40001'; END IF;
  PERFORM pg_catalog.set_config('app.d04_internal_operation', '', true);
  PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
    p_target_id, v_version, v_event_type, ARRAY['connectivityState'],
    jsonb_build_object('tenantId', p_tenant_id, 'targetKind', p_target_kind, 'targetId', p_target_id));
  RETURN v_version;
END
$$;
ALTER FUNCTION physical.mark_connectivity_reference(uuid, uuid, text, uuid, bigint, text)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.coordinated_equipment_lifecycle(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_lifecycle text, p_clearance_id uuid,
  p_operation text, p_operation_id uuid, p_affected_set_hash bytea
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.equipment;
BEGIN
  SELECT e.* INTO v_row FROM physical.equipment e
   WHERE e.tenant_id = p_tenant_id AND e.id = p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
  IF v_row.row_version <> p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE = '40001'; END IF;
  IF NOT ((p_operation = 'RETIRE' AND p_lifecycle = 'RETIRED' AND
           v_row.lifecycle IN ('PROPOSED', 'STORED', 'RESTRICTED')) OR
          (p_operation = 'ATTRIBUTE_CHANGE' AND p_lifecycle IN ('INSTALLED', 'RESTRICTED') AND
           v_row.lifecycle IN ('INSTALLED', 'RESTRICTED'))) THEN
    RAISE EXCEPTION 'coordinated equipment lifecycle operation is invalid' USING ERRCODE = '23514';
  END IF;
  PERFORM physical.consume_connectivity_clearance(
    p_tenant_id, p_principal_id, p_clearance_id, 'EQUIPMENT', p_id,
    p_operation, p_expected_version, p_operation_id, p_affected_set_hash);
  UPDATE physical.equipment e SET lifecycle = p_lifecycle,
    row_version = row_version + 1, updated_at = now()
   WHERE e.tenant_id = p_tenant_id AND e.id = p_id RETURNING e.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
    p_id, v_row.row_version, 'equipment.lifecycle.changed', ARRAY['lifecycle'],
    jsonb_build_object('tenantId', p_tenant_id, 'equipmentId', p_id, 'lifecycle', p_lifecycle));
  RETURN physical._equipment_json(v_row);
END
$$;
ALTER FUNCTION physical.coordinated_equipment_lifecycle(uuid, uuid, text, uuid, bigint,
  text, uuid, text, uuid, bytea) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.coordinated_equipment_installation(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_clearance_id uuid, p_operation text,
  p_operation_id uuid, p_affected_set_hash bytea, p_idempotency_key text,
  p_request_hash bytea, p_location_id uuid, p_installed_at timestamptz, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  IF p_operation NOT IN ('MOVE', 'REMOVE') THEN
    RAISE EXCEPTION 'coordinated installation operation is invalid' USING ERRCODE = '42501';
  END IF;
  PERFORM physical.consume_connectivity_clearance(
    p_tenant_id, p_principal_id, p_clearance_id, 'EQUIPMENT', p_id,
    p_operation, p_expected_version, p_operation_id, p_affected_set_hash);
  IF p_operation = 'REMOVE' THEN
    RETURN physical.remove_equipment(p_tenant_id, p_principal_id, p_request_id, p_id,
      p_expected_version, p_idempotency_key, p_request_hash, p_reason);
  END IF;
  RETURN physical.install_equipment(p_tenant_id, p_principal_id, p_request_id, p_id,
    p_expected_version, p_idempotency_key, p_request_hash, p_location_id, p_installed_at, p_reason);
END
$$;
ALTER FUNCTION physical.coordinated_equipment_installation(uuid, uuid, text, uuid, bigint,
  uuid, text, uuid, bytea, text, bytea, uuid, timestamptz, text) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.coordinated_port_lifecycle(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_lifecycle text, p_clearance_id uuid,
  p_operation text, p_operation_id uuid, p_affected_set_hash bytea
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_row physical.physical_port;
BEGIN
  SELECT p.* INTO v_row FROM physical.physical_port p
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resource not found' USING ERRCODE = 'P0002'; END IF;
  IF v_row.row_version <> p_expected_version THEN RAISE EXCEPTION 'stale version' USING ERRCODE = '40001'; END IF;
  IF NOT ((p_operation = 'RETIRE' AND p_lifecycle = 'RETIRED' AND
           v_row.lifecycle IN ('PROPOSED', 'ACTIVE', 'RESTRICTED')) OR
          (p_operation = 'ATTRIBUTE_CHANGE' AND p_lifecycle IN ('ACTIVE', 'RESTRICTED') AND
           v_row.lifecycle IN ('ACTIVE', 'RESTRICTED'))) THEN
    RAISE EXCEPTION 'coordinated port lifecycle operation is invalid' USING ERRCODE = '23514';
  END IF;
  PERFORM physical.consume_connectivity_clearance(
    p_tenant_id, p_principal_id, p_clearance_id, 'PORT', p_id,
    p_operation, p_expected_version, p_operation_id, p_affected_set_hash);
  UPDATE physical.physical_port p SET lifecycle = p_lifecycle,
    row_version = row_version + 1, updated_at = now()
   WHERE p.tenant_id = p_tenant_id AND p.id = p_id RETURNING p.* INTO v_row;
  PERFORM physical._record_change(p_tenant_id, p_principal_id, p_request_id,
    p_id, v_row.row_version, 'physical_port.lifecycle.changed', ARRAY['lifecycle'],
    jsonb_build_object('tenantId', p_tenant_id, 'portId', p_id, 'lifecycle', p_lifecycle));
  RETURN physical._port_json(v_row);
END
$$;
ALTER FUNCTION physical.coordinated_port_lifecycle(uuid, uuid, text, uuid, bigint,
  text, uuid, text, uuid, bytea) OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.coordinated_equipment_replacement(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_clearance_id uuid, p_operation_id uuid,
  p_affected_set_hash bytea, p_idempotency_key text, p_request_hash bytea,
  p_type_key text, p_display_name text, p_manufacturer text, p_model text,
  p_serial_number text, p_asset_tag text, p_parent_equipment_id uuid,
  p_specifications jsonb, p_copy_ports boolean, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM physical.consume_connectivity_clearance(
    p_tenant_id, p_principal_id, p_clearance_id, 'EQUIPMENT', p_id,
    'REPLACE', p_expected_version, p_operation_id, p_affected_set_hash);
  RETURN physical.replace_equipment(p_tenant_id, p_principal_id, p_request_id,
    p_id, p_expected_version, p_idempotency_key, p_request_hash, p_type_key,
    p_display_name, p_manufacturer, p_model, p_serial_number, p_asset_tag,
    p_parent_equipment_id, p_specifications, p_copy_ports, p_reason);
END
$$;
ALTER FUNCTION physical.coordinated_equipment_replacement(uuid, uuid, text, uuid, bigint,
  uuid, uuid, bytea, text, bytea, text, text, text, text, text, text, uuid, jsonb, boolean, text)
  OWNER TO fm_d04_command_owner;

CREATE FUNCTION physical.coordinated_port_replacement(
  p_tenant_id uuid, p_principal_id uuid, p_request_id text, p_id uuid,
  p_expected_version bigint, p_clearance_id uuid, p_operation_id uuid,
  p_affected_set_hash bytea, p_idempotency_key text, p_request_hash bytea,
  p_equipment_id uuid, p_port_key text, p_label text, p_port_type text,
  p_connector text, p_direction text, p_fiber_mode text,
  p_wavelength_nm integer, p_reach_m integer, p_optical_provenance text, p_reason text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM physical.consume_connectivity_clearance(
    p_tenant_id, p_principal_id, p_clearance_id, 'PORT', p_id,
    'REPLACE', p_expected_version, p_operation_id, p_affected_set_hash);
  RETURN physical.replace_port(p_tenant_id, p_principal_id, p_request_id,
    p_id, p_expected_version, p_idempotency_key, p_request_hash, p_equipment_id,
    p_port_key, p_label, p_port_type, p_connector, p_direction, p_fiber_mode,
    p_wavelength_nm, p_reach_m, p_optical_provenance, p_reason);
END
$$;
ALTER FUNCTION physical.coordinated_port_replacement(uuid, uuid, text, uuid, bigint,
  uuid, uuid, bytea, text, bytea, uuid, text, text, text, text, text, text, integer, integer, text, text)
  OWNER TO fm_d04_command_owner;

-- Public D04 caller functions; no table ACL is granted to runtime roles.
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical._equipment_json(physical.equipment),
  physical._port_json(physical.physical_port),
  physical._assert_specifications(jsonb),
  physical.validate_port_for_connectivity(uuid, uuid, uuid, bigint),
  physical.mark_connectivity_reference(uuid, uuid, text, uuid, bigint, text),
  physical.coordinated_equipment_lifecycle(uuid, uuid, text, uuid, bigint, text, uuid, text, uuid, bytea),
  physical.coordinated_equipment_installation(uuid, uuid, text, uuid, bigint, uuid, text, uuid, bytea, text, bytea, uuid, timestamptz, text),
  physical.coordinated_port_lifecycle(uuid, uuid, text, uuid, bigint, text, uuid, text, uuid, bytea),
  physical.coordinated_equipment_replacement(uuid, uuid, text, uuid, bigint, uuid, uuid, bytea, text, bytea, text, text, text, text, text, text, uuid, jsonb, boolean, text),
  physical.coordinated_port_replacement(uuid, uuid, text, uuid, bigint, uuid, uuid, bytea, text, bytea, uuid, text, text, text, text, text, text, integer, integer, text, text)
  FROM PUBLIC, fm_d04_runtime, fm_api_login;
GRANT EXECUTE ON FUNCTION physical._equipment_json(physical.equipment),
  physical._port_json(physical.physical_port) TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.consume_connectivity_clearance(uuid, uuid, uuid, text, uuid, text, bigint, uuid, bytea)
  TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION physical.list_equipment_types(uuid, uuid),
  physical.list_equipment(uuid, uuid, text, text, text, uuid, uuid, integer, uuid),
  physical.get_equipment(uuid, uuid, uuid), physical.list_equipment_installations(uuid, uuid, uuid),
  physical.create_equipment(uuid, uuid, text, text, bytea, text, text, text, text, text, text, uuid, jsonb),
  physical.update_equipment(uuid, uuid, text, uuid, bigint, text, text, text, text, text, uuid, jsonb),
  physical.change_equipment_lifecycle(uuid, uuid, text, uuid, bigint, text, bytea, text),
  physical.install_equipment(uuid, uuid, text, uuid, bigint, text, bytea, uuid, timestamptz, text),
  physical.remove_equipment(uuid, uuid, text, uuid, bigint, text, bytea, text),
  physical.replace_equipment(uuid, uuid, text, uuid, bigint, text, bytea, text, text, text, text, text, text, uuid, jsonb, boolean, text),
  physical.list_ports(uuid, uuid, uuid), physical.get_port(uuid, uuid, uuid),
  physical.create_port(uuid, uuid, text, uuid, text, bytea, text, text, text, text, text, text, integer, integer, text),
  physical.update_port(uuid, uuid, text, uuid, bigint, text, text, text, text, text, text, integer, integer, text),
  physical.change_port_lifecycle(uuid, uuid, text, uuid, bigint, text, bytea, text),
  physical.replace_port(uuid, uuid, text, uuid, bigint, text, bytea, uuid, text, text, text, text, text, text, integer, integer, text, text)
  TO fm_d04_runtime;
RESET ROLE;

REVOKE CREATE ON SCHEMA physical FROM fm_d04_command_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
