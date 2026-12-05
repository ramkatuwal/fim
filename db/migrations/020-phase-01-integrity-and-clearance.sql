-- Up Migration
GRANT CREATE ON SCHEMA physical TO fm_d04_command_owner;
CREATE TABLE physical.connectivity_clearance (
  tenant_id uuid NOT NULL,
  clearance_id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  target_kind text NOT NULL CHECK (target_kind IN ('SITE', 'LOCATION', 'SUPPORT_ASSET', 'EQUIPMENT', 'PORT')),
  target_id uuid NOT NULL,
  site_id uuid,
  location_id uuid,
  support_asset_id uuid,
  equipment_id uuid,
  port_id uuid,
  actor_principal_id uuid NOT NULL,
  operation text NOT NULL CHECK (operation IN ('RETIRE', 'REPLACE', 'MOVE', 'REMOVE', 'ATTRIBUTE_CHANGE')),
  expected_target_version bigint NOT NULL CHECK (expected_target_version > 0),
  operation_id uuid NOT NULL,
  affected_set_hash bytea NOT NULL CHECK (octet_length(affected_set_hash) = 32),
  transaction_id xid8 NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  consumed_by_ref uuid,
  PRIMARY KEY (tenant_id, clearance_id),
  UNIQUE (tenant_id, operation_id, target_kind, target_id, operation),
  FOREIGN KEY (tenant_id, site_id) REFERENCES physical.site(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, location_id) REFERENCES physical.location(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, support_asset_id) REFERENCES physical.support_asset(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, equipment_id) REFERENCES physical.equipment(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, port_id) REFERENCES physical.physical_port(tenant_id, id) ON DELETE RESTRICT,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '60 seconds'),
  CHECK ((consumed_at IS NULL) = (consumed_by_ref IS NULL)),
  CHECK (
    (target_kind = 'SITE' AND site_id = target_id AND location_id IS NULL AND support_asset_id IS NULL AND equipment_id IS NULL AND port_id IS NULL) OR
    (target_kind = 'LOCATION' AND site_id IS NULL AND location_id = target_id AND support_asset_id IS NULL AND equipment_id IS NULL AND port_id IS NULL) OR
    (target_kind = 'SUPPORT_ASSET' AND site_id IS NULL AND location_id IS NULL AND support_asset_id = target_id AND equipment_id IS NULL AND port_id IS NULL) OR
    (target_kind = 'EQUIPMENT' AND site_id IS NULL AND location_id IS NULL AND support_asset_id IS NULL AND equipment_id = target_id AND port_id IS NULL) OR
    (target_kind = 'PORT' AND site_id IS NULL AND location_id IS NULL AND support_asset_id IS NULL AND equipment_id IS NULL AND port_id = target_id)
  )
);

ALTER TABLE physical.connectivity_clearance ENABLE ROW LEVEL SECURITY;
ALTER TABLE physical.connectivity_clearance FORCE ROW LEVEL SECURITY;
CREATE POLICY connectivity_clearance_tenant_policy ON physical.connectivity_clearance
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE INDEX connectivity_clearance_expiry_idx
  ON physical.connectivity_clearance(tenant_id, expires_at) WHERE consumed_at IS NULL;

GRANT SELECT, INSERT, UPDATE ON physical.connectivity_clearance TO fm_d04_command_owner;
REVOKE ALL ON physical.connectivity_clearance FROM PUBLIC, fm_api_login, fm_d03_runtime, fm_d04_runtime;

CREATE FUNCTION physical.guard_referenceable_update() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  v_old jsonb;
  v_new jsonb;
  v_tenant_id uuid;
  v_target_id uuid;
  v_row_version bigint;
  v_clearance_id uuid;
  v_actor_id uuid;
  v_operation text;
  v_operation_id uuid;
  v_affected_hash bytea;
  v_sensitive_change boolean := false;
  v_index integer;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.connectivity_state <> 'UNREFERENCED' AND
       NULLIF(current_setting('app.d04_internal_operation', true), '') IS DISTINCT FROM 'MARK_REFERENCE' THEN
      RAISE EXCEPTION 'new assets must begin unreferenced' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  v_old := pg_catalog.to_jsonb(OLD);
  v_new := pg_catalog.to_jsonb(NEW);
  v_tenant_id := (v_old ->> 'tenant_id')::uuid;
  v_target_id := (v_old ->> TG_ARGV[1])::uuid;
  v_row_version := (v_old ->> 'row_version')::bigint;
  IF OLD.connectivity_state = 'REFERENCEABLE' AND NEW.connectivity_state <> 'REFERENCEABLE' THEN
    RAISE EXCEPTION 'connectivity reference state is permanent' USING ERRCODE = '42501';
  END IF;
  IF OLD.connectivity_state = 'UNREFERENCED' AND NEW.connectivity_state = 'REFERENCEABLE' AND
     NULLIF(current_setting('app.d04_internal_operation', true), '') IS DISTINCT FROM 'MARK_REFERENCE' THEN
    RAISE EXCEPTION 'connectivity reference state is owner-contract controlled' USING ERRCODE = '42501';
  END IF;
  IF OLD.connectivity_state <> 'REFERENCEABLE' THEN
    RETURN NEW;
  END IF;

  FOR v_index IN 2..(TG_NARGS - 1) LOOP
    IF v_old -> TG_ARGV[v_index] IS DISTINCT FROM v_new -> TG_ARGV[v_index] THEN
      v_sensitive_change := true;
      EXIT;
    END IF;
  END LOOP;
  IF NOT v_sensitive_change THEN
    RETURN NEW;
  END IF;

  BEGIN
    v_clearance_id := NULLIF(current_setting('app.d04_clearance_id', true), '')::uuid;
    v_actor_id := NULLIF(current_setting('app.principal_id', true), '')::uuid;
    v_operation := NULLIF(current_setting('app.d04_operation', true), '');
    v_operation_id := NULLIF(current_setting('app.d04_operation_id', true), '')::uuid;
    v_affected_hash := CASE
      WHEN NULLIF(current_setting('app.d04_affected_set_hash', true), '') IS NULL THEN NULL
      ELSE pg_catalog.decode(current_setting('app.d04_affected_set_hash', true), 'hex') END;
  EXCEPTION WHEN SQLSTATE '22P02' THEN
    RAISE EXCEPTION 'connectivity-sensitive update requires coordinated D05 clearance' USING ERRCODE = '42501';
  END;

  IF v_clearance_id IS NULL OR v_actor_id IS NULL OR v_operation IS NULL OR
     v_operation_id IS NULL OR v_affected_hash IS NULL OR NOT EXISTS (
       SELECT 1 FROM physical.connectivity_clearance AS c
        WHERE c.tenant_id = v_tenant_id AND c.clearance_id = v_clearance_id
          AND c.target_kind = TG_ARGV[0] AND c.target_id = v_target_id
          AND c.actor_principal_id = v_actor_id
          AND c.operation = v_operation AND c.expected_target_version = v_row_version
          AND c.operation_id = v_operation_id AND c.affected_set_hash = v_affected_hash
          AND c.transaction_id = pg_current_xact_id() AND c.expires_at > clock_timestamp()
          AND c.consumed_at IS NOT NULL
     ) THEN
    RAISE EXCEPTION 'connectivity-sensitive update requires coordinated D05 clearance' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_referenceable_update() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_referenceable_update() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_referenceable_update() TO fm_schema_owner;
RESET ROLE;

CREATE TRIGGER site_referenceable_guard
BEFORE INSERT OR UPDATE ON physical.site FOR EACH ROW
EXECUTE FUNCTION physical.guard_referenceable_update('SITE', 'id', 'status', 'place_id', 'boundary');
CREATE TRIGGER location_referenceable_guard
BEFORE INSERT OR UPDATE ON physical.location FOR EACH ROW
EXECUTE FUNCTION physical.guard_referenceable_update('LOCATION', 'id', 'status', 'site_id', 'parent_location_id', 'centroid', 'boundary');
CREATE TRIGGER support_asset_referenceable_guard
BEFORE INSERT OR UPDATE ON physical.support_asset FOR EACH ROW
EXECUTE FUNCTION physical.guard_referenceable_update('SUPPORT_ASSET', 'id', 'status', 'site_id', 'parent_support_asset_id', 'support_type', 'geometry');
CREATE TRIGGER equipment_referenceable_guard
BEFORE INSERT OR UPDATE ON physical.equipment FOR EACH ROW
EXECUTE FUNCTION physical.guard_referenceable_update('EQUIPMENT', 'id', 'lifecycle', 'parent_equipment_id');
CREATE TRIGGER port_referenceable_guard
BEFORE INSERT OR UPDATE ON physical.physical_port FOR EACH ROW
EXECUTE FUNCTION physical.guard_referenceable_update('PORT', 'id', 'lifecycle', 'equipment_id', 'port_type', 'connector', 'direction', 'fiber_mode', 'wavelength_nm', 'reach_m');

CREATE FUNCTION physical.guard_installation_integrity() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  v_equipment_lifecycle text;
  v_equipment_state text;
  v_equipment_version bigint;
  v_location_status text;
  v_site_status text;
  v_clearance_id uuid;
  v_actor_id uuid;
  v_operation text;
  v_operation_id uuid;
  v_affected_hash bytea;
BEGIN
  SELECT e.lifecycle, e.connectivity_state, e.row_version
    INTO v_equipment_lifecycle, v_equipment_state, v_equipment_version
    FROM physical.equipment AS e
   WHERE e.tenant_id = NEW.tenant_id AND e.id = NEW.equipment_id
   FOR UPDATE;
  IF NOT FOUND OR v_equipment_lifecycle IN ('RETIRED', 'REPLACED') THEN
    RAISE EXCEPTION 'equipment is unavailable for installation' USING ERRCODE = '23514';
  END IF;
  SELECT l.status, s.status INTO v_location_status, v_site_status
    FROM physical.location AS l
    JOIN physical.site AS s ON s.tenant_id = l.tenant_id AND s.id = l.site_id
   WHERE l.tenant_id = NEW.tenant_id AND l.id = NEW.location_id;
  IF NOT FOUND OR v_location_status <> 'ACTIVE' OR v_site_status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'installation location is unavailable' USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.equipment_id <> OLD.equipment_id THEN
    RAISE EXCEPTION 'installation equipment identity is immutable' USING ERRCODE = '23514';
  END IF;

  IF v_equipment_state = 'REFERENCEABLE' THEN
    BEGIN
      v_clearance_id := NULLIF(current_setting('app.d04_clearance_id', true), '')::uuid;
      v_actor_id := NULLIF(current_setting('app.principal_id', true), '')::uuid;
      v_operation := NULLIF(current_setting('app.d04_operation', true), '');
      v_operation_id := NULLIF(current_setting('app.d04_operation_id', true), '')::uuid;
      v_affected_hash := CASE
        WHEN NULLIF(current_setting('app.d04_affected_set_hash', true), '') IS NULL THEN NULL
        ELSE pg_catalog.decode(current_setting('app.d04_affected_set_hash', true), 'hex') END;
    EXCEPTION WHEN SQLSTATE '22P02' THEN
      RAISE EXCEPTION 'installation change requires coordinated D05 clearance' USING ERRCODE = '42501';
    END;
    IF v_clearance_id IS NULL OR v_actor_id IS NULL OR v_operation NOT IN ('MOVE', 'REMOVE') OR
       v_operation_id IS NULL OR v_affected_hash IS NULL OR NOT EXISTS (
         SELECT 1 FROM physical.connectivity_clearance AS c
          WHERE c.tenant_id = NEW.tenant_id AND c.clearance_id = v_clearance_id
            AND c.target_kind = 'EQUIPMENT' AND c.target_id = NEW.equipment_id
            AND c.actor_principal_id = v_actor_id
            AND c.operation = v_operation AND c.expected_target_version = v_equipment_version
            AND c.operation_id = v_operation_id AND c.affected_set_hash = v_affected_hash
            AND c.transaction_id = pg_current_xact_id() AND c.expires_at > clock_timestamp()
            AND c.consumed_at IS NOT NULL
       ) THEN
      RAISE EXCEPTION 'installation change requires coordinated D05 clearance' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_installation_integrity() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_installation_integrity() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_installation_integrity() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER equipment_installation_integrity_guard
BEFORE INSERT OR UPDATE ON physical.equipment_installation
FOR EACH ROW EXECUTE FUNCTION physical.guard_installation_integrity();

CREATE FUNCTION physical.guard_installation_overlap() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM physical.equipment_installation AS i
     WHERE i.tenant_id = NEW.tenant_id AND i.equipment_id = NEW.equipment_id
       AND i.installation_id <> NEW.installation_id
       AND tstzrange(i.installed_at, COALESCE(i.removed_at, 'infinity'::timestamptz), '[)') &&
           tstzrange(NEW.installed_at, COALESCE(NEW.removed_at, 'infinity'::timestamptz), '[)')
  ) THEN
    RAISE EXCEPTION 'equipment installation intervals overlap' USING ERRCODE = '23P01';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_installation_overlap() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_installation_overlap() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_installation_overlap() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER equipment_installation_overlap_guard
BEFORE INSERT OR UPDATE ON physical.equipment_installation
FOR EACH ROW EXECUTE FUNCTION physical.guard_installation_overlap();

CREATE FUNCTION physical.guard_location_hierarchy() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  v_site_status text;
  v_parent_site uuid;
  v_parent_status text;
  v_parent_depth integer := 0;
  v_descendant_depth integer := 0;
  v_cycle boolean := false;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.site_id <> OLD.site_id THEN
    RAISE EXCEPTION 'location site identity is immutable' USING ERRCODE = '23514';
  END IF;
  SELECT status INTO v_site_status FROM physical.site
   WHERE tenant_id = NEW.tenant_id AND id = NEW.site_id;
  IF NOT FOUND OR v_site_status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'location site is unavailable' USING ERRCODE = '23514';
  END IF;
  IF NEW.parent_location_id IS NOT NULL THEN
    SELECT site_id, status INTO v_parent_site, v_parent_status
      FROM physical.location WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_location_id;
    IF NOT FOUND OR v_parent_site <> NEW.site_id OR v_parent_status <> 'ACTIVE' THEN
      RAISE EXCEPTION 'location parent must be active in the same site' USING ERRCODE = '23514';
    END IF;
    WITH RECURSIVE ancestors(id, parent_id, depth, path, cyclic) AS (
      SELECT l.id, l.parent_location_id, 1, ARRAY[l.id], false
        FROM physical.location AS l
       WHERE l.tenant_id = NEW.tenant_id AND l.id = NEW.parent_location_id
      UNION ALL
      SELECT l.id, l.parent_location_id, a.depth + 1, a.path || l.id, l.id = ANY(a.path)
        FROM ancestors AS a
        JOIN physical.location AS l ON l.tenant_id = NEW.tenant_id AND l.id = a.parent_id
       WHERE a.parent_id IS NOT NULL AND a.depth <= 12 AND NOT a.cyclic
    )
    SELECT COALESCE(max(depth), 0), COALESCE(bool_or(id = NEW.id OR cyclic), false)
      INTO v_parent_depth, v_cycle FROM ancestors;
    IF v_cycle THEN
      RAISE EXCEPTION 'location hierarchy cannot contain a cycle' USING ERRCODE = '23514';
    END IF;
  END IF;

  WITH RECURSIVE descendants(id, depth, path, cyclic) AS (
    SELECT NEW.id, 0, ARRAY[NEW.id], false
    UNION ALL
    SELECT child.id, d.depth + 1, d.path || child.id, child.id = ANY(d.path)
      FROM descendants AS d
      JOIN physical.location AS child ON child.tenant_id = NEW.tenant_id AND child.parent_location_id = d.id
     WHERE d.depth < 13 AND NOT d.cyclic
  )
  SELECT COALESCE(max(depth), 0), COALESCE(bool_or(cyclic), false)
    INTO v_descendant_depth, v_cycle FROM descendants;
  IF v_cycle OR v_parent_depth + 1 + v_descendant_depth > 12 THEN
    RAISE EXCEPTION 'location hierarchy exceeds the maximum depth or contains a cycle' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_location_hierarchy() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_location_hierarchy() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_location_hierarchy() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER location_hierarchy_guard
BEFORE INSERT OR UPDATE OF parent_location_id, site_id ON physical.location
FOR EACH ROW EXECUTE FUNCTION physical.guard_location_hierarchy();

CREATE FUNCTION physical.guard_support_asset_hierarchy() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  v_site_status text;
  v_parent_site uuid;
  v_parent_status text;
  v_parent_depth integer := 0;
  v_descendant_depth integer := 0;
  v_cycle boolean := false;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.site_id <> OLD.site_id THEN
    RAISE EXCEPTION 'support-asset site identity is immutable' USING ERRCODE = '23514';
  END IF;
  SELECT status INTO v_site_status FROM physical.site
   WHERE tenant_id = NEW.tenant_id AND id = NEW.site_id;
  IF NOT FOUND OR v_site_status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'support-asset site is unavailable' USING ERRCODE = '23514';
  END IF;
  IF NEW.parent_support_asset_id IS NOT NULL THEN
    SELECT site_id, status INTO v_parent_site, v_parent_status
      FROM physical.support_asset WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_support_asset_id;
    IF NOT FOUND OR v_parent_site <> NEW.site_id OR v_parent_status <> 'ACTIVE' THEN
      RAISE EXCEPTION 'support-asset parent must be active in the same site' USING ERRCODE = '23514';
    END IF;
    WITH RECURSIVE ancestors(id, parent_id, depth, path, cyclic) AS (
      SELECT a.id, a.parent_support_asset_id, 1, ARRAY[a.id], false
        FROM physical.support_asset AS a
       WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.parent_support_asset_id
      UNION ALL
      SELECT a.id, a.parent_support_asset_id, parent.depth + 1, parent.path || a.id,
             a.id = ANY(parent.path)
        FROM ancestors AS parent
        JOIN physical.support_asset AS a
          ON a.tenant_id = NEW.tenant_id AND a.id = parent.parent_id
       WHERE parent.parent_id IS NOT NULL AND parent.depth <= 12 AND NOT parent.cyclic
    )
    SELECT COALESCE(max(depth), 0), COALESCE(bool_or(id = NEW.id OR cyclic), false)
      INTO v_parent_depth, v_cycle FROM ancestors;
    IF v_cycle THEN
      RAISE EXCEPTION 'support-asset hierarchy cannot contain a cycle' USING ERRCODE = '23514';
    END IF;
  END IF;

  WITH RECURSIVE descendants(id, depth, path, cyclic) AS (
    SELECT NEW.id, 0, ARRAY[NEW.id], false
    UNION ALL
    SELECT child.id, d.depth + 1, d.path || child.id, child.id = ANY(d.path)
      FROM descendants AS d
      JOIN physical.support_asset AS child
        ON child.tenant_id = NEW.tenant_id AND child.parent_support_asset_id = d.id
     WHERE d.depth < 13 AND NOT d.cyclic
  )
  SELECT COALESCE(max(depth), 0), COALESCE(bool_or(cyclic), false)
    INTO v_descendant_depth, v_cycle FROM descendants;
  IF v_cycle OR v_parent_depth + 1 + v_descendant_depth > 12 THEN
    RAISE EXCEPTION 'support-asset hierarchy exceeds the maximum depth or contains a cycle' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_support_asset_hierarchy() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_support_asset_hierarchy() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_support_asset_hierarchy() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER support_asset_hierarchy_guard
BEFORE INSERT OR UPDATE OF parent_support_asset_id, site_id ON physical.support_asset
FOR EACH ROW EXECUTE FUNCTION physical.guard_support_asset_hierarchy();

CREATE FUNCTION physical.guard_equipment_parent() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  v_cycle boolean;
  v_parent_lifecycle text;
BEGIN
  IF NEW.parent_equipment_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT lifecycle INTO v_parent_lifecycle FROM physical.equipment
   WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_equipment_id;
  IF NOT FOUND OR v_parent_lifecycle IN ('RETIRED', 'REPLACED') THEN
    RAISE EXCEPTION 'equipment parent is unavailable' USING ERRCODE = '23514';
  END IF;
  WITH RECURSIVE ancestors(id, parent_id, path, cyclic) AS (
    SELECT e.id, e.parent_equipment_id, ARRAY[e.id], false
      FROM physical.equipment AS e
     WHERE e.tenant_id = NEW.tenant_id AND e.id = NEW.parent_equipment_id
    UNION ALL
    SELECT e.id, e.parent_equipment_id, a.path || e.id, e.id = ANY(a.path)
      FROM ancestors AS a
      JOIN physical.equipment AS e ON e.tenant_id = NEW.tenant_id AND e.id = a.parent_id
     WHERE a.parent_id IS NOT NULL AND NOT a.cyclic
  )
  SELECT COALESCE(bool_or(id = NEW.id OR cyclic), false) INTO v_cycle FROM ancestors;
  IF v_cycle THEN
    RAISE EXCEPTION 'equipment hierarchy cannot contain a cycle' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_equipment_parent() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_equipment_parent() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_equipment_parent() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER equipment_parent_guard
BEFORE INSERT OR UPDATE OF parent_equipment_id ON physical.equipment
FOR EACH ROW EXECUTE FUNCTION physical.guard_equipment_parent();

CREATE FUNCTION physical.guard_site_retirement() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.status = 'RETIRED' AND OLD.status <> 'RETIRED' AND (
    EXISTS (SELECT 1 FROM physical.location AS l WHERE l.tenant_id = NEW.tenant_id AND l.site_id = NEW.id AND l.status <> 'RETIRED') OR
    EXISTS (SELECT 1 FROM physical.support_asset AS a WHERE a.tenant_id = NEW.tenant_id AND a.site_id = NEW.id AND a.status <> 'RETIRED') OR
    EXISTS (
      SELECT 1 FROM physical.equipment_installation AS i
      JOIN physical.location AS l ON l.tenant_id = i.tenant_id AND l.id = i.location_id
      WHERE i.tenant_id = NEW.tenant_id AND l.site_id = NEW.id AND i.removed_at IS NULL
    )
  ) THEN
    RAISE EXCEPTION 'site cannot be retired while active inventory remains' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_site_retirement() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_site_retirement() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_site_retirement() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER site_retirement_guard
BEFORE UPDATE OF status ON physical.site
FOR EACH ROW EXECUTE FUNCTION physical.guard_site_retirement();

CREATE FUNCTION physical.guard_location_retirement() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.status = 'RETIRED' AND OLD.status <> 'RETIRED' AND (
    EXISTS (SELECT 1 FROM physical.location AS child
            WHERE child.tenant_id = NEW.tenant_id AND child.parent_location_id = NEW.id AND child.status <> 'RETIRED') OR
    EXISTS (SELECT 1 FROM physical.equipment_installation AS i
            WHERE i.tenant_id = NEW.tenant_id AND i.location_id = NEW.id AND i.removed_at IS NULL)
  ) THEN
    RAISE EXCEPTION 'location cannot be retired while active inventory remains' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_location_retirement() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_location_retirement() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_location_retirement() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER location_retirement_guard
BEFORE UPDATE OF status ON physical.location
FOR EACH ROW EXECUTE FUNCTION physical.guard_location_retirement();

CREATE FUNCTION physical.guard_support_asset_retirement() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.status = 'RETIRED' AND OLD.status <> 'RETIRED' AND EXISTS (
    SELECT 1 FROM physical.support_asset AS child
     WHERE child.tenant_id = NEW.tenant_id
       AND child.parent_support_asset_id = NEW.id
       AND child.status <> 'RETIRED'
  ) THEN
    RAISE EXCEPTION 'support asset cannot be retired while active children remain' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_support_asset_retirement() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_support_asset_retirement() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_support_asset_retirement() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER support_asset_retirement_guard
BEFORE UPDATE OF status ON physical.support_asset
FOR EACH ROW EXECUTE FUNCTION physical.guard_support_asset_retirement();

CREATE FUNCTION physical.guard_equipment_lifecycle() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.equipment_type_key <> OLD.equipment_type_key OR NEW.equipment_type_version <> OLD.equipment_type_version THEN
    RAISE EXCEPTION 'equipment type is immutable; create a replacement identity' USING ERRCODE = '23514';
  END IF;
  IF OLD.lifecycle = 'REPLACED' AND NEW.lifecycle <> 'REPLACED' THEN
    RAISE EXCEPTION 'replaced equipment lifecycle is terminal' USING ERRCODE = '23514';
  END IF;
  IF NEW.lifecycle IN ('RETIRED', 'REPLACED') AND EXISTS (
    SELECT 1 FROM physical.equipment_installation AS i
     WHERE i.tenant_id = NEW.tenant_id AND i.equipment_id = NEW.id AND i.removed_at IS NULL
  ) THEN
    RAISE EXCEPTION 'installed equipment must be removed before retirement or replacement' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION physical.guard_equipment_lifecycle() OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.guard_equipment_lifecycle() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION physical.guard_equipment_lifecycle() TO fm_schema_owner;
RESET ROLE;
CREATE TRIGGER equipment_lifecycle_guard
BEFORE UPDATE OF lifecycle, equipment_type_key, equipment_type_version ON physical.equipment
FOR EACH ROW EXECUTE FUNCTION physical.guard_equipment_lifecycle();

-- Forward-only migration: recovery uses restore or a reviewed forward fix.

CREATE FUNCTION physical.register_connectivity_clearance(
  p_tenant_id uuid,
  p_actor_id uuid,
  p_target_kind text,
  p_target_id uuid,
  p_operation text,
  p_expected_version bigint,
  p_operation_id uuid,
  p_affected_set_hash bytea,
  p_expires_at timestamptz
) RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_context_tenant uuid;
  v_context_principal uuid;
  v_permission_key text;
  v_row_version bigint;
  v_connectivity_state text;
  v_now timestamptz := clock_timestamp();
  v_clearance_id uuid := extensions.gen_random_uuid();
  v_operation_allowed boolean;
BEGIN
  v_context_tenant := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
  v_context_principal := NULLIF(current_setting('app.principal_id', true), '')::uuid;
  IF p_tenant_id IS NULL OR p_actor_id IS NULL OR p_target_id IS NULL OR p_operation_id IS NULL OR
     p_tenant_id IS DISTINCT FROM v_context_tenant OR p_actor_id IS DISTINCT FROM v_context_principal OR
     p_affected_set_hash IS NULL OR octet_length(p_affected_set_hash) <> 32 OR
     p_expected_version IS NULL OR p_expected_version < 1 OR
     p_expires_at IS NULL OR p_expires_at <= v_now OR p_expires_at > v_now + interval '60 seconds' THEN
    RAISE EXCEPTION 'connectivity clearance request is invalid' USING ERRCODE = '42501';
  END IF;

  v_permission_key := CASE p_target_kind
    WHEN 'SITE' THEN CASE WHEN p_operation = 'RETIRE' THEN 'site.lifecycle' ELSE 'site.update' END
    WHEN 'LOCATION' THEN CASE WHEN p_operation = 'RETIRE' THEN 'location.lifecycle' ELSE 'location.update' END
    WHEN 'SUPPORT_ASSET' THEN CASE WHEN p_operation = 'RETIRE' THEN 'support_asset.lifecycle' ELSE 'support_asset.update' END
    WHEN 'EQUIPMENT' THEN CASE
      WHEN p_operation = 'REPLACE' THEN 'equipment.replace'
      WHEN p_operation IN ('MOVE', 'REMOVE') THEN 'equipment.install'
      WHEN p_operation = 'RETIRE' THEN 'equipment.lifecycle'
      ELSE 'equipment.update' END
    WHEN 'PORT' THEN CASE
      WHEN p_operation = 'REPLACE' THEN 'physical_port.replace'
      WHEN p_operation = 'RETIRE' THEN 'physical_port.lifecycle'
      ELSE 'physical_port.update' END
    ELSE NULL
  END;
  v_operation_allowed := CASE p_target_kind
    WHEN 'SITE' THEN p_operation IN ('RETIRE', 'ATTRIBUTE_CHANGE')
    WHEN 'LOCATION' THEN p_operation IN ('RETIRE', 'MOVE', 'ATTRIBUTE_CHANGE')
    WHEN 'SUPPORT_ASSET' THEN p_operation IN ('RETIRE', 'MOVE', 'ATTRIBUTE_CHANGE')
    WHEN 'EQUIPMENT' THEN p_operation IN ('RETIRE', 'REPLACE', 'MOVE', 'REMOVE', 'ATTRIBUTE_CHANGE')
    WHEN 'PORT' THEN p_operation IN ('RETIRE', 'REPLACE', 'ATTRIBUTE_CHANGE')
    ELSE false
  END;
  IF NOT v_operation_allowed OR v_permission_key IS NULL OR
     NOT access.authorize_tenant_permission(p_tenant_id, p_actor_id, v_permission_key) THEN
    RAISE EXCEPTION 'connectivity clearance is not authorized' USING ERRCODE = '42501';
  END IF;

  CASE p_target_kind
    WHEN 'SITE' THEN
      SELECT row_version, connectivity_state INTO v_row_version, v_connectivity_state
        FROM physical.site WHERE tenant_id = p_tenant_id AND id = p_target_id FOR UPDATE;
    WHEN 'LOCATION' THEN
      SELECT row_version, connectivity_state INTO v_row_version, v_connectivity_state
        FROM physical.location WHERE tenant_id = p_tenant_id AND id = p_target_id FOR UPDATE;
    WHEN 'SUPPORT_ASSET' THEN
      SELECT row_version, connectivity_state INTO v_row_version, v_connectivity_state
        FROM physical.support_asset WHERE tenant_id = p_tenant_id AND id = p_target_id FOR UPDATE;
    WHEN 'EQUIPMENT' THEN
      SELECT row_version, connectivity_state INTO v_row_version, v_connectivity_state
        FROM physical.equipment WHERE tenant_id = p_tenant_id AND id = p_target_id FOR UPDATE;
    WHEN 'PORT' THEN
      SELECT row_version, connectivity_state INTO v_row_version, v_connectivity_state
        FROM physical.physical_port WHERE tenant_id = p_tenant_id AND id = p_target_id FOR UPDATE;
    ELSE
      RAISE EXCEPTION 'connectivity clearance target is invalid' USING ERRCODE = '42501';
  END CASE;

  IF NOT FOUND OR v_connectivity_state IS DISTINCT FROM 'REFERENCEABLE' THEN
    RAISE EXCEPTION 'connectivity clearance target is unavailable' USING ERRCODE = '42501';
  END IF;
  IF v_row_version <> p_expected_version THEN
    RAISE EXCEPTION 'connectivity clearance target version is stale' USING ERRCODE = '40001';
  END IF;

  INSERT INTO physical.connectivity_clearance(
    tenant_id, clearance_id, target_kind, target_id,
    site_id, location_id, support_asset_id, equipment_id, port_id,
    actor_principal_id, operation, expected_target_version, operation_id,
    affected_set_hash, transaction_id, issued_at, expires_at
  ) VALUES (
    p_tenant_id, v_clearance_id, p_target_kind, p_target_id,
    CASE WHEN p_target_kind = 'SITE' THEN p_target_id END,
    CASE WHEN p_target_kind = 'LOCATION' THEN p_target_id END,
    CASE WHEN p_target_kind = 'SUPPORT_ASSET' THEN p_target_id END,
    CASE WHEN p_target_kind = 'EQUIPMENT' THEN p_target_id END,
    CASE WHEN p_target_kind = 'PORT' THEN p_target_id END,
    p_actor_id, p_operation, p_expected_version, p_operation_id,
    p_affected_set_hash, pg_current_xact_id(), v_now, p_expires_at
  );
  RETURN v_clearance_id;
END
$$;
ALTER FUNCTION physical.register_connectivity_clearance(uuid, uuid, text, uuid, text, bigint, uuid, bytea, timestamptz)
  OWNER TO fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.register_connectivity_clearance(uuid, uuid, text, uuid, text, bigint, uuid, bytea, timestamptz)
  FROM PUBLIC;
RESET ROLE;

CREATE FUNCTION physical.consume_connectivity_clearance(
  p_tenant_id uuid,
  p_actor_id uuid,
  p_clearance_id uuid,
  p_target_kind text,
  p_target_id uuid,
  p_operation text,
  p_expected_version bigint,
  p_operation_id uuid,
  p_affected_set_hash bytea
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_context_tenant uuid;
  v_context_principal uuid;
  v_clearance physical.connectivity_clearance%ROWTYPE;
  v_permission_key text;
  v_now timestamptz := clock_timestamp();
  v_operation_allowed boolean;
BEGIN
  v_context_tenant := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
  v_context_principal := NULLIF(current_setting('app.principal_id', true), '')::uuid;
  IF p_tenant_id IS NULL OR p_actor_id IS NULL OR
     p_tenant_id IS DISTINCT FROM v_context_tenant OR p_actor_id IS DISTINCT FROM v_context_principal OR
     p_affected_set_hash IS NULL OR octet_length(p_affected_set_hash) <> 32 THEN
    RAISE EXCEPTION 'connectivity clearance context is invalid' USING ERRCODE = '42501';
  END IF;

  v_permission_key := CASE p_target_kind
    WHEN 'SITE' THEN CASE WHEN p_operation = 'RETIRE' THEN 'site.lifecycle' ELSE 'site.update' END
    WHEN 'LOCATION' THEN CASE WHEN p_operation = 'RETIRE' THEN 'location.lifecycle' ELSE 'location.update' END
    WHEN 'SUPPORT_ASSET' THEN CASE WHEN p_operation = 'RETIRE' THEN 'support_asset.lifecycle' ELSE 'support_asset.update' END
    WHEN 'EQUIPMENT' THEN CASE
      WHEN p_operation = 'REPLACE' THEN 'equipment.replace'
      WHEN p_operation IN ('MOVE', 'REMOVE') THEN 'equipment.install'
      WHEN p_operation = 'RETIRE' THEN 'equipment.lifecycle'
      ELSE 'equipment.update' END
    WHEN 'PORT' THEN CASE
      WHEN p_operation = 'REPLACE' THEN 'physical_port.replace'
      WHEN p_operation = 'RETIRE' THEN 'physical_port.lifecycle'
      ELSE 'physical_port.update' END
    ELSE NULL
  END;
  v_operation_allowed := CASE p_target_kind
    WHEN 'SITE' THEN p_operation IN ('RETIRE', 'ATTRIBUTE_CHANGE')
    WHEN 'LOCATION' THEN p_operation IN ('RETIRE', 'MOVE', 'ATTRIBUTE_CHANGE')
    WHEN 'SUPPORT_ASSET' THEN p_operation IN ('RETIRE', 'MOVE', 'ATTRIBUTE_CHANGE')
    WHEN 'EQUIPMENT' THEN p_operation IN ('RETIRE', 'REPLACE', 'MOVE', 'REMOVE', 'ATTRIBUTE_CHANGE')
    WHEN 'PORT' THEN p_operation IN ('RETIRE', 'REPLACE', 'ATTRIBUTE_CHANGE')
    ELSE false
  END;
  IF NOT v_operation_allowed OR v_permission_key IS NULL OR
     NOT access.authorize_tenant_permission(p_tenant_id, p_actor_id, v_permission_key) THEN
    RAISE EXCEPTION 'connectivity clearance is not authorized' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_clearance
    FROM physical.connectivity_clearance
   WHERE tenant_id = p_tenant_id AND clearance_id = p_clearance_id
   FOR UPDATE;
  IF NOT FOUND OR v_clearance.consumed_at IS NOT NULL OR
     v_clearance.actor_principal_id <> p_actor_id OR
     v_clearance.target_kind <> p_target_kind OR v_clearance.target_id <> p_target_id OR
     v_clearance.operation <> p_operation OR v_clearance.expected_target_version <> p_expected_version OR
     v_clearance.operation_id <> p_operation_id OR v_clearance.affected_set_hash <> p_affected_set_hash OR
     v_clearance.transaction_id <> pg_current_xact_id() OR v_clearance.expires_at <= v_now THEN
    RAISE EXCEPTION 'connectivity clearance is invalid or already consumed' USING ERRCODE = '42501';
  END IF;

  UPDATE physical.connectivity_clearance
     SET consumed_at = v_now, consumed_by_ref = p_actor_id
   WHERE tenant_id = p_tenant_id AND clearance_id = p_clearance_id AND consumed_at IS NULL
     AND transaction_id = pg_current_xact_id();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'connectivity clearance replay detected' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_catalog.set_config('app.d04_clearance_id', p_clearance_id::text, true);
  PERFORM pg_catalog.set_config('app.d04_operation', p_operation, true);
  PERFORM pg_catalog.set_config('app.d04_operation_id', p_operation_id::text, true);
  PERFORM pg_catalog.set_config('app.d04_affected_set_hash', pg_catalog.encode(p_affected_set_hash, 'hex'), true);
END
$$;
ALTER FUNCTION physical.consume_connectivity_clearance(uuid, uuid, uuid, text, uuid, text, bigint, uuid, bytea)
  OWNER TO fm_d04_command_owner;

REVOKE CREATE ON SCHEMA physical FROM fm_d04_command_owner;
SET LOCAL ROLE fm_d04_command_owner;
REVOKE ALL ON FUNCTION physical.consume_connectivity_clearance(uuid, uuid, uuid, text, uuid, text, bigint, uuid, bytea)
  FROM PUBLIC;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
