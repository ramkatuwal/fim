-- Up Migration
CREATE SCHEMA geospatial AUTHORIZATION fm_schema_owner;
GRANT USAGE ON SCHEMA geospatial TO fm_d03_runtime, fm_d04_runtime, fm_d03_command_owner,
  fm_d04_command_owner;
GRANT USAGE ON SCHEMA extensions TO fm_d03_command_owner, fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION extensions.gen_random_uuid() TO fm_d03_command_owner, fm_d04_command_owner;

CREATE TABLE geospatial.place (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  parent_place_id uuid,
  code text CHECK (code IS NULL OR length(code) BETWEEN 1 AND 64),
  code_key text,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  name_key text NOT NULL CHECK (length(name_key) BETWEEN 1 AND 200),
  kind text NOT NULL CHECK (kind IN ('ADDRESS', 'PREMISES', 'ADMIN_BOUNDARY', 'LANDMARK', 'OTHER')),
  address_line1 text CHECK (address_line1 IS NULL OR length(address_line1) <= 200),
  address_line2 text CHECK (address_line2 IS NULL OR length(address_line2) <= 200),
  locality text CHECK (locality IS NULL OR length(locality) <= 120),
  region text CHECK (region IS NULL OR length(region) <= 120),
  postal_code text CHECK (postal_code IS NULL OR length(postal_code) <= 32),
  country_code text CHECK (country_code IS NULL OR country_code ~ '^[A-Z]{2}$'),
  centroid public.geography(Point, 4326),
  boundary public.geography(MultiPolygon, 4326),
  source text CHECK (source IS NULL OR length(source) <= 200),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RESTRICTED', 'RETIRED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, parent_place_id)
    REFERENCES geospatial.place(tenant_id, id) ON DELETE RESTRICT,
  CHECK (parent_place_id IS NULL OR parent_place_id <> id),
  CHECK (code_key IS NULL OR code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  CHECK (boundary IS NULL OR public.ST_IsValid(boundary::public.geometry))
);

CREATE UNIQUE INDEX place_code_key_unique_idx
  ON geospatial.place(tenant_id, code_key) WHERE code_key IS NOT NULL;
CREATE INDEX place_tenant_status_created_idx ON geospatial.place(tenant_id, status, created_at, id);
CREATE INDEX place_parent_idx ON geospatial.place(tenant_id, parent_place_id, name_key, id);
CREATE INDEX place_centroid_gist_idx ON geospatial.place USING gist(centroid);
CREATE INDEX place_boundary_gist_idx ON geospatial.place USING gist(boundary);

ALTER TABLE geospatial.place ENABLE ROW LEVEL SECURITY;
ALTER TABLE geospatial.place FORCE ROW LEVEL SECURITY;
CREATE POLICY place_tenant_policy ON geospatial.place
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON geospatial.place FROM PUBLIC, fm_api_login, fm_d03_runtime, fm_d04_runtime;
GRANT SELECT, INSERT, UPDATE ON geospatial.place TO fm_d03_command_owner;

CREATE FUNCTION geospatial.guard_place_hierarchy() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  v_parent_depth integer := 0;
  v_descendant_depth integer := 0;
  v_cycle boolean := false;
BEGIN
  IF NEW.parent_place_id IS NULL THEN
    v_parent_depth := 0;
  ELSE
    IF NEW.parent_place_id = NEW.id THEN
      RAISE EXCEPTION 'place hierarchy cannot contain a cycle' USING ERRCODE = '23514';
    END IF;
    WITH RECURSIVE ancestors(id, parent_id, depth, path, cyclic) AS (
      SELECT p.id, p.parent_place_id, 1, ARRAY[p.id], false
        FROM geospatial.place AS p
       WHERE p.tenant_id = NEW.tenant_id AND p.id = NEW.parent_place_id
      UNION ALL
      SELECT p.id, p.parent_place_id, a.depth + 1, a.path || p.id, p.id = ANY(a.path)
        FROM ancestors AS a
        JOIN geospatial.place AS p ON p.tenant_id = NEW.tenant_id AND p.id = a.parent_id
       WHERE a.parent_id IS NOT NULL AND a.depth <= 12 AND NOT a.cyclic
    )
    SELECT COALESCE(max(depth), 0), COALESCE(bool_or(id = NEW.id OR cyclic), false)
      INTO v_parent_depth, v_cycle
      FROM ancestors;
    IF v_cycle THEN
      RAISE EXCEPTION 'place hierarchy cannot contain a cycle' USING ERRCODE = '23514';
    END IF;
  END IF;

  WITH RECURSIVE descendants(id, depth, path, cyclic) AS (
    SELECT NEW.id, 0, ARRAY[NEW.id], false
    UNION ALL
    SELECT child.id, d.depth + 1, d.path || child.id, child.id = ANY(d.path)
      FROM descendants AS d
      JOIN geospatial.place AS child
        ON child.tenant_id = NEW.tenant_id AND child.parent_place_id = d.id
     WHERE d.depth < 13 AND NOT d.cyclic
  )
  SELECT COALESCE(max(depth), 0), COALESCE(bool_or(cyclic), false)
    INTO v_descendant_depth, v_cycle
    FROM descendants;

  IF v_cycle OR v_parent_depth + 1 + v_descendant_depth > 12 THEN
    RAISE EXCEPTION 'place hierarchy exceeds the maximum depth or contains a cycle' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER place_hierarchy_guard
BEFORE INSERT OR UPDATE OF parent_place_id ON geospatial.place
FOR EACH ROW EXECUTE FUNCTION geospatial.guard_place_hierarchy();

-- PostgreSQL requires the prospective function owner to have schema CREATE
-- during OWNER transfer; revoke it immediately so the role has no runtime DDL.
GRANT CREATE ON SCHEMA geospatial TO fm_d03_command_owner;
ALTER FUNCTION geospatial.guard_place_hierarchy() OWNER TO fm_d03_command_owner;
SET LOCAL ROLE fm_d03_command_owner;
REVOKE ALL ON FUNCTION geospatial.guard_place_hierarchy() FROM PUBLIC;
RESET ROLE;
REVOKE CREATE ON SCHEMA geospatial FROM fm_d03_command_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
