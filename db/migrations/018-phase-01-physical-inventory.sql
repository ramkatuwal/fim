-- Up Migration
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d04_runtime') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'fm_d04_command_owner') THEN
    RAISE EXCEPTION 'Phase 01 D04 runtime/command-owner roles are missing; run the controlled role bootstrap first';
  END IF;
END
$$;

CREATE SCHEMA physical AUTHORIZATION fm_schema_owner;
GRANT USAGE ON SCHEMA physical TO fm_d03_runtime, fm_d04_runtime, fm_d04_command_owner;
GRANT CREATE ON SCHEMA physical TO fm_d04_command_owner;
GRANT USAGE ON SCHEMA extensions TO fm_d04_command_owner;
GRANT EXECUTE ON FUNCTION extensions.gen_random_uuid() TO fm_d04_command_owner;

CREATE TABLE physical.equipment_type_catalog_release (
  catalog_version integer PRIMARY KEY CHECK (catalog_version > 0),
  published_at timestamptz NOT NULL,
  content_digest bytea NOT NULL CHECK (octet_length(content_digest) = 32)
);

CREATE TABLE physical.equipment_type_version (
  type_key text NOT NULL CHECK (type_key ~ '^[A-Z][A-Z0-9_]{0,63}$'),
  type_version integer NOT NULL CHECK (type_version > 0),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 120),
  category text NOT NULL CHECK (category IN ('ACTIVE', 'PASSIVE', 'SUPPORT')),
  capabilities jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(capabilities) = 'object'),
  description text NOT NULL CHECK (length(description) BETWEEN 1 AND 500),
  catalog_version integer NOT NULL REFERENCES physical.equipment_type_catalog_release(catalog_version)
    ON DELETE RESTRICT,
  PRIMARY KEY (type_key, type_version)
);

CREATE TABLE physical.equipment_type_current (
  type_key text PRIMARY KEY,
  type_version integer NOT NULL,
  assignable boolean NOT NULL DEFAULT true,
  FOREIGN KEY (type_key, type_version)
    REFERENCES physical.equipment_type_version(type_key, type_version) ON DELETE RESTRICT
);

WITH seed(type_key, type_version, display_name, category, capabilities, description) AS (
  VALUES
    ('CLOSURE', 1, 'Fiber closure', 'PASSIVE', '{"optical":false}'::jsonb, 'Passive fiber enclosure'),
    ('ENVIRONMENTAL', 1, 'Environmental system', 'SUPPORT', '{}'::jsonb, 'Environmental support equipment'),
    ('ETHERNET_SWITCH', 1, 'Ethernet switch', 'ACTIVE', '{}'::jsonb, 'Active Ethernet network device'),
    ('MOUNTING', 1, 'Mounting hardware', 'SUPPORT', '{}'::jsonb, 'Physical mounting/support hardware'),
    ('ODF', 1, 'Optical distribution frame', 'PASSIVE', '{}'::jsonb, 'Passive optical distribution frame'),
    ('OLT', 1, 'Optical line terminal', 'ACTIVE', '{}'::jsonb, 'Active optical line terminal'),
    ('ONT_ONU', 1, 'Optical network terminal/unit', 'ACTIVE', '{}'::jsonb, 'Active customer or network optical terminal'),
    ('OTHER', 1, 'Other equipment', 'SUPPORT', '{}'::jsonb, 'Other physical infrastructure equipment'),
    ('PATCH_PANEL', 1, 'Patch panel', 'PASSIVE', '{}'::jsonb, 'Passive patch panel'),
    ('POWER', 1, 'Power equipment', 'SUPPORT', '{}'::jsonb, 'Power supply or distribution equipment'),
    ('ROUTER', 1, 'Router', 'ACTIVE', '{}'::jsonb, 'Active network router'),
    ('SPLITTER', 1, 'Splitter', 'PASSIVE', '{}'::jsonb, 'Passive splitter hardware')
), serialized AS (
  SELECT pg_catalog.string_agg(
    type_key || E'\t' || type_version::text || E'\t' || display_name || E'\t' ||
    category || E'\t' || capabilities::text || E'\t' || description,
    E'\n' ORDER BY type_key, type_version
  ) AS payload
  FROM seed
)
INSERT INTO physical.equipment_type_catalog_release(catalog_version, published_at, content_digest)
SELECT 1, timestamptz '2026-11-01 00:00:00+00', extensions.digest(convert_to(payload, 'UTF8'), 'sha256')
FROM serialized;

INSERT INTO physical.equipment_type_version(
  type_key, type_version, display_name, category, capabilities, description, catalog_version
) VALUES
  ('CLOSURE', 1, 'Fiber closure', 'PASSIVE', '{"optical":false}', 'Passive fiber enclosure', 1),
  ('ENVIRONMENTAL', 1, 'Environmental system', 'SUPPORT', '{}', 'Environmental support equipment', 1),
  ('ETHERNET_SWITCH', 1, 'Ethernet switch', 'ACTIVE', '{}', 'Active Ethernet network device', 1),
  ('MOUNTING', 1, 'Mounting hardware', 'SUPPORT', '{}', 'Physical mounting/support hardware', 1),
  ('ODF', 1, 'Optical distribution frame', 'PASSIVE', '{}', 'Passive optical distribution frame', 1),
  ('OLT', 1, 'Optical line terminal', 'ACTIVE', '{}', 'Active optical line terminal', 1),
  ('ONT_ONU', 1, 'Optical network terminal/unit', 'ACTIVE', '{}', 'Active customer or network optical terminal', 1),
  ('OTHER', 1, 'Other equipment', 'SUPPORT', '{}', 'Other physical infrastructure equipment', 1),
  ('PATCH_PANEL', 1, 'Patch panel', 'PASSIVE', '{}', 'Passive patch panel', 1),
  ('POWER', 1, 'Power equipment', 'SUPPORT', '{}', 'Power supply or distribution equipment', 1),
  ('ROUTER', 1, 'Router', 'ACTIVE', '{}', 'Active network router', 1),
  ('SPLITTER', 1, 'Splitter', 'PASSIVE', '{}', 'Passive splitter hardware', 1);

INSERT INTO physical.equipment_type_current(type_key, type_version, assignable)
SELECT type_key, type_version, true FROM physical.equipment_type_version;

CREATE TABLE physical.site (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  place_id uuid,
  site_code text NOT NULL CHECK (length(site_code) BETWEEN 1 AND 64),
  site_code_key text NOT NULL CHECK (site_code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  name_key text NOT NULL CHECK (length(name_key) BETWEEN 1 AND 200),
  timezone text NOT NULL DEFAULT 'UTC' CHECK (length(timezone) BETWEEN 1 AND 100),
  boundary public.geography(MultiPolygon, 4326),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RESTRICTED', 'RETIRED')),
  connectivity_state text NOT NULL DEFAULT 'UNREFERENCED'
    CHECK (connectivity_state IN ('UNREFERENCED', 'REFERENCEABLE')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, place_id)
    REFERENCES geospatial.place(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, site_code_key),
  UNIQUE (tenant_id, name_key),
  CHECK (boundary IS NULL OR public.ST_IsValid(boundary::public.geometry))
);

CREATE TABLE physical.location (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  site_id uuid NOT NULL,
  parent_location_id uuid,
  parent_key uuid GENERATED ALWAYS AS
    (COALESCE(parent_location_id, '00000000-0000-0000-0000-000000000000'::uuid)) STORED,
  location_code text NOT NULL CHECK (length(location_code) BETWEEN 1 AND 64),
  location_code_key text NOT NULL CHECK (location_code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  name_key text NOT NULL CHECK (length(name_key) BETWEEN 1 AND 200),
  kind text NOT NULL CHECK (kind IN ('BUILDING', 'FLOOR', 'ROOM', 'ZONE', 'RACK', 'CABINET', 'ENCLOSURE', 'OTHER')),
  centroid public.geography(Point, 4326),
  boundary public.geography(MultiPolygon, 4326),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RESTRICTED', 'RETIRED')),
  connectivity_state text NOT NULL DEFAULT 'UNREFERENCED'
    CHECK (connectivity_state IN ('UNREFERENCED', 'REFERENCEABLE')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, site_id) REFERENCES physical.site(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, parent_location_id)
    REFERENCES physical.location(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, site_id, parent_key, location_code_key),
  CHECK (parent_location_id IS NULL OR parent_location_id <> id),
  CHECK (boundary IS NULL OR public.ST_IsValid(boundary::public.geometry))
);

CREATE TABLE physical.support_asset (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  site_id uuid NOT NULL,
  parent_support_asset_id uuid,
  support_type text NOT NULL CHECK (support_type IN ('DUCT', 'POLE', 'TRENCH', 'CONDUIT', 'OTHER')),
  asset_code text NOT NULL CHECK (length(asset_code) BETWEEN 1 AND 64),
  asset_code_key text NOT NULL CHECK (asset_code_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  name_key text NOT NULL CHECK (length(name_key) BETWEEN 1 AND 200),
  geometry public.geography(Geometry, 4326),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RESTRICTED', 'RETIRED')),
  connectivity_state text NOT NULL DEFAULT 'UNREFERENCED'
    CHECK (connectivity_state IN ('UNREFERENCED', 'REFERENCEABLE')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, site_id) REFERENCES physical.site(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, parent_support_asset_id)
    REFERENCES physical.support_asset(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, site_id, asset_code_key),
  CHECK (parent_support_asset_id IS NULL OR parent_support_asset_id <> id),
  CHECK (geometry IS NULL OR public.ST_IsValid(geometry::public.geometry))
);

CREATE TABLE physical.equipment (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  equipment_type_key text NOT NULL,
  equipment_type_version integer NOT NULL,
  display_name text CHECK (display_name IS NULL OR length(display_name) BETWEEN 1 AND 200),
  manufacturer text CHECK (manufacturer IS NULL OR length(manufacturer) <= 120),
  model text CHECK (model IS NULL OR length(model) <= 120),
  serial_number text CHECK (serial_number IS NULL OR length(serial_number) <= 200),
  asset_tag text CHECK (asset_tag IS NULL OR length(asset_tag) BETWEEN 1 AND 120),
  asset_tag_key text,
  parent_equipment_id uuid,
  specifications jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(specifications) = 'object' AND octet_length(specifications::text) <= 32768),
  specification_schema_version integer NOT NULL DEFAULT 1 CHECK (specification_schema_version > 0),
  lifecycle text NOT NULL DEFAULT 'PROPOSED'
    CHECK (lifecycle IN ('PROPOSED', 'INSTALLED', 'STORED', 'RESTRICTED', 'RETIRED', 'REPLACED')),
  connectivity_state text NOT NULL DEFAULT 'UNREFERENCED'
    CHECK (connectivity_state IN ('UNREFERENCED', 'REFERENCEABLE')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (equipment_type_key, equipment_type_version)
    REFERENCES physical.equipment_type_version(type_key, type_version) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, parent_equipment_id)
    REFERENCES physical.equipment(tenant_id, id) ON DELETE RESTRICT,
  CHECK (parent_equipment_id IS NULL OR parent_equipment_id <> id),
  CHECK (asset_tag_key IS NULL OR asset_tag_key ~ '^[a-z0-9][a-z0-9._-]{0,119}$')
);
CREATE UNIQUE INDEX equipment_asset_tag_unique_idx
  ON physical.equipment(tenant_id, asset_tag_key) WHERE asset_tag_key IS NOT NULL;

CREATE TABLE physical.equipment_installation (
  installation_id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  tenant_id uuid NOT NULL,
  equipment_id uuid NOT NULL,
  location_id uuid NOT NULL,
  installed_at timestamptz NOT NULL DEFAULT now(),
  removed_at timestamptz,
  installed_by_ref uuid NOT NULL,
  removed_by_ref uuid,
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, equipment_id) REFERENCES physical.equipment(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, location_id) REFERENCES physical.location(tenant_id, id) ON DELETE RESTRICT,
  CHECK (removed_at IS NULL OR removed_at > installed_at),
  CHECK ((removed_at IS NULL) = (removed_by_ref IS NULL))
);
CREATE UNIQUE INDEX equipment_installation_current_unique_idx
  ON physical.equipment_installation(tenant_id, equipment_id) WHERE removed_at IS NULL;
CREATE INDEX equipment_installation_history_idx
  ON physical.equipment_installation(tenant_id, equipment_id, installed_at DESC);

CREATE TABLE physical.physical_port (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  equipment_id uuid NOT NULL,
  port_key text NOT NULL CHECK (length(port_key) BETWEEN 1 AND 120),
  label text CHECK (label IS NULL OR length(label) <= 200),
  port_type text NOT NULL CHECK (port_type IN ('OPTICAL', 'ELECTRICAL', 'OTHER')),
  connector text NOT NULL DEFAULT 'UNKNOWN' CHECK (length(connector) BETWEEN 1 AND 80),
  direction text NOT NULL DEFAULT 'UNKNOWN'
    CHECK (direction IN ('IN', 'OUT', 'BIDIRECTIONAL', 'UNKNOWN')),
  fiber_mode text NOT NULL DEFAULT 'UNKNOWN'
    CHECK (fiber_mode IN ('SINGLE_MODE', 'MULTI_MODE', 'UNKNOWN')),
  wavelength_nm integer CHECK (wavelength_nm IS NULL OR wavelength_nm > 0),
  reach_m integer CHECK (reach_m IS NULL OR reach_m > 0),
  optical_provenance text CHECK (optical_provenance IS NULL OR length(optical_provenance) <= 500),
  lifecycle text NOT NULL DEFAULT 'PROPOSED'
    CHECK (lifecycle IN ('PROPOSED', 'ACTIVE', 'RESTRICTED', 'RETIRED', 'REPLACED')),
  connectivity_state text NOT NULL DEFAULT 'UNREFERENCED'
    CHECK (connectivity_state IN ('UNREFERENCED', 'REFERENCEABLE')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, equipment_id) REFERENCES physical.equipment(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, equipment_id, port_key)
);
CREATE INDEX physical_port_equipment_lifecycle_idx
  ON physical.physical_port(tenant_id, equipment_id, lifecycle);

CREATE TABLE physical.equipment_replacement (
  tenant_id uuid NOT NULL,
  replacement_id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  predecessor_equipment_id uuid NOT NULL,
  successor_equipment_id uuid NOT NULL,
  reason text CHECK (reason IS NULL OR length(reason) <= 1000),
  replaced_at timestamptz NOT NULL DEFAULT now(),
  actor_ref uuid NOT NULL,
  PRIMARY KEY (tenant_id, replacement_id),
  FOREIGN KEY (tenant_id, predecessor_equipment_id)
    REFERENCES physical.equipment(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, successor_equipment_id)
    REFERENCES physical.equipment(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, predecessor_equipment_id),
  UNIQUE (tenant_id, successor_equipment_id),
  CHECK (predecessor_equipment_id <> successor_equipment_id)
);

CREATE TABLE physical.port_replacement (
  tenant_id uuid NOT NULL,
  replacement_id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  predecessor_port_id uuid NOT NULL,
  successor_port_id uuid NOT NULL,
  reason text CHECK (reason IS NULL OR length(reason) <= 1000),
  replaced_at timestamptz NOT NULL DEFAULT now(),
  actor_ref uuid NOT NULL,
  PRIMARY KEY (tenant_id, replacement_id),
  FOREIGN KEY (tenant_id, predecessor_port_id)
    REFERENCES physical.physical_port(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, successor_port_id)
    REFERENCES physical.physical_port(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, predecessor_port_id),
  UNIQUE (tenant_id, successor_port_id),
  CHECK (predecessor_port_id <> successor_port_id)
);

DO $$
DECLARE
  v_table text;
BEGIN
  FOREACH v_table IN ARRAY ARRAY[
    'site', 'location', 'support_asset', 'equipment',
    'equipment_installation', 'physical_port', 'equipment_replacement', 'port_replacement'
  ] LOOP
    EXECUTE format('ALTER TABLE physical.%I ENABLE ROW LEVEL SECURITY', v_table);
    EXECUTE format('ALTER TABLE physical.%I FORCE ROW LEVEL SECURITY', v_table);
    EXECUTE format(
      'CREATE POLICY %I ON physical.%I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)',
      v_table || '_tenant_policy', v_table
    );
  END LOOP;
END
$$;

REVOKE ALL ON physical.site, physical.location, physical.support_asset, physical.equipment,
  physical.equipment_installation, physical.physical_port,
  physical.equipment_replacement, physical.port_replacement,
  physical.equipment_type_version, physical.equipment_type_current,
  physical.equipment_type_catalog_release FROM PUBLIC, fm_api_login, fm_d03_runtime, fm_d04_runtime;
GRANT SELECT, INSERT, UPDATE ON physical.site, physical.location, physical.support_asset,
  physical.equipment, physical.equipment_installation, physical.physical_port,
  physical.equipment_replacement, physical.port_replacement TO fm_d04_command_owner;
GRANT SELECT ON physical.equipment_type_version, physical.equipment_type_current,
  physical.equipment_type_catalog_release TO fm_d04_command_owner;

CREATE INDEX physical_site_tenant_status_created_idx ON physical.site(tenant_id, status, created_at, id);
CREATE INDEX physical_site_boundary_gist_idx ON physical.site USING gist(boundary);
CREATE INDEX physical_location_site_parent_idx ON physical.location(tenant_id, site_id, parent_location_id);
CREATE INDEX physical_location_tenant_status_idx ON physical.location(tenant_id, status, created_at, id);
CREATE INDEX physical_location_centroid_gist_idx ON physical.location USING gist(centroid);
CREATE INDEX physical_location_boundary_gist_idx ON physical.location USING gist(boundary);
CREATE INDEX physical_support_asset_site_parent_idx
  ON physical.support_asset(tenant_id, site_id, parent_support_asset_id);
CREATE INDEX physical_support_asset_tenant_status_idx
  ON physical.support_asset(tenant_id, status, created_at, id);
CREATE INDEX physical_support_asset_geometry_gist_idx ON physical.support_asset USING gist(geometry);
CREATE INDEX physical_equipment_type_status_idx
  ON physical.equipment(tenant_id, equipment_type_key, lifecycle);
CREATE INDEX physical_equipment_parent_idx ON physical.equipment(tenant_id, parent_equipment_id);

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
