-- Up Migration
CREATE TABLE identity.principal (
  id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  issuer text NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 512),
  subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 512),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  display_name text,
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (issuer, subject)
);

CREATE TABLE access.tenant (
  id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  slug text NOT NULL,
  slug_key text NOT NULL UNIQUE CHECK (slug_key ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(slug_key) BETWEEN 3 AND 63),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE access.organization (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  name_key text NOT NULL,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name_key)
);

CREATE TABLE access.workspace (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  organization_id uuid NOT NULL,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  name_key text NOT NULL,
  description text CHECK (description IS NULL OR length(description) <= 2000),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, organization_id) REFERENCES access.organization(tenant_id, id) ON DELETE RESTRICT,
  UNIQUE (tenant_id, organization_id, name_key)
);

CREATE TABLE access.membership (
  tenant_id uuid NOT NULL REFERENCES access.tenant(id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  principal_id uuid NOT NULL REFERENCES identity.principal(id) ON DELETE RESTRICT,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, principal_id)
);

CREATE TABLE access.role_definition (
  role_key text PRIMARY KEY,
  scope text NOT NULL CHECK (scope IN ('TENANT', 'PLATFORM')),
  description text NOT NULL,
  permission_version integer NOT NULL DEFAULT 1 CHECK (permission_version > 0)
);

INSERT INTO access.role_definition (role_key, scope, description) VALUES
  ('tenant_owner', 'TENANT', 'Full tenant administration and access'),
  ('tenant_admin', 'TENANT', 'Tenant administration except owner grants'),
  ('tenant_editor', 'TENANT', 'Workspace read and edit'),
  ('tenant_viewer', 'TENANT', 'Read-only tenant workspace access'),
  ('audit_reader', 'TENANT', 'Read tenant audit events'),
  ('platform_operator', 'PLATFORM', 'Provision tenants and read platform status'),
  ('platform_audit_reader', 'PLATFORM', 'Read platform audit events');

CREATE TABLE access.membership_role (
  tenant_id uuid NOT NULL,
  grant_id uuid NOT NULL DEFAULT extensions.gen_random_uuid(),
  membership_id uuid NOT NULL,
  role_key text NOT NULL REFERENCES access.role_definition(role_key) ON DELETE RESTRICT,
  granted_by_ref uuid NOT NULL,
  granted_at timestamptz NOT NULL DEFAULT now(),
  revoked_by_ref uuid,
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, grant_id),
  FOREIGN KEY (tenant_id, membership_id) REFERENCES access.membership(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((revoked_at IS NULL) = (revoked_by_ref IS NULL))
);

CREATE UNIQUE INDEX membership_role_one_active_idx
  ON access.membership_role (tenant_id, membership_id, role_key)
  WHERE revoked_at IS NULL;

CREATE TABLE access.access_grant (
  grant_id uuid PRIMARY KEY DEFAULT extensions.gen_random_uuid(),
  scope_kind text NOT NULL DEFAULT 'PLATFORM' CHECK (scope_kind = 'PLATFORM'),
  scope_id uuid NOT NULL,
  principal_id uuid NOT NULL REFERENCES identity.principal(id) ON DELETE RESTRICT,
  role_key text NOT NULL REFERENCES access.role_definition(role_key) ON DELETE RESTRICT,
  granted_by_ref uuid NOT NULL,
  granted_at timestamptz NOT NULL DEFAULT now(),
  revoked_by_ref uuid,
  revoked_at timestamptz,
  row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
  CHECK ((revoked_at IS NULL) = (revoked_by_ref IS NULL))
);

CREATE UNIQUE INDEX access_grant_one_active_idx
  ON access.access_grant (scope_id, principal_id, role_key)
  WHERE revoked_at IS NULL;

CREATE TABLE access.tenant_access_guard (
  tenant_id uuid PRIMARY KEY REFERENCES access.tenant(id) ON DELETE RESTRICT
);

ALTER TABLE access.tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope_policy ON access.tenant
  USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE access.organization ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.organization FORCE ROW LEVEL SECURITY;
CREATE POLICY organization_tenant_policy ON access.organization
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE access.workspace ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.workspace FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_tenant_policy ON access.workspace
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE access.membership ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.membership FORCE ROW LEVEL SECURITY;
CREATE POLICY membership_tenant_policy ON access.membership
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE access.membership_role ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.membership_role FORCE ROW LEVEL SECURITY;
CREATE POLICY membership_role_tenant_policy ON access.membership_role
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE access.tenant_access_guard ENABLE ROW LEVEL SECURITY;
ALTER TABLE access.tenant_access_guard FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_guard_policy ON access.tenant_access_guard
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

GRANT USAGE ON SCHEMA identity TO fm_d01_runtime;
GRANT SELECT, INSERT, UPDATE ON identity.principal TO fm_d01_runtime;
GRANT USAGE ON SCHEMA access TO fm_d02_runtime;
GRANT SELECT ON access.role_definition TO fm_d02_runtime;
GRANT SELECT, INSERT, UPDATE ON access.tenant, access.organization, access.workspace,
  access.membership, access.membership_role, access.tenant_access_guard TO fm_d02_runtime;
GRANT SELECT ON access.access_grant TO fm_d02_runtime;
GRANT USAGE ON SCHEMA access TO fm_d01_runtime;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
