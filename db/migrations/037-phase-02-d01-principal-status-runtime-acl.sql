-- Up Migration
-- Prevent runtime identities from changing D01 principal status directly.
-- Keep the row_version column grant needed by SELECT ... FOR UPDATE.
SET LOCAL ROLE fm_schema_owner;
REVOKE UPDATE ON identity.principal FROM PUBLIC,fm_api_login,fm_d01_runtime;
GRANT UPDATE(row_version) ON identity.principal TO fm_d01_runtime;
RESET ROLE;
