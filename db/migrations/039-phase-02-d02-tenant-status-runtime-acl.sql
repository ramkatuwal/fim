-- Up Migration
-- Prevent runtime identities from changing tenant status directly.
-- No application tenant-status command is defined; maintenance remains privileged.
SET LOCAL ROLE fm_schema_owner;
REVOKE UPDATE ON access.tenant FROM PUBLIC,fm_api_login,fm_d02_runtime;
RESET ROLE;

-- Forward-only migration: tenant ownership, status values, and controlled provisioning are unchanged.
