-- Up Migration
REVOKE INSERT, UPDATE ON access.tenant, access.tenant_access_guard FROM fm_d02_runtime;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
