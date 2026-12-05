-- Up Migration
-- Command-owner roles execute narrowly granted SECURITY DEFINER contracts. They
-- do not need schema DDL privileges; migrations remain owned by fm_schema_owner.
REVOKE CREATE ON SCHEMA geospatial FROM fm_d03_command_owner;
REVOKE CREATE ON SCHEMA physical FROM fm_d04_command_owner;
REVOKE CREATE ON SCHEMA identity FROM fm_d01_read_owner;
REVOKE CREATE ON SCHEMA access FROM fm_d02_authz_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
