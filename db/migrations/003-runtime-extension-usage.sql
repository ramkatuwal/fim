-- Up Migration
GRANT USAGE ON SCHEMA extensions TO fm_d01_runtime, fm_d02_runtime;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
