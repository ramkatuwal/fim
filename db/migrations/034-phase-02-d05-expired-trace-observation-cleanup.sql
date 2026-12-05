-- Up Migration
-- Purge only expired, derived topology-observation state; operational history is immutable.
GRANT DELETE ON fiber.trace_observation TO fm_d05_command_owner;
SET LOCAL ROLE fm_schema_owner;
GRANT USAGE ON SCHEMA fiber TO fm_worker_login;
RESET ROLE;
SET LOCAL ROLE fm_d05_command_owner;

CREATE FUNCTION fiber.purge_expired_trace_observations(
  p_tenant_id uuid,p_batch_size integer
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
  v_trace_ids uuid[]:=ARRAY[]::uuid[];
  v_deleted integer:=0;
  v_previous_tenant text;
BEGIN
  IF p_tenant_id IS NULL OR p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 10000 THEN
    RAISE EXCEPTION 'trace-observation cleanup request is invalid' USING ERRCODE='22023';
  END IF;
  v_previous_tenant:=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'');
  PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
  SELECT COALESCE(array_agg(expired.trace_id ORDER BY expired.expires_at,expired.trace_id),
                  ARRAY[]::uuid[])
    INTO v_trace_ids
    FROM (
      SELECT o.trace_id,o.expires_at FROM fiber.trace_observation o
       WHERE o.tenant_id=p_tenant_id AND o.expires_at<=pg_catalog.clock_timestamp()
       ORDER BY o.expires_at,o.trace_id
       LIMIT p_batch_size
       FOR UPDATE SKIP LOCKED
    ) expired;
  IF cardinality(v_trace_ids)>0 THEN
    DELETE FROM fiber.trace_observation
     WHERE tenant_id=p_tenant_id AND trace_id=ANY(v_trace_ids);
    GET DIAGNOSTICS v_deleted=ROW_COUNT;
  END IF;
  PERFORM pg_catalog.set_config('app.tenant_id',COALESCE(v_previous_tenant,''),true);
  RETURN v_deleted;
END
$$;

ALTER FUNCTION fiber.purge_expired_trace_observations(uuid,integer)
  OWNER TO fm_d05_command_owner;
REVOKE ALL ON FUNCTION fiber.purge_expired_trace_observations(uuid,integer)
  FROM PUBLIC,fm_api_login,fm_d05_runtime;
GRANT EXECUTE ON FUNCTION fiber.purge_expired_trace_observations(uuid,integer)
  TO fm_worker_login;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
