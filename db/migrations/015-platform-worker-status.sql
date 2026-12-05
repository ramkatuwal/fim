-- Up Migration
CREATE TABLE infra.worker_heartbeat (
  worker_id text PRIMARY KEY CHECK (length(worker_id) BETWEEN 1 AND 128),
  state text NOT NULL CHECK (state IN ('READY', 'STOPPING')),
  started_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON infra.worker_heartbeat TO fm_infra_worker_owner;
GRANT SELECT ON infra.outbox_event, infra.worker_heartbeat TO fm_infra_worker_owner;

CREATE FUNCTION infra.write_worker_heartbeat(p_worker_id text, p_state text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
BEGIN
  IF p_worker_id IS NULL OR length(p_worker_id) NOT BETWEEN 1 AND 128 OR
     p_state NOT IN ('READY', 'STOPPING') THEN
    RAISE EXCEPTION 'worker heartbeat is invalid';
  END IF;
  INSERT INTO infra.worker_heartbeat(worker_id, state)
    VALUES (p_worker_id, p_state)
  ON CONFLICT (worker_id) DO UPDATE
    SET state = EXCLUDED.state, last_seen_at = now();
END
$$;

CREATE FUNCTION infra.read_worker_status()
RETURNS TABLE(
  active_worker_count bigint,
  pending_count bigint,
  leased_count bigint,
  dead_letter_count bigint
)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
  SELECT
    (SELECT count(*) FROM infra.worker_heartbeat
      WHERE state = 'READY' AND last_seen_at > now() - interval '1 minute'),
    (SELECT count(*) FROM infra.outbox_event WHERE status = 'PENDING'),
    (SELECT count(*) FROM infra.outbox_event WHERE status = 'LEASED'),
    (SELECT count(*) FROM infra.outbox_event WHERE status = 'DEAD')
$$;

ALTER FUNCTION infra.write_worker_heartbeat(text, text) OWNER TO fm_infra_worker_owner;
ALTER FUNCTION infra.read_worker_status() OWNER TO fm_infra_worker_owner;
REVOKE ALL ON infra.worker_heartbeat FROM PUBLIC;
REVOKE ALL ON FUNCTION infra.write_worker_heartbeat(text, text), infra.read_worker_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.write_worker_heartbeat(text, text) TO fm_worker_login;
GRANT EXECUTE ON FUNCTION infra.read_worker_status() TO fm_d12_runtime;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
