-- Up Migration
-- Preserve per-aggregate D05 event order across retries and parallel workers.
CREATE INDEX outbox_d05_ordering_idx
  ON infra.outbox_event(scope_kind,scope_id,aggregate_ref,aggregate_version,created_at,event_id)
  WHERE producer_domain='D05' AND status<>'DELIVERED';

SET LOCAL ROLE fm_infra_worker_owner;
CREATE OR REPLACE FUNCTION infra.claim_outbox_batch(
  p_worker_id text,
  p_batch_size integer DEFAULT 20,
  p_lease_seconds integer DEFAULT 60
) RETURNS TABLE(
  event_id uuid,
  producer_domain text,
  aggregate_ref uuid,
  aggregate_version bigint,
  event_type text,
  schema_version integer,
  scope_kind text,
  scope_id uuid,
  canonical_payload bytea,
  attempts integer
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
BEGIN
  IF p_worker_id IS NULL OR length(p_worker_id) NOT BETWEEN 1 AND 128 OR
     p_batch_size NOT BETWEEN 1 AND 100 OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
    RAISE EXCEPTION 'outbox claim arguments are invalid';
  END IF;

  UPDATE infra.outbox_event AS o
     SET status = 'DEAD', lease_owner = NULL, lease_until = NULL,
         last_error = COALESCE(o.last_error, 'worker lease expired at maximum attempts')
   WHERE o.status = 'LEASED' AND o.lease_until <= now() AND o.attempts >= 8;

  RETURN QUERY
  WITH candidates AS (
    SELECT o.event_id FROM infra.outbox_event AS o
     WHERE ((o.status = 'PENDING' AND o.available_at <= now()) OR
            (o.status = 'LEASED' AND o.lease_until <= now() AND o.attempts < 8))
       AND (o.producer_domain <> 'D05' OR NOT EXISTS (
         SELECT 1 FROM infra.outbox_event AS prior
          WHERE prior.scope_kind = o.scope_kind AND prior.scope_id = o.scope_id
            AND prior.producer_domain = o.producer_domain
            AND prior.aggregate_ref = o.aggregate_ref
            AND prior.status <> 'DELIVERED'
            AND (prior.aggregate_version < o.aggregate_version OR
              (prior.aggregate_version = o.aggregate_version AND
                (prior.created_at < o.created_at OR
                  (prior.created_at = o.created_at AND prior.event_id < o.event_id))))
       ))
     ORDER BY o.available_at, o.created_at, o.event_id
     FOR UPDATE OF o SKIP LOCKED
     LIMIT p_batch_size
  )
  UPDATE infra.outbox_event AS o
     SET status = 'LEASED', lease_owner = p_worker_id,
         lease_until = now() + make_interval(secs => p_lease_seconds),
         attempts = o.attempts + 1
    FROM candidates AS c
   WHERE o.event_id = c.event_id
  RETURNING o.event_id, o.producer_domain, o.aggregate_ref, o.aggregate_version,
            o.event_type, o.schema_version, o.scope_kind, o.scope_id,
            o.canonical_payload, o.attempts;
END
$$;

REVOKE ALL ON FUNCTION infra.claim_outbox_batch(text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.claim_outbox_batch(text, integer, integer) TO fm_worker_login;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
