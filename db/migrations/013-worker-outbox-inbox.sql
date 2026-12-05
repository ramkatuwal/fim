-- Up Migration
CREATE TABLE infra.consumer_inbox (
  consumer_id text NOT NULL CHECK (length(consumer_id) BETWEEN 1 AND 128),
  event_id uuid NOT NULL,
  event_type text NOT NULL,
  payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
  received_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (consumer_id, event_id)
);

GRANT USAGE ON SCHEMA infra TO fm_infra_worker_owner;
GRANT USAGE, CREATE ON SCHEMA infra TO fm_infra_worker_owner;
GRANT USAGE ON SCHEMA infra TO fm_worker_login;
GRANT SELECT, UPDATE ON infra.outbox_event TO fm_infra_worker_owner;
GRANT SELECT, INSERT ON infra.consumer_inbox TO fm_infra_worker_owner;

CREATE FUNCTION infra.claim_outbox_batch(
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
     WHERE (o.status = 'PENDING' AND o.available_at <= now()) OR
           (o.status = 'LEASED' AND o.lease_until <= now() AND o.attempts < 8)
     ORDER BY o.available_at, o.created_at, o.event_id
     FOR UPDATE SKIP LOCKED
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

CREATE FUNCTION infra.record_consumer_event(
  p_consumer_id text,
  p_event_id uuid,
  p_event_type text,
  p_payload_digest bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
BEGIN
  IF p_consumer_id <> 'phase00-observer' OR p_event_type IS NULL OR
     octet_length(p_payload_digest) <> 32 THEN
    RAISE EXCEPTION 'consumer event is invalid';
  END IF;
  INSERT INTO infra.consumer_inbox(consumer_id, event_id, event_type, payload_digest)
    VALUES (p_consumer_id, p_event_id, p_event_type, p_payload_digest)
    ON CONFLICT (consumer_id, event_id) DO NOTHING;
  RETURN FOUND;
END
$$;

CREATE FUNCTION infra.ack_outbox_event(p_event_id uuid, p_worker_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
BEGIN
  UPDATE infra.outbox_event
     SET status = 'DELIVERED', lease_owner = NULL, lease_until = NULL, last_error = NULL
   WHERE event_id = p_event_id AND status = 'LEASED' AND lease_owner = p_worker_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox lease is no longer owned'; END IF;
END
$$;

CREATE FUNCTION infra.fail_outbox_event(
  p_event_id uuid,
  p_worker_id text,
  p_redacted_error text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra
AS $$
DECLARE
  v_attempts integer;
  v_status text;
  v_delay double precision;
BEGIN
  SELECT attempts INTO v_attempts FROM infra.outbox_event
   WHERE event_id = p_event_id AND status = 'LEASED' AND lease_owner = p_worker_id
   FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'outbox lease is no longer owned'; END IF;
  v_status := CASE WHEN v_attempts >= 8 THEN 'DEAD' ELSE 'PENDING' END;
  v_delay := LEAST(900.0, 5.0 * power(2.0, GREATEST(0, v_attempts - 1))) *
             (0.8 + random() * 0.4);
  UPDATE infra.outbox_event
     SET status = v_status,
         available_at = CASE WHEN v_status = 'PENDING'
           THEN now() + make_interval(secs => v_delay::integer) ELSE available_at END,
         lease_owner = NULL, lease_until = NULL,
         last_error = left(regexp_replace(
           COALESCE(p_redacted_error, 'delivery failed'),
           '(?i)(password|token|secret|authorization)[=: ]+[^ ,;]+', '\1=[redacted]', 'g'
         ), 500)
   WHERE event_id = p_event_id;
  RETURN v_status;
END
$$;

ALTER FUNCTION infra.claim_outbox_batch(text, integer, integer) OWNER TO fm_infra_worker_owner;
ALTER FUNCTION infra.record_consumer_event(text, uuid, text, bytea) OWNER TO fm_infra_worker_owner;
ALTER FUNCTION infra.ack_outbox_event(uuid, text) OWNER TO fm_infra_worker_owner;
ALTER FUNCTION infra.fail_outbox_event(uuid, text, text) OWNER TO fm_infra_worker_owner;
REVOKE ALL ON infra.consumer_inbox FROM PUBLIC;
REVOKE ALL ON FUNCTION infra.claim_outbox_batch(text, integer, integer),
  infra.record_consumer_event(text, uuid, text, bytea),
  infra.ack_outbox_event(uuid, text), infra.fail_outbox_event(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.claim_outbox_batch(text, integer, integer),
  infra.record_consumer_event(text, uuid, text, bytea),
  infra.ack_outbox_event(uuid, text), infra.fail_outbox_event(uuid, text, text)
  TO fm_worker_login;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
