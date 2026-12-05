-- Up Migration
SET LOCAL ROLE fm_d11_append_owner;
REVOKE ALL ON FUNCTION audit.initialize_platform_scope(uuid),
  audit.append_event(text, uuid, text, integer, text, text, text, bytea),
  audit._frame(bytea), audit._event_hash(text, uuid, bigint, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.initialize_platform_scope(uuid) TO fm_d01_runtime;
GRANT EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea)
  TO fm_d01_runtime, fm_d02_runtime, fm_d12_runtime;
RESET ROLE;

SET LOCAL ROLE fm_infra_api_owner;
REVOKE ALL ON FUNCTION infra.create_oidc_login_state(bytea, text, bytea, timestamptz),
  infra.consume_oidc_login_state(bytea),
  infra.create_web_session(bytea, uuid, bytea, timestamptz, timestamptz),
  infra.read_web_session(bytea), infra.revoke_web_session(bytea),
  infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz),
  infra.read_idempotency(text, uuid, uuid, text, text),
  infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid),
  infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION infra.create_oidc_login_state(bytea, text, bytea, timestamptz),
  infra.consume_oidc_login_state(bytea),
  infra.create_web_session(bytea, uuid, bytea, timestamptz, timestamptz),
  infra.read_web_session(bytea),
  infra.revoke_web_session(bytea),
  infra.reserve_idempotency(text, uuid, uuid, text, text, bytea, timestamptz),
  infra.read_idempotency(text, uuid, uuid, text, text),
  infra.complete_idempotency(text, uuid, uuid, text, text, integer, uuid),
  infra.enqueue_outbox_event(uuid, text, uuid, bigint, text, integer, text, uuid, bytea)
 TO fm_d01_runtime, fm_d02_runtime, fm_d12_runtime;
RESET ROLE;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
