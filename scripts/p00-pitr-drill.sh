#!/usr/bin/env bash
set -euo pipefail

: "${POSTGRES_ADMIN_PASSWORD:?POSTGRES_ADMIN_PASSWORD is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"

recovery_root=/recovery
base_directory="${recovery_root}/base"
mkdir -p "$base_directory"
chown -R postgres:postgres "$recovery_root"
chmod 700 "$recovery_root"

export PGPASSWORD="$POSTGRES_ADMIN_PASSWORD"
runuser -u postgres -- env PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" \
  pg_basebackup --host=db --username=postgres --pgdata="$base_directory" \
  --format=plain --wal-method=stream --checkpoint=fast --progress

marker_id="$(cat /proc/sys/kernel/random/uuid)"
psql -Xq -h db -U postgres -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
  -c 'CREATE TABLE IF NOT EXISTS public.p00_pitr_marker(id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now())' \
  -c "INSERT INTO public.p00_pitr_marker(id) VALUES ('$marker_id')"
source_marker_count="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" \
  -c "SELECT count(*) FROM public.p00_pitr_marker WHERE id = '$marker_id'")"
[[ "$source_marker_count" == '1' ]] || { printf '%s\n' 'Source marker transaction did not persist.' >&2; exit 1; }
target_lsn="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" \
  -c "SELECT pg_create_restore_point('p00-pitr-drill')")"
target_wal_file="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" \
  -c "SELECT pg_walfile_name('$target_lsn'::pg_lsn)")"
printf 'PITR source marker committed: database=%s marker=%s restore-point-lsn=%s\n' \
  "$POSTGRES_DB" "$marker_id" "$target_lsn"
psql -Xq -h db -U postgres -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -c 'SELECT pg_switch_wal()' >/dev/null

target_segment_archived=false
for attempt in $(seq 1 60); do
  if [[ -f "/wal-archive/$target_wal_file" ]]; then
    target_segment_archived=true
    break
  fi
  sleep 1
done
if [[ "$target_segment_archived" != true ]]; then
  printf 'WAL archiver did not archive target segment %s.\n' "$target_wal_file" >&2
  exit 1
fi

cat >> "${base_directory}/postgresql.auto.conf" <<EOF
restore_command = 'cp /wal-archive/%f %p'
recovery_target_name = 'p00-pitr-drill'
recovery_target_action = 'promote'
port = 55432
listen_addresses = '127.0.0.1'
EOF
touch "${base_directory}/recovery.signal"
chown -R postgres:postgres "$recovery_root"
chmod 700 "$base_directory"
if ! runuser -u postgres -- pg_ctl -D "$base_directory" \
    -l "${recovery_root}/restore.log" \
    -o '-p 55432 -c listen_addresses=127.0.0.1' -w start; then
  printf '%s\n' '--- PostgreSQL PITR startup log ---' >&2
  while IFS= read -r line; do printf '%s\n' "$line" >&2; done < "${recovery_root}/restore.log"
  exit 1
fi

shutdown_restore() {
  runuser -u postgres -- pg_ctl -D "$base_directory" -m fast -w stop >/dev/null 2>&1 || true
}
trap shutdown_restore EXIT

restored=false
for attempt in $(seq 1 30); do
  if PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -h 127.0.0.1 -p 55432 \
      -U postgres -d "$POSTGRES_DB" -c 'SELECT 1' >/dev/null 2>&1; then
    restored=true
    break
  fi
  sleep 1
done
[[ "$restored" == true ]] || {
  printf '%s\n' 'Point-in-time restore did not become queryable.' >&2
  exit 1
}

promoted=false
for attempt in $(seq 1 30); do
  recovery_flag="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c 'SELECT pg_is_in_recovery()')"
  if [[ "$recovery_flag" == 'f' ]]; then
    promoted=true
    break
  fi
  sleep 1
done
if [[ "$promoted" != true ]]; then
  printf '%s\n' 'Point-in-time restore reached its target but did not promote.' >&2
  while IFS= read -r line; do printf '%s\n' "$line" >&2; done < "${recovery_root}/restore.log"
  exit 1
fi

recovery_status="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -F '|' -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c "SELECT pg_is_in_recovery(), \
    COALESCE(pg_last_wal_replay_lsn()::text, 'none'), \
    COALESCE(pg_last_xact_replay_timestamp()::text, 'none'), \
    COALESCE(to_regclass('public.p00_pitr_marker')::text, 'missing')")"
printf 'PITR recovery state: %s\n' "$recovery_status"
marker_count="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c 'SELECT count(*) FROM public.p00_pitr_marker')"
[[ "$marker_count" == '1' ]] || {
  printf '%s\n' 'Restored marker row is missing.' >&2
  exit 1
}

tenant_id="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c 'SELECT id FROM access.tenant ORDER BY created_at LIMIT 1')"
[[ -n "$tenant_id" ]] || { printf '%s\n' 'Restored test database has no tenant fixture.' >&2; exit 1; }
verification="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAtq -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d11_read_owner; \
    SELECT set_config('app.principal_id', '00000000-0000-4000-8000-000000000001', true); \
    SELECT set_config('app.tenant_id', '$tenant_id', true); \
    SELECT verified FROM audit.verify_scope('TENANT', '$tenant_id'); ROLLBACK;")"
[[ "${verification##*$'\n'}" == 't' ]] || {
  printf '%s\n' 'Restored tenant audit chain did not verify.' >&2
  exit 1
}

if PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "SELECT to_regclass('fiber.connection_claim') IS NOT NULL" | grep -qx t; then
  d05_verification="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAtq -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d05_command_owner; \
      SELECT set_config('app.principal_id', '00000000-0000-4000-8000-000000000001', true); \
      SELECT set_config('app.tenant_id', '$tenant_id', true); \
      SELECT (SELECT count(*) FROM fiber.connection_claim WHERE tenant_id='$tenant_id') || '|' || \
        (SELECT count(*) FROM fiber.d04_reference_snapshot WHERE tenant_id='$tenant_id') || '|' || \
        (SELECT count(*) FROM fiber.topology_revision_shard WHERE tenant_id='$tenant_id') || '|' || \
        (SELECT count(*) FROM fiber.d04_reference_snapshot \
          WHERE tenant_id='$tenant_id' AND snapshot_hash IS DISTINCT FROM \
            extensions.digest(convert_to(snapshot_payload::text,'UTF8'),'sha256')) || '|' || \
        (SELECT count(*) FROM fiber.connection_claim c WHERE c.tenant_id='$tenant_id' AND \
          (SELECT count(*) FROM fiber.connection_claim_endpoint e \
            WHERE e.tenant_id=c.tenant_id AND e.claim_id=c.id)<>2); ROLLBACK;")"
  d05_counts="${d05_verification##*$'\n'}"
  IFS='|' read -r d05_claims d05_snapshots d05_revisions d05_bad_snapshots d05_bad_claims <<< "$d05_counts"
  [[ "${d05_claims:-}" =~ ^[0-9]+$ && "${d05_snapshots:-}" =~ ^[0-9]+$ &&
     "${d05_revisions:-}" =~ ^[0-9]+$ && "${d05_bad_snapshots:-}" == 0 &&
     "${d05_bad_claims:-}" == 0 ]] || {
    printf 'Restored D05 invariant verification failed: %s\n' "$d05_counts" >&2
    exit 1
  }
  printf 'PITR D05 invariants verified: claims=%s snapshots=%s revision-shards=%s invalid-snapshots=%s malformed-claims=%s\n' \
    "$d05_claims" "$d05_snapshots" "$d05_revisions" "$d05_bad_snapshots" "$d05_bad_claims"
fi

recovery_tables_present="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" \
  -c "SELECT to_regclass('infra.outbox_recovery_case') IS NOT NULL")"
if [[ "$recovery_tables_present" == 't' ]]; then
  recovery_counts="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -F '|' -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "
      WITH latest_history AS (
        SELECT DISTINCT ON (case_id) case_id,case_state
          FROM infra.outbox_recovery_history ORDER BY case_id,history_sequence DESC
      )
      SELECT (SELECT count(*)::integer FROM infra.outbox_recovery_case),
             (SELECT count(*)::integer FROM infra.outbox_recovery_history),
             (SELECT count(*)::integer FROM infra.outbox_recovery_case c
                WHERE NOT EXISTS(SELECT 1 FROM infra.outbox_recovery_history h WHERE h.case_id=c.case_id)),
             (SELECT count(*)::integer FROM infra.outbox_recovery_case c
                 JOIN latest_history h USING(case_id) WHERE c.case_state<>h.case_state),
             (SELECT count(*)::integer FROM infra.outbox_recovery_case c
                 LEFT JOIN infra.idempotency_record i
                   ON i.principal_id=c.executor_principal_id
                  AND i.idempotency_key=c.execution_idempotency_key
                  AND i.resource_ref=c.case_id
                WHERE c.case_state='COMPLETED' AND i.resource_ref IS NULL),
              (SELECT count(*)::integer FROM infra.outbox_recovery_case c
                 JOIN infra.outbox_event e ON e.event_id=c.event_id
                WHERE c.case_state='COMPLETED' AND
                  (c.event_scope_kind<>e.scope_kind OR c.event_scope_id<>e.scope_id OR
                   c.producer_domain<>e.producer_domain OR c.aggregate_ref<>e.aggregate_ref OR
                   c.aggregate_version<>e.aggregate_version OR c.event_created_at<>e.created_at OR
                   c.event_type<>e.event_type OR c.schema_version<>e.schema_version OR
                   c.payload_digest<>extensions.digest(e.canonical_payload,'sha256'))),
              (SELECT count(*)::integer FROM infra.outbox_recovery_case c
                WHERE c.canonical_request_digest<>extensions.digest(convert_to(jsonb_build_object(
                    'schemaVersion',1,'scopeKind',c.authorization_scope_kind,
                    'scopeId',c.authorization_scope_id,'eventId',c.event_id,'action','REPLAY',
                    'reason',btrim(c.request_reason),'remediationReference',btrim(c.remediation_reference)
                  )::text,'UTF8'),'sha256')
                   OR (c.approval_digest IS NOT NULL AND c.approval_digest<>
                     extensions.digest(convert_to(jsonb_build_object(
                       'schemaVersion',1,'caseId',c.case_id,
                       'caseVersion',CASE WHEN c.approver_principal_id IS NOT NULL AND
                         c.case_state IN ('COMPLETED','REVOKED','EXPIRED','STALE')
                         THEN c.case_version-2 ELSE c.case_version-1 END,
                       'action',c.action,'scopeKind',c.authorization_scope_kind,
                       'scopeId',c.authorization_scope_id,'eventId',c.event_id,
                       'payloadDigest',encode(c.payload_digest,'hex'),'producerDomain',c.producer_domain,
                       'aggregateId',c.aggregate_ref,'aggregateVersion',c.aggregate_version,
                       'eventCreatedAt',c.event_created_at,'eventType',c.event_type,
                       'schemaVersion',c.schema_version,'expectedEventStatus',c.expected_event_status,
                       'canonicalRequestDigest',encode(c.canonical_request_digest,'hex'),
                       'requesterPrincipalId',c.requester_principal_id,
                       'approverPrincipalId',c.approver_principal_id,
                       'decision','APPROVE','reason',btrim(c.approval_reason)
                     )::text,'UTF8'),'sha256'))
                   OR (c.case_state='COMPLETED' AND EXISTS(
                     SELECT 1 FROM infra.idempotency_record i
                      WHERE i.scope_kind=c.authorization_scope_kind
                        AND i.scope_id=c.authorization_scope_id
                        AND i.principal_id=c.executor_principal_id
                        AND i.idempotency_key=c.execution_idempotency_key
                        AND i.resource_ref=c.case_id
                        AND (i.route<>infra._outbox_recovery_route(c.authorization_scope_kind,
                               c.authorization_scope_id,c.case_id,'execute') OR
                             i.request_hash<>extensions.digest(convert_to(jsonb_build_object(
                               'schemaVersion',1,'scopeKind',c.authorization_scope_kind,
                               'scopeId',c.authorization_scope_id,'caseId',c.case_id,
                               'caseVersion',c.case_version-1,'action','REPLAY')::text,'UTF8'),'sha256'))))),
              (SELECT count(*)::integer FROM infra.outbox_event e
               WHERE e.recovery_generation NOT BETWEEN 0 AND 3 OR
                     e.generation_attempts NOT BETWEEN 0 AND 8 OR e.attempts<e.generation_attempts),
              (WITH ordered_history AS (
                SELECT h.event_id,h.event_attempts,h.event_generation,h.generation_attempts,h.action,
                       lag(h.event_attempts) OVER(PARTITION BY h.event_id
                         ORDER BY h.occurred_at,h.history_id) AS prior_event_attempts
                  FROM infra.outbox_recovery_history h
              )
              SELECT count(*)::integer FROM ordered_history h
                JOIN infra.outbox_event e ON e.event_id=h.event_id
                WHERE (h.prior_event_attempts IS NOT NULL AND h.event_attempts<h.prior_event_attempts)
                   OR (h.action='EXECUTE' AND
                       (e.attempts<h.event_attempts OR e.recovery_generation<=h.event_generation OR
                        h.event_generation>3 OR h.generation_attempts>8))),
              (SELECT count(*)::integer FROM infra.outbox_recovery_escalation x
                 JOIN infra.outbox_event e ON e.event_id=x.event_id
                WHERE x.owner_ref<>'infrastructure-operations' OR x.escalation_state<>'OPEN' OR
                      x.recovery_generation<>3 OR x.generation_attempts<>8 OR
                      x.lifetime_attempts<>e.attempts OR
                      x.payload_digest<>extensions.digest(e.canonical_payload,'sha256') OR
                      e.status<>'DEAD' OR jsonb_array_length(x.audit_reference)=0 OR
                      EXISTS(SELECT 1 FROM jsonb_array_elements(x.audit_reference) ref(value)
                        WHERE NOT EXISTS(SELECT 1 FROM audit.audit_event a
                          WHERE a.scope_kind=ref.value->>'scopeKind'
                            AND a.scope_id=(ref.value->>'scopeId')::uuid
                            AND a.sequence=(ref.value->>'sequence')::bigint
                            AND encode(a.event_hash,'hex')=ref.value->>'hash'
                            AND a.event_type='infrastructure.outbox.recovery.escalate')))")"
  IFS='|' read -r recovery_cases recovery_history missing_history state_mismatches missing_execute_idempotency \
    completed_binding_mismatches canonical_digest_mismatches invalid_generation_counters \
    attempt_history_mismatches escalation_integrity_mismatches \
    <<< "$recovery_counts"
  [[ "${recovery_cases:-}" =~ ^[0-9]+$ && "${recovery_history:-}" =~ ^[0-9]+$ &&
      "${missing_history:-}" == 0 && "${state_mismatches:-}" == 0 &&
      "${missing_execute_idempotency:-}" == 0 &&
      "${completed_binding_mismatches:-}" == 0 &&
      "${canonical_digest_mismatches:-}" == 0 &&
      "${invalid_generation_counters:-}" == 0 &&
      "${attempt_history_mismatches:-}" == 0 &&
      "${escalation_integrity_mismatches:-}" == 0 ]] || {
    printf 'Restored recovery-state reconciliation failed: %s\n' "$recovery_counts" >&2
    exit 1
  }

  recovery_scopes="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAt -F '|' -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "
      WITH audit_refs AS (
        SELECT item.value
          FROM infra.outbox_recovery_case c
          CROSS JOIN LATERAL jsonb_each(c.audit_reference) action(name,refs)
          CROSS JOIN LATERAL jsonb_array_elements(action.refs) item(value)
        UNION ALL
        SELECT item.value
          FROM infra.outbox_recovery_escalation e
          CROSS JOIN LATERAL jsonb_array_elements(e.audit_reference) item(value)
      )
      SELECT DISTINCT item.value->>'scopeKind',item.value->>'scopeId'
        FROM audit_refs item ORDER BY 1,2")"
  verified_recovery_scopes=0
  while IFS='|' read -r scope_kind scope_id; do
    [[ -n "${scope_kind:-}" && -n "${scope_id:-}" ]] || continue
    if [[ "$scope_kind" == 'TENANT' ]]; then
      scope_verification="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAtq -h 127.0.0.1 -p 55432 \
        -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d11_read_owner; \
          SELECT set_config('app.principal_id','00000000-0000-4000-8000-000000000001',true); \
          SELECT set_config('app.tenant_id','$scope_id',true); \
          SELECT verified FROM audit.verify_scope('TENANT','$scope_id'); ROLLBACK;")"
    else
      scope_verification="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" psql -XAtq -h 127.0.0.1 -p 55432 \
        -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d11_read_owner; \
          SELECT set_config('app.principal_id','00000000-0000-4000-8000-000000000001',true); \
          SELECT set_config('app.tenant_id','',true); \
          SELECT verified FROM audit.verify_scope('PLATFORM','$scope_id'); ROLLBACK;")"
    fi
    [[ "${scope_verification##*$'\n'}" == 't' ]] || {
      printf 'Restored recovery D11 scope failed verification: %s %s (%s)\n' \
        "$scope_kind" "$scope_id" "$scope_verification" >&2
      exit 1
    }
    verified_recovery_scopes=$((verified_recovery_scopes + 1))
  done <<< "$recovery_scopes"
  printf 'PITR recovery state verified: cases=%s histories=%s scopes=%s missing-history=%s state-mismatches=%s missing-execute-idempotency=%s completed-binding-mismatches=%s canonical-digest-mismatches=%s invalid-generation-counters=%s attempt-history-mismatches=%s escalation-integrity-mismatches=%s\n' \
    "$recovery_cases" "$recovery_history" "$verified_recovery_scopes" \
    "$missing_history" "$state_mismatches" "$missing_execute_idempotency" \
    "$completed_binding_mismatches" "$canonical_digest_mismatches" \
    "$invalid_generation_counters" "$attempt_history_mismatches" "$escalation_integrity_mismatches"
fi

printf 'PITR restore verified: database=%s marker=%s tenant-chain=true restore-point-lsn=%s\n' \
  "$POSTGRES_DB" "$marker_id" "$target_lsn"
