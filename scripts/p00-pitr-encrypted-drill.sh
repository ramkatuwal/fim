#!/usr/bin/env bash
# Retrospective P00 G3 qualification variant. It does not alter the historic
# PITR script or the P02 OCI; it verifies the approved encrypted-backup requirement.
set -euo pipefail

: "${POSTGRES_ADMIN_PASSWORD:?POSTGRES_ADMIN_PASSWORD is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${FIM_PLATFORM_AUDIT_SCOPE_ID:?FIM_PLATFORM_AUDIT_SCOPE_ID is required}"
: "${PITR_BACKUP_CERT:?PITR_BACKUP_CERT is required}"
: "${PITR_BACKUP_KEY:?PITR_BACKUP_KEY is required}"
: "${PITR_DB_TLS_CERT:?PITR_DB_TLS_CERT is required}"
: "${PITR_EVIDENCE_DIR:?PITR_EVIDENCE_DIR is required}"
: "${PITR_RUN_ID:?PITR_RUN_ID is required}"

[[ "$PITR_RUN_ID" =~ ^[a-f0-9]{12}$ ]] || { printf '%s\n' 'Invalid P00 PITR run ID.' >&2; exit 2; }
for key_file in "$PITR_BACKUP_CERT" "$PITR_BACKUP_KEY" "$PITR_DB_TLS_CERT"; do
  [[ -f "$key_file" && ! -L "$key_file" ]] || { printf 'P00 test key/certificate is missing or unsafe: %s\n' "$(basename "$key_file")" >&2; exit 2; }
done
[[ "$(stat -c '%a' "$PITR_BACKUP_KEY")" == '600' ]] || { printf '%s\n' 'Backup private key must be mode 0600.' >&2; exit 2; }
[[ "$(stat -c '%a' "$PITR_DB_TLS_CERT")" == '644' ]] || { printf '%s\n' 'Database CA certificate must be mode 0644.' >&2; exit 2; }
[[ -d "$PITR_EVIDENCE_DIR" && ! -L "$PITR_EVIDENCE_DIR" ]] || { printf '%s\n' 'P00 evidence destination is missing or unsafe.' >&2; exit 2; }

recovery_root=/recovery
stage="$recovery_root/backup-stage"
restore_root="$recovery_root/restored"
artifact="$PITR_EVIDENCE_DIR/p00-backup-${PITR_RUN_ID}.cms"
metadata="$PITR_EVIDENCE_DIR/p00-backup-${PITR_RUN_ID}.json"
[[ ! -e "$artifact" && ! -e "$metadata" ]] || { printf '%s\n' 'Refusing to overwrite P00 encryption evidence.' >&2; exit 2; }
[[ "$(stat -f -c '%T' "$recovery_root")" == 'tmpfs' ]] || { printf '%s\n' 'Plaintext backup staging must be tmpfs.' >&2; exit 2; }
[[ "$(stat -f -c '%T' /wal-archive)" == 'tmpfs' ]] || { printf '%s\n' 'Plaintext WAL staging must be tmpfs.' >&2; exit 2; }
openssl x509 -in "$PITR_BACKUP_CERT" -noout >/dev/null
openssl pkey -in "$PITR_BACKUP_KEY" -noout >/dev/null

# The P00 integration overlay installs a temporary CA-signed-by-itself test
# server certificate for DNS=db. Require libpq to verify both TLS and hostname.
export PGPASSWORD="$POSTGRES_ADMIN_PASSWORD"
export PGSSLMODE=verify-full
export PGSSLROOTCERT="$PITR_DB_TLS_CERT"
tls_check="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" \
  -c "SELECT ssl::text || '|' || COALESCE(version,'none') FROM pg_stat_ssl WHERE pid=pg_backend_pid()")"
[[ "${tls_check%%|*}" == 'true' ]] || { printf 'P00 backup transport TLS was not active: %s\n' "$tls_check" >&2; exit 1; }

mkdir -p "$stage/base" "$stage/wal-archive" "$restore_root"
chown -R postgres:postgres "$recovery_root"
chmod 700 "$recovery_root" "$stage" "$stage/base" "$stage/wal-archive" "$restore_root"
postgres_ca="$recovery_root/db-server-ca.pem"
install -o postgres -g postgres -m 0644 "$PITR_DB_TLS_CERT" "$postgres_ca"
runuser -u postgres -- env PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=verify-full \
  PGSSLROOTCERT="$postgres_ca" pg_basebackup --host=db --username=postgres \
  --pgdata="$stage/base" --format=plain --wal-method=stream --checkpoint=fast --progress

marker_id="$(cat /proc/sys/kernel/random/uuid)"
psql -Xq -h db -U postgres -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
  -c 'CREATE TABLE IF NOT EXISTS public.p00_pitr_encryption_marker(id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now())' \
  -c "INSERT INTO public.p00_pitr_encryption_marker(id) VALUES ('$marker_id')"
target_name="p00-encrypted-${PITR_RUN_ID}"
target_lsn="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" \
  -c "SELECT pg_create_restore_point('$target_name')")"
target_wal_file="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" \
  -c "SELECT pg_walfile_name('$target_lsn'::pg_lsn)")"
source_counts="$(psql -XAt -F '|' -h db -U postgres -d "$POSTGRES_DB" -c \
  "SELECT (SELECT count(*) FROM identity.principal),(SELECT count(*) FROM access.tenant),\
   (SELECT count(*) FROM access.organization),(SELECT count(*) FROM access.workspace),\
   (SELECT count(*) FROM access.membership),(SELECT count(*) FROM access.membership_role),\
   (SELECT count(*) FROM audit.audit_event),(SELECT count(*) FROM audit.checkpoint),\
    (SELECT count(*) FROM infra.outbox_event),(SELECT count(*) FROM infra.consumer_inbox)")"
source_data_digest="$(psql -XAt -h db -U postgres -d "$POSTGRES_DB" -c \
  "SELECT encode(extensions.digest(convert_to(jsonb_build_object(\
    'principals',COALESCE((SELECT jsonb_agg(jsonb_build_array(id::text,issuer,subject,status,display_name) ORDER BY id) FROM identity.principal),'[]'::jsonb),\
    'tenants',COALESCE((SELECT jsonb_agg(jsonb_build_array(id::text,slug,slug_key,display_name,status,row_version) ORDER BY id) FROM access.tenant),'[]'::jsonb),\
    'organizations',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,id::text,name,name_key,status,row_version) ORDER BY tenant_id,id) FROM access.organization),'[]'::jsonb),\
    'workspaces',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,id::text,organization_id::text,name,name_key,description,status,row_version) ORDER BY tenant_id,id) FROM access.workspace),'[]'::jsonb),\
    'memberships',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,id::text,principal_id::text,status,row_version) ORDER BY tenant_id,id) FROM access.membership),'[]'::jsonb),\
    'membershipRoles',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,grant_id::text,membership_id::text,role_key,granted_by_ref::text,revoked_by_ref::text,revoked_at::text) ORDER BY tenant_id,grant_id) FROM access.membership_role),'[]'::jsonb)\
  )::text,'UTF8'),'sha256'),'hex')")"
psql -Xq -h db -U postgres -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -c 'SELECT pg_switch_wal()' >/dev/null

archived=false
for attempt in $(seq 1 60); do
  if [[ -f "/wal-archive/$target_wal_file" ]]; then archived=true; break; fi
  sleep 1
done
[[ "$archived" == true ]] || { printf 'Target WAL segment %s was not archived.\n' "$target_wal_file" >&2; exit 1; }
cp -a /wal-archive/. "$stage/wal-archive/"

cert_fingerprint="$(openssl x509 -in "$PITR_BACKUP_CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')"
tls_fingerprint="$(openssl x509 -in "$PITR_DB_TLS_CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')"
# CMS wraps a fresh content key to the separately held recipient private key;
# AES-256-GCM authenticates the complete base backup and WAL tar stream.
tar --numeric-owner --xattrs --acls -C "$stage" -cf - base wal-archive \
  | openssl cms -encrypt -binary -aes-256-gcm -in /dev/stdin -outform DER \
      -out "$artifact" -recip "$PITR_BACKUP_CERT"
chmod 600 "$artifact"
artifact_sha="$(sha256sum "$artifact" | cut -d' ' -f1)"
artifact_bytes="$(stat -c '%s' "$artifact")"

# Tampered bytes and an unrelated test key must fail before a restore is used.
tampered="$recovery_root/tampered.cms"
cp "$artifact" "$tampered"
tampered_size="$(stat -c '%s' "$tampered")"
[[ "$tampered_size" -gt 32 ]] || { printf '%s\n' 'Encrypted P00 artifact unexpectedly short.' >&2; exit 1; }
printf '\001' | dd of="$tampered" bs=1 seek=$((tampered_size - 1)) conv=notrunc status=none
if openssl cms -decrypt -binary -inform DER -in "$tampered" -recip "$PITR_BACKUP_CERT" \
    -inkey "$PITR_BACKUP_KEY" -out /dev/null 2>/dev/null; then
  printf '%s\n' 'Tampered P00 backup was accepted.' >&2
  exit 1
fi
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$recovery_root/wrong-key.pem" \
  -out "$recovery_root/wrong-cert.pem" -days 1 -subj '/CN=P00 wrong-key negative test' >/dev/null 2>&1
if openssl cms -decrypt -binary -inform DER -in "$artifact" -recip "$recovery_root/wrong-cert.pem" \
    -inkey "$recovery_root/wrong-key.pem" -out /dev/null 2>/dev/null; then
  printf '%s\n' 'P00 backup decrypted with an unrelated key.' >&2
  exit 1
fi

# Clear plaintext base/WAL copies, then restore only from the stored ciphertext.
rm -rf "$stage"
rm -f /wal-archive/*
openssl cms -decrypt -binary -inform DER -in "$artifact" -recip "$PITR_BACKUP_CERT" \
  -inkey "$PITR_BACKUP_KEY" -out "$recovery_root/restored-payload.tar"
tar --extract --file "$recovery_root/restored-payload.tar" --directory "$restore_root" \
  --no-same-owner --no-same-permissions
base_directory="$restore_root/base"
wal_directory="$restore_root/wal-archive"
[[ -d "$base_directory" && -f "$wal_directory/$target_wal_file" ]] || {
  printf '%s\n' 'Decrypted backup is missing base data or target WAL.' >&2
  exit 1
}
cat >> "$base_directory/postgresql.auto.conf" <<EOF
restore_command = 'cp $wal_directory/%f %p'
recovery_target_name = '$target_name'
recovery_target_action = 'promote'
port = 55432
listen_addresses = '127.0.0.1'
ssl = off
EOF
touch "$base_directory/recovery.signal"
chown -R postgres:postgres "$restore_root"
chmod 700 "$base_directory"
if ! runuser -u postgres -- pg_ctl -D "$base_directory" -l "$recovery_root/restore.log" \
    -o '-p 55432 -c listen_addresses=127.0.0.1 -c ssl=off' -w start; then
  printf '%s\n' 'Encrypted P00 PITR startup failed.' >&2
  while IFS= read -r line; do printf '%s\n' "$line" >&2; done < "$recovery_root/restore.log"
  exit 1
fi
shutdown_restore() { runuser -u postgres -- pg_ctl -D "$base_directory" -m fast -w stop >/dev/null 2>&1 || true; }
trap shutdown_restore EXIT

ready=false
for attempt in $(seq 1 30); do
  if PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -h 127.0.0.1 -p 55432 \
      -U postgres -d "$POSTGRES_DB" -c 'SELECT 1' >/dev/null 2>&1; then ready=true; break; fi
  sleep 1
done
[[ "$ready" == true ]] || { printf '%s\n' 'Encrypted P00 restore did not become queryable.' >&2; exit 1; }
recovery_state="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -F '|' \
  -h 127.0.0.1 -p 55432 -U postgres -d "$POSTGRES_DB" \
  -c "SELECT pg_is_in_recovery(),COALESCE(pg_last_wal_replay_lsn()::text,'none'),\
      COALESCE(to_regclass('public.p00_pitr_encryption_marker')::text,'missing')")"
[[ "${recovery_state%%|*}" == 'f' ]] || { printf 'Encrypted restore did not promote: %s\n' "$recovery_state" >&2; exit 1; }
restored_marker_count="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt \
  -h 127.0.0.1 -p 55432 -U postgres -d "$POSTGRES_DB" \
  -c "SELECT count(*) FROM public.p00_pitr_encryption_marker WHERE id='$marker_id'")"
[[ "$restored_marker_count" == '1' ]] || { printf '%s\n' 'Restored P00 marker is missing.' >&2; exit 1; }
restored_counts="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -F '|' \
  -h 127.0.0.1 -p 55432 -U postgres -d "$POSTGRES_DB" -c \
  "SELECT (SELECT count(*) FROM identity.principal),(SELECT count(*) FROM access.tenant),\
   (SELECT count(*) FROM access.organization),(SELECT count(*) FROM access.workspace),\
   (SELECT count(*) FROM access.membership),(SELECT count(*) FROM access.membership_role),\
   (SELECT count(*) FROM audit.audit_event),(SELECT count(*) FROM audit.checkpoint),\
    (SELECT count(*) FROM infra.outbox_event),(SELECT count(*) FROM infra.consumer_inbox)")"
[[ "$restored_counts" == "$source_counts" ]] || {
  printf 'P00 restore counts differ: source=%s restored=%s\n' "$source_counts" "$restored_counts" >&2
  exit 1
}
restored_data_digest="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt \
  -h 127.0.0.1 -p 55432 -U postgres -d "$POSTGRES_DB" -c \
  "SELECT encode(extensions.digest(convert_to(jsonb_build_object(\
    'principals',COALESCE((SELECT jsonb_agg(jsonb_build_array(id::text,issuer,subject,status,display_name) ORDER BY id) FROM identity.principal),'[]'::jsonb),\
    'tenants',COALESCE((SELECT jsonb_agg(jsonb_build_array(id::text,slug,slug_key,display_name,status,row_version) ORDER BY id) FROM access.tenant),'[]'::jsonb),\
    'organizations',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,id::text,name,name_key,status,row_version) ORDER BY tenant_id,id) FROM access.organization),'[]'::jsonb),\
    'workspaces',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,id::text,organization_id::text,name,name_key,description,status,row_version) ORDER BY tenant_id,id) FROM access.workspace),'[]'::jsonb),\
    'memberships',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,id::text,principal_id::text,status,row_version) ORDER BY tenant_id,id) FROM access.membership),'[]'::jsonb),\
    'membershipRoles',COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id::text,grant_id::text,membership_id::text,role_key,granted_by_ref::text,revoked_by_ref::text,revoked_at::text) ORDER BY tenant_id,grant_id) FROM access.membership_role),'[]'::jsonb)\
  )::text,'UTF8'),'sha256'),'hex')")"
[[ "$restored_data_digest" == "$source_data_digest" ]] || {
  printf 'P00 restored identity/domain data digest differs: source=%s restored=%s\n' "$source_data_digest" "$restored_data_digest" >&2
  exit 1
}
for checkpoint_scope in tenant platform; do
  checkpoint_meta="$PITR_EVIDENCE_DIR/p00-checkpoint-${PITR_RUN_ID}-${checkpoint_scope}.meta"
  [[ -f "$checkpoint_meta" && ! -L "$checkpoint_meta" ]] || {
    printf 'P00 %s checkpoint metadata is missing or unsafe.\n' "$checkpoint_scope" >&2; exit 1;
  }
  IFS='|' read -r checkpoint_kind checkpoint_scope_id checkpoint_id checkpoint_sequence \
    checkpoint_head_hash checkpoint_key_id checkpoint_signature_hex checkpoint_created_at < "$checkpoint_meta"
  [[ "$checkpoint_kind" == 'TENANT' || "$checkpoint_kind" == 'PLATFORM' ]] || {
    printf '%s\n' 'P00 checkpoint scope metadata is invalid.' >&2; exit 1;
  }
  [[ "$checkpoint_scope_id" =~ ^[0-9a-f-]{36}$ && "$checkpoint_id" =~ ^[0-9a-f-]{36}$ &&
     "$checkpoint_sequence" =~ ^[1-9][0-9]*$ && "$checkpoint_head_hash" =~ ^[0-9a-f]{64}$ &&
     "$checkpoint_key_id" =~ ^[A-Za-z0-9._-]{1,128}$ && "$checkpoint_signature_hex" =~ ^[0-9a-f]{128}$ &&
     "$checkpoint_created_at" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$ ]] || {
    printf '%s\n' 'P00 checkpoint metadata contains an invalid field.' >&2; exit 1;
  }
  checkpoint_base="$PITR_EVIDENCE_DIR/p00-checkpoint-${PITR_RUN_ID}-${checkpoint_scope}"
  [[ -f "${checkpoint_base}.canonical" && -f "${checkpoint_base}.signature" &&
     -f "${checkpoint_base}.public.pem" ]] || {
    printf 'P00 %s checkpoint verification inputs are missing.\n' "$checkpoint_scope" >&2; exit 1;
  }
  openssl pkeyutl -verify -pubin -inkey "${checkpoint_base}.public.pem" -rawin \
    -in "${checkpoint_base}.canonical" -sigfile "${checkpoint_base}.signature" >/dev/null 2>&1 || {
    printf 'Restored P00 %s checkpoint signature failed offline Ed25519 verification.\n' "$checkpoint_scope" >&2; exit 1;
  }
  checkpoint_row_count="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt \
    -h 127.0.0.1 -p 55432 -U postgres -d "$POSTGRES_DB" -c \
    "SELECT count(*) FROM audit.checkpoint WHERE checkpoint_id='$checkpoint_id' AND \
      scope_kind='$checkpoint_kind' AND scope_id='$checkpoint_scope_id' AND \
      through_sequence=$checkpoint_sequence AND encode(head_hash,'hex')='$checkpoint_head_hash' AND \
      algorithm='Ed25519' AND key_id='$checkpoint_key_id' AND \
      encode(signature,'hex')='$checkpoint_signature_hex' AND created_at='$checkpoint_created_at'::timestamptz AND \
      canonical_format_version=1")"
  [[ "$checkpoint_row_count" == '1' ]] || {
    printf 'Restored P00 %s checkpoint row does not match its signed evidence.\n' "$checkpoint_scope" >&2; exit 1;
  }
done

tenant_ids="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c 'SELECT id FROM access.tenant ORDER BY created_at,id LIMIT 2')"
tenant_id="$(printf '%s\n' "$tenant_ids" | awk 'NF {print; exit}')"
[[ -n "$tenant_id" ]] || { printf '%s\n' 'Restored P00 database has no tenant fixture.' >&2; exit 1; }
tenant_chain="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAtq -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d11_read_owner; \
    SELECT set_config('app.principal_id','00000000-0000-4000-8000-000000000001',true); \
    SELECT set_config('app.tenant_id','$tenant_id',true); SELECT verified FROM audit.verify_scope('TENANT','$tenant_id'); ROLLBACK;")"
[[ "${tenant_chain##*$'\n'}" == 't' ]] || { printf '%s\n' 'Restored tenant audit chain failed.' >&2; exit 1; }
platform_chain="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAtq -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d11_read_owner; \
    SELECT set_config('app.principal_id','00000000-0000-4000-8000-000000000001',true); \
    SELECT set_config('app.tenant_id','',true); SELECT verified FROM audit.verify_scope('PLATFORM','$FIM_PLATFORM_AUDIT_SCOPE_ID'); ROLLBACK;")"
[[ "${platform_chain##*$'\n'}" == 't' ]] || { printf '%s\n' 'Restored platform audit chain failed.' >&2; exit 1; }

empty_context_count="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAtq -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d02_runtime; \
    SELECT set_config('app.tenant_id','',true); SELECT count(*) FROM access.workspace; ROLLBACK;" \
  | awk 'NF && $0 ~ /^[0-9]+$/ {v=$0} END {print v}')"
[[ "${empty_context_count:-}" == '0' ]] || { printf 'No-context RLS returned rows: %s\n' "$empty_context_count" >&2; exit 1; }
cross_tenant_count=0
second_tenant="$(printf '%s\n' "$tenant_ids" | awk 'NF {n++; if(n==2){print; exit}}')"
if [[ -n "$second_tenant" ]]; then
  cross_tenant_count="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAtq -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_d02_runtime; \
      SELECT set_config('app.tenant_id','$tenant_id',true); \
      SELECT count(*) FROM access.workspace WHERE tenant_id='$second_tenant'; ROLLBACK;" \
    | awk 'NF && $0 ~ /^[0-9]+$/ {v=$0} END {print v}')"
  [[ "${cross_tenant_count:-}" == '0' ]] || { printf 'Cross-tenant RLS returned rows: %s\n' "$cross_tenant_count" >&2; exit 1; }
fi

# Re-present a restored consumer event through the real D11/inbox owner function.
# It must be recognized as a duplicate without adding a second inbox row.
inbox_fixture="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -F '|' -h 127.0.0.1 -p 55432 \
  -U postgres -d "$POSTGRES_DB" -c "SELECT event_id,event_type,encode(payload_digest,'hex') \
    FROM infra.consumer_inbox WHERE consumer_id='phase00-observer' ORDER BY received_at LIMIT 1")"
duplicate_delivery_result=NOT_AVAILABLE
if [[ -n "$inbox_fixture" ]]; then
  IFS='|' read -r event_id event_type payload_digest <<< "$inbox_fixture"
  [[ "$event_id" =~ ^[0-9a-f-]{36}$ && "$payload_digest" =~ ^[0-9a-f]{64}$ && "$event_type" =~ ^[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'Restored consumer inbox fixture is malformed.' >&2; exit 1;
  }
  inbox_before="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "SELECT count(*) FROM infra.consumer_inbox \
      WHERE consumer_id='phase00-observer' AND event_id='$event_id'")"
  duplicate_delivery_result="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAtq -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "BEGIN; SET LOCAL ROLE fm_worker_login; \
      SELECT infra.record_consumer_event('phase00-observer','$event_id','$event_type',decode('$payload_digest','hex')); COMMIT;")"
  duplicate_delivery_result="${duplicate_delivery_result##*$'\n'}"
  inbox_after="$(PGPASSWORD="$POSTGRES_ADMIN_PASSWORD" PGSSLMODE=disable psql -XAt -h 127.0.0.1 -p 55432 \
    -U postgres -d "$POSTGRES_DB" -c "SELECT count(*) FROM infra.consumer_inbox \
      WHERE consumer_id='phase00-observer' AND event_id='$event_id'")"
  [[ "$duplicate_delivery_result" == 'f' && "$inbox_before" == '1' && "$inbox_after" == '1' ]] || {
    printf 'Restored duplicate inbox delivery did not deduplicate: result=%s before=%s after=%s\n' \
      "$duplicate_delivery_result" "$inbox_before" "$inbox_after" >&2; exit 1;
  }
fi

cat > "$metadata" <<EOF
{"result":"PASS","runId":"$PITR_RUN_ID","scope":"synthetic P00 integration database","encryption":"CMS AES-256-GCM","transport":"PGSSLMODE=verify-full","backupStaging":"tmpfs","walStaging":"tmpfs","artifact":"$(basename "$artifact")","artifactSha256":"$artifact_sha","artifactBytes":$artifact_bytes,"backupRecipientCertificateFingerprintSha256":"$cert_fingerprint","dbTlsCertificateFingerprintSha256":"$tls_fingerprint","tamperRejected":true,"wrongKeyRejected":true,"restoredFromEncryptedArtifact":true,"restoreState":"$recovery_state","markerCount":$restored_marker_count,"sourceCounts":"$source_counts","restoredCounts":"$restored_counts","sourceIdentityAndDomainDigest":"$source_data_digest","restoredIdentityAndDomainDigest":"$restored_data_digest","identityAndDomainDigestMatched":true,"tenantAuditVerified":true,"platformAuditVerified":true,"tenantCheckpointSignatureVerified":true,"platformCheckpointSignatureVerified":true,"noContextRlsRows":$empty_context_count,"crossTenantRlsRows":$cross_tenant_count,"duplicateConsumerReplayResult":"$duplicate_delivery_result"}
EOF
chmod 600 "$artifact" "$metadata"
printf 'Encrypted P00 PITR PASS: run=%s artifact=%s sha256=%s bytes=%s AES-256-GCM TLS=verify-full tmpfs=verified tamper/wrong-key rejected restore=verified tenant/platform audit=verified RLS no-context=%s cross-tenant=%s inbox-replay=%s\n' \
  "$PITR_RUN_ID" "$(basename "$artifact")" "$artifact_sha" "$artifact_bytes" \
  "$empty_context_count" "$cross_tenant_count" "$duplicate_delivery_result"
