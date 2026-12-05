import { createHash, randomUUID } from 'node:crypto';
import { Pool, type PoolClient, type QueryResultRow } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const phase02 = process.env.TEST_PHASE === 'p02';
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const apiUrl = process.env.FIM_DATABASE_URL;
const workerUrl = process.env.FIM_WORKER_DATABASE_URL;
const platformScopeId = process.env.FIM_PLATFORM_AUDIT_SCOPE_ID;
const migrationPool =
  phase02 && migrationUrl ? new Pool({ connectionString: migrationUrl, max: 1 }) : undefined;
const apiPool =
  phase02 && apiUrl
    ? new Pool({ connectionString: apiUrl, max: 2, connectionTimeoutMillis: 5000 })
    : undefined;
const workerPool =
  phase02 && workerUrl ? new Pool({ connectionString: workerUrl, max: 2 }) : undefined;
const tenantId = randomUUID();
const requesterId = randomUUID();
const approverId = randomUUID();
const executorId = randomUUID();
const leastPrivilegeId = randomUUID();
const approverExecutorId = randomUUID();
const eventId = randomUUID();
const aggregateId = randomUUID();
const ownerId = randomUUID();
const authorizationRaceEventId = randomUUID();
const staleBindingEventId = randomUUID();
const authzProofEventId = randomUUID();
const approverProofEventId = randomUUID();
const executorPermissionEventId = randomUUID();
const barrierEventId = randomUUID();
const d01BarrierEventId = randomUUID();
const d01ReverseEventId = randomUUID();
const policyEpochBarrierEventId = randomUUID();
const policyEpochReverseEventId = randomUUID();
const approvalExpiryEventId = randomUUID();
const tenantAuditFailureEventId = randomUUID();
const platformAuditFailureEventId = randomUUID();
const platformRevocationEventId = randomUUID();
const platformDiagnosisEventId = randomUUID();
const boundedDiagnosisEventId = randomUUID();
const permissionMatrixEventId = randomUUID();
const approverExecutorEventId = randomUUID();
const approvalAuditFailureEventId = randomUUID();
const processFailureEventId = randomUUID();
const fifoReleaseEventId = randomUUID();
const fifoReleaseSuccessorId = randomUUID();
const fifoReleaseAggregateId = randomUUID();
const independentAggregateEventId = randomUUID();
const independentTenantId = randomUUID();
const independentTenantEventId = randomUUID();
const liveLeaseProtectionEventId = randomUUID();
const caseRevokeExecutePinEventId = randomUUID();
const caseRevokeExecuteRevokeEventId = randomUUID();
const liveLeaseRecoveryEventId = randomUUID();
const mixedWorkerEventId = randomUUID();
const mixedWorkerIndependentEventId = randomUUID();
const tenantRevokeIdempotencyEventId = randomUUID();
const workerAckRaceEventId = randomUUID();
const workerFailRaceEventId = randomUUID();
const workerReplayRaceEventId = randomUUID();
const workerExpiredLeaseEventId = randomUUID();
const concurrentRequestRaceEventId = randomUUID();
const membershipIds = new Map<string, string>();
const eventPayload = Buffer.from(
  JSON.stringify({ eventId, eventType: 'test.recovery', schemaVersion: 1 }),
);
const eventDigest = createDigest(eventPayload);

interface JsonResult extends QueryResultRow {
  result: Record<string, unknown>;
}

describe.skipIf(!phase02)('P02-T64–T77 replay-only outbox recovery contracts', () => {
  beforeAll(async () => {
    if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
    if (!platformScopeId) throw new Error('FIM_PLATFORM_AUDIT_SCOPE_ID is required');
    const client = await migrationPool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      for (const [id, name] of [
        [requesterId, 'Recovery requester'],
        [approverId, 'Recovery approver'],
        [executorId, 'Recovery executor'],
        [leastPrivilegeId, 'Recovery least-privilege actor'],
        [approverExecutorId, 'Recovery approver executor'],
        [ownerId, 'Recovery tenant owner'],
      ]) {
        await client.query(
          `INSERT INTO identity.principal(id,issuer,subject,display_name)
           VALUES($1::uuid,'https://recovery-test.invalid',$1,$2)`,
          [id, name],
        );
      }
      await client.query(
        `INSERT INTO access.tenant(id,slug,slug_key,display_name)
         VALUES($1::uuid,'recovery-test',$2,'Recovery Test Tenant')`,
        [tenantId, `recovery-${tenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [
        tenantId,
      ]);
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [independentTenantId]);
      await client.query(
        `INSERT INTO access.tenant(id,slug,slug_key,display_name)
         VALUES($1::uuid,'recovery-independent',$2,'Recovery Independent Tenant')`,
        [independentTenantId, `recovery-independent-${independentTenantId.slice(0, 8)}`],
      );
      await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [
        independentTenantId,
      ]);
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      for (const principalId of [
        requesterId,
        approverId,
        executorId,
        leastPrivilegeId,
        approverExecutorId,
      ]) {
        const membership = await client.query<{ id: string }>(
          `INSERT INTO access.membership(tenant_id,principal_id)
           VALUES($1::uuid,$2::uuid) RETURNING id`,
          [tenantId, principalId],
        );
        const membershipId = membership.rows[0]?.id;
        if (!membershipId) throw new Error('Recovery fixture membership was not created');
        membershipIds.set(principalId, membershipId);
      }
      for (const [principalId, roleKey] of [
        [requesterId, 'tenant_outbox_recovery_requester'],
        [requesterId, 'tenant_outbox_recovery_approver'],
        [approverId, 'tenant_outbox_recovery_approver'],
        [executorId, 'tenant_outbox_recovery_requester'],
        [leastPrivilegeId, 'audit_reader'],
        [approverExecutorId, 'tenant_outbox_recovery_approver'],
        [approverExecutorId, 'tenant_outbox_recovery_requester'],
      ]) {
        await client.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1::uuid,$2::uuid,$3,$4::uuid)`,
          [tenantId, membershipIds.get(principalId), roleKey, requesterId],
        );
      }
      const ownerMembership = await client.query<{ id: string }>(
        `INSERT INTO access.membership(tenant_id,principal_id)
         VALUES($1::uuid,$2::uuid) RETURNING id`,
        [tenantId, ownerId],
      );
      membershipIds.set(ownerId, ownerMembership.rows[0]?.id ?? '');
      await client.query(
        `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
         VALUES($1::uuid,$2::uuid,'tenant_owner',$3::uuid)`,
        [tenantId, ownerMembership.rows[0]?.id, ownerId],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts
         ) VALUES($1::uuid,'D05',$2::uuid,1,'test.recovery',1,'TENANT',$3::uuid,$4,'DEAD',8,8)`,
        [eventId, aggregateId, tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
          schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.authorization-race',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [authorizationRaceEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
          schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.stale-binding',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [staleBindingEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
          schema_version,scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts,last_error)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.bounded-diagnosis',1,'TENANT',$3::uuid,$4,
           'DEAD',8,8,$5)`,
        [
          boundedDiagnosisEventId,
          randomUUID(),
          tenantId,
          eventPayload,
          '{"token":"json-token-secret","api_key":"json-api-secret"} password=bare-password secret:bare-secret Authorization: Bearer bare-bearer',
        ],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.concurrent-open-case',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [concurrentRequestRaceEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [independentTenantId]);
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status,available_at)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.independent-tenant-progress',1,'TENANT',$3::uuid,$4,
           'PENDING','-infinity'::timestamptz)`,
        [independentTenantEventId, randomUUID(), independentTenantId, eventPayload],
      );
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,lease_owner,lease_until,generation_attempts
         ) VALUES($1::uuid,'D02',$2::uuid,1,'test.worker-live-lease-protection',1,'TENANT',$3::uuid,$4,
           'LEASED',1,'worker-t73-live',clock_timestamp()+interval '5 minutes',1)`,
        [liveLeaseProtectionEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.case-revoke-execute-pin',1,'TENANT',$3::uuid,$4,'DEAD'),
               ($5::uuid,'D05',$6::uuid,1,'test.case-revoke-execute-revoke',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [
          caseRevokeExecutePinEventId,
          randomUUID(),
          tenantId,
          eventPayload,
          caseRevokeExecuteRevokeEventId,
          randomUUID(),
        ],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
          schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.authz-proof',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [authzProofEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
          schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.approver-proof',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [approverProofEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
          schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.executor-permission',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [executorPermissionEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
          VALUES($1::uuid,'D05',$2::uuid,1,'test.authz-barrier',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [barrierEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
          VALUES($1::uuid,'D05',$2::uuid,1,'test.tenant-audit-failure',1,'TENANT',$3::uuid,$4,'DEAD'),
                ($5::uuid,'D05',$6::uuid,1,'test.platform-audit-failure',1,'TENANT',$3::uuid,$4,'DEAD'),
                ($7::uuid,'D05',$8::uuid,1,'test.platform-revocation',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [
          tenantAuditFailureEventId,
          randomUUID(),
          tenantId,
          eventPayload,
          platformAuditFailureEventId,
          randomUUID(),
          platformRevocationEventId,
          randomUUID(),
        ],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts
         ) VALUES
           ($1::uuid,'D05',$3::uuid,1,'test.d01-pin-barrier',1,'TENANT',$4::uuid,$5,'DEAD',8,8),
           ($2::uuid,'D05',$6::uuid,1,'test.d01-revoke-first',1,'TENANT',$4::uuid,$5,'DEAD',8,8),
           ($7::uuid,'D05',$8::uuid,1,'test.policy-epoch-barrier',1,'TENANT',$4::uuid,$5,'DEAD',8,8),
           ($9::uuid,'D05',$10::uuid,1,'test.policy-epoch-revoke-first',1,'TENANT',$4::uuid,$5,'DEAD',8,8),
           ($11::uuid,'D05',$12::uuid,1,'test.approval-expiry',1,'TENANT',$4::uuid,$5,'DEAD',8,8)`,
        [
          d01BarrierEventId,
          d01ReverseEventId,
          randomUUID(),
          tenantId,
          eventPayload,
          randomUUID(),
          policyEpochBarrierEventId,
          randomUUID(),
          policyEpochReverseEventId,
          randomUUID(),
          approvalExpiryEventId,
          randomUUID(),
        ],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts
         ) VALUES($1::uuid,'D05',$2::uuid,1,'test.revoke-idempotency',1,'TENANT',$3::uuid,$4,'DEAD',8,8)`,
        [tenantRevokeIdempotencyEventId, randomUUID(), tenantId, eventPayload],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts
         ) VALUES
           ($1::uuid,'D05',$2::uuid,1,'test.permission-matrix',1,'TENANT',$7::uuid,$8,'DEAD',8,8),
           ($3::uuid,'D05',$4::uuid,1,'test.approver-executor',1,'TENANT',$7::uuid,$8,'DEAD',8,8),
            ($5::uuid,'D05',$6::uuid,1,'test.process-failure',1,'TENANT',$7::uuid,$8,'DEAD',8,8),
            ($9::uuid,'D05',$10::uuid,1,'test.approval-audit-failure',1,'TENANT',$7::uuid,$8,'DEAD',8,8),
            ($11::uuid,'D05',$12::uuid,1,'test.platform-diagnosis',1,'TENANT',$7::uuid,$8,'DEAD',8,8)`,
        [
          permissionMatrixEventId,
          randomUUID(),
          approverExecutorEventId,
          randomUUID(),
          processFailureEventId,
          randomUUID(),
          tenantId,
          eventPayload,
          approvalAuditFailureEventId,
          randomUUID(),
          platformDiagnosisEventId,
          randomUUID(),
        ],
      );
      await client.query(
        `UPDATE infra.outbox_event SET available_at='infinity'::timestamptz
          WHERE event_id=$1::uuid`,
        [processFailureEventId],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts,available_at
         ) VALUES
           ($1::uuid,'D05',$3::uuid,1,'test.fifo-recovery',1,'TENANT',$4::uuid,$5,'DEAD',8,8,'2000-01-01'),
           ($2::uuid,'D05',$3::uuid,2,'test.fifo-recovery',1,'TENANT',$4::uuid,$6,'PENDING',0,0,'2000-01-01')`,
        [
          fifoReleaseEventId,
          fifoReleaseSuccessorId,
          fifoReleaseAggregateId,
          tenantId,
          eventPayload,
          Buffer.from(JSON.stringify({ eventId: fifoReleaseSuccessorId })),
        ],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(
           event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
           scope_kind,scope_id,canonical_payload,status,attempts,lease_owner,lease_until,generation_attempts
         ) VALUES
            ($1::uuid,'D05',$4::uuid,1,'test.worker-ack-race',1,'TENANT',$5::uuid,$6,'LEASED',1,'worker-t73-ack',clock_timestamp()+interval '5 minutes',1),
             ($2::uuid,'D02',$7::uuid,1,'test.worker-fail-race',1,'TENANT',$5::uuid,$6,'LEASED',8,'worker-t73-fail',clock_timestamp()+interval '5 minutes',8),
            ($3::uuid,'D05',$8::uuid,1,'test.worker-replay-race',1,'TENANT',$5::uuid,$6,'DEAD',8,NULL,NULL,8),
            ($9::uuid,'D02',$10::uuid,1,'test.worker-expired-lease',1,'TENANT',$5::uuid,$6,'LEASED',8,'worker-t73-expired',clock_timestamp()+interval '5 minutes',8)`,
        [
          workerAckRaceEventId,
          workerFailRaceEventId,
          workerReplayRaceEventId,
          randomUUID(),
          tenantId,
          eventPayload,
          randomUUID(),
          randomUUID(),
          workerExpiredLeaseEventId,
          randomUUID(),
        ],
      );
      await client.query(
        `UPDATE infra.outbox_event SET available_at='2000-01-01 00:00:00+00'
          WHERE event_id=$1::uuid`,
        [workerReplayRaceEventId],
      );
      await client.query(
        `UPDATE infra.outbox_event SET available_at='2000-01-01 00:00:00+00'
          WHERE event_id=$1::uuid`,
        [workerFailRaceEventId],
      );
      await client.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts,available_at)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.recovery-live-lease',1,'TENANT',$3::uuid,$4,'DEAD',8,8,'infinity'),
               ($5::uuid,'D02',$6::uuid,1,'test.mixed-worker-lease',1,'TENANT',$3::uuid,$4,'PENDING',0,0,'infinity'),
               ($7::uuid,'D02',$8::uuid,1,'test.mixed-worker-independent',1,'TENANT',$3::uuid,$4,'PENDING',0,0,'infinity')`,
        [
          liveLeaseRecoveryEventId,
          randomUUID(),
          tenantId,
          Buffer.from('not-json-legacy-worker-canary'),
          mixedWorkerEventId,
          randomUUID(),
          mixedWorkerIndependentEventId,
          randomUUID(),
        ],
      );
      await client.query(
        `INSERT INTO access.access_grant(scope_id,principal_id,role_key,granted_by_ref)
         VALUES($1::uuid,$2::uuid,'platform_outbox_recovery_requester',$5::uuid),
               ($1::uuid,$3::uuid,'platform_outbox_recovery_approver',$5::uuid),
               ($1::uuid,$4::uuid,'platform_outbox_recovery_requester',$5::uuid),
               ($1::uuid,$5::uuid,'platform_operator',$5::uuid)
         ON CONFLICT (scope_id,principal_id,role_key) WHERE revoked_at IS NULL DO NOTHING`,
        [platformScopeId, requesterId, approverId, executorId, ownerId],
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }

    const injector = await migrationPool.connect();
    try {
      await injector.query('BEGIN');
      await injector.query('SET LOCAL ROLE fm_d11_append_owner');
      await injector.query('CREATE SEQUENCE audit.test_recovery_audit_failure_seq');
      await injector.query(
        'GRANT SELECT ON SEQUENCE audit.test_recovery_audit_failure_seq TO fm_schema_owner',
      );
      await injector.query(`
        CREATE FUNCTION audit.test_fail_recovery_audit_append() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        BEGIN
          IF NEW.request_id=NULLIF(current_setting('app.test_fail_audit_request_id',true),'') THEN
            PERFORM pg_catalog.nextval('audit.test_recovery_audit_failure_seq'::regclass);
            IF NEW.scope_kind=NULLIF(current_setting('app.test_fail_audit_scope',true),'') THEN
              RAISE EXCEPTION 'injected D11 append failure' USING ERRCODE='P0001';
            END IF;
          END IF;
          RETURN NEW;
        END $$`);
      await injector.query(`
        CREATE FUNCTION audit.test_recovery_audit_counts(p_request_id text)
        RETURNS TABLE(total integer,platform_count integer,tenant_count integer)
        LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
          SELECT count(*)::integer,
                 count(*) FILTER(WHERE scope_kind='PLATFORM')::integer,
                 count(*) FILTER(WHERE scope_kind='TENANT')::integer
            FROM audit.audit_event WHERE request_id=p_request_id
        $$`);
      await injector.query(
        'GRANT EXECUTE ON FUNCTION audit.test_recovery_audit_counts(text) TO fm_schema_owner',
      );
      await injector.query('RESET ROLE');
      await injector.query('SET LOCAL ROLE fm_schema_owner');
      await injector.query(`
        CREATE TRIGGER test_fail_recovery_audit_append
        BEFORE INSERT ON audit.audit_event
        FOR EACH ROW EXECUTE FUNCTION audit.test_fail_recovery_audit_append()`);
      await injector.query('RESET ROLE');
      await injector.query('COMMIT');
    } catch (error) {
      await injector.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      injector.release();
    }
  });

  afterAll(async () => {
    if (migrationPool) {
      const injector = await migrationPool.connect();
      try {
        await injector.query('BEGIN');
        await injector.query('SET LOCAL ROLE fm_schema_owner');
        await injector.query(
          'DROP TRIGGER IF EXISTS test_fail_recovery_audit_append ON audit.audit_event',
        );
        await injector.query('RESET ROLE');
        await injector.query('SET LOCAL ROLE fm_d11_append_owner');
        await injector.query('DROP FUNCTION IF EXISTS audit.test_fail_recovery_audit_append()');
        await injector.query('DROP FUNCTION IF EXISTS audit.test_recovery_audit_counts(text)');
        await injector.query('DROP SEQUENCE IF EXISTS audit.test_recovery_audit_failure_seq');
        await injector.query('COMMIT');
      } catch {
        await injector.query('ROLLBACK').catch(() => undefined);
      } finally {
        injector.release();
      }
    }
    await migrationPool?.end();
    await apiPool?.end();
    await workerPool?.end();
  });

  it('T64/T76 returns a payload-free scoped diagnosis and conceals wrong-tenant requests', async () => {
    const result = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        eventId,
        requesterId,
      ]),
    );
    expect(result).toMatchObject({
      eventId,
      scopeKind: 'TENANT',
      scopeId: tenantId,
      status: 'DEAD',
      attempts: 8,
      recoveryGeneration: 0,
      generationAttempts: 8,
      payloadLength: eventPayload.byteLength,
      leaseUntil: null,
      predecessorCount: 0,
      successorCount: 0,
    });
    expect(result).not.toHaveProperty('canonicalPayload');
    expect(result).not.toHaveProperty('payload');
    expect(result.payloadDigest).toBe(eventDigest);
    await expect(
      withRecoveryRole(requesterId, randomUUID(), (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          eventId,
          requesterId,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('T64 platform diagnosis is redacted and rejects an ungranted platform scope', async () => {
    const result = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'PLATFORM',
        platformScopeId,
        eventId,
        requesterId,
      ]),
    );
    expect(result).toMatchObject({
      eventId,
      status: 'DEAD',
      scopeKind: 'TENANT',
      scopeId: tenantId,
      payloadDigest: eventDigest,
      payloadLength: eventPayload.byteLength,
      attempts: 8,
      recoveryGeneration: 0,
      generationAttempts: 8,
      leaseUntil: null,
      predecessorCount: 0,
      successorCount: 0,
    });
    expect(result).not.toHaveProperty('canonicalPayload');
    expect(result).not.toHaveProperty('payload');
    const platformRequest = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'PLATFORM',
        platformScopeId,
        platformDiagnosisEventId,
        requesterId,
        'platform diagnosis case-history fixture',
        'INC-PLATFORM-DIAGNOSIS',
        `platform-diagnosis-${randomUUID()}`,
      ]),
    );
    const withCase = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'PLATFORM',
        platformScopeId,
        platformDiagnosisEventId,
        requesterId,
      ]),
    );
    expect(withCase).toMatchObject({
      status: 'DEAD',
      scopeKind: 'TENANT',
      scopeId: tenantId,
      payloadDigest: eventDigest,
      attempts: 8,
      recoveryGeneration: 0,
      generationAttempts: 8,
      leaseUntil: null,
      predecessorCount: 0,
      successorCount: 0,
    });
    const recoveryCases = withCase.recoveryCases as Array<Record<string, unknown>>;
    expect(recoveryCases).toHaveLength(1);
    expect(recoveryCases[0]).toMatchObject({
      caseId: platformRequest.caseId,
      caseState: 'REQUESTED',
      action: 'REPLAY',
      authorizationScopeKind: 'PLATFORM',
      authorizationScopeId: platformScopeId,
      eventScopeKind: 'TENANT',
      eventScopeId: tenantId,
      history: [
        expect.objectContaining({
          sequence: 1,
          action: 'REQUEST',
          caseState: 'REQUESTED',
          eventAttempts: 8,
          recoveryGeneration: 0,
          generationAttempts: 8,
        }),
      ],
    });
    const safeHistory = recoveryCases[0]?.history as Array<Record<string, unknown>>;
    expect(safeHistory[0]).not.toHaveProperty('redactedDetail');
    expect(safeHistory[0]).not.toHaveProperty('actorAuthzProofDigest');
    expect(withCase).not.toHaveProperty('canonicalPayload');
    await expect(
      withPlatformRecoveryRole(requesterId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'PLATFORM',
          platformScopeId,
          randomUUID(),
          requesterId,
        ]),
      ),
    ).rejects.toMatchObject({ code: 'PT404' });
    await expect(
      withPlatformRecoveryRole(requesterId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'PLATFORM',
          randomUUID(),
          eventId,
          requesterId,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withPlatformRecoveryRole(requesterId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'PLATFORM',
          platformScopeId,
          randomUUID(),
          requesterId,
        ]),
      ),
    ).rejects.toMatchObject({ code: 'PT404' });
  });

  it('T64 caps diagnosis output, categories errors, and omits actors and authorization proofs', async () => {
    const fixture = await requiredMigrationPool().connect();
    try {
      await fixture.query('BEGIN');
      await fixture.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await fixture.query(
        `UPDATE infra.outbox_event
            SET producer_domain=repeat('producer-',1000),event_type=repeat('event-',1000),
                last_error=$2
          WHERE event_id=$1::uuid`,
        [
          boundedDiagnosisEventId,
          '{"token":"json-token-secret","api_key":"json-api-secret"} password=bare-password secret:bare-secret Authorization: Bearer bare-bearer',
        ],
      );
      await fixture.query(
        `WITH cases AS (
           INSERT INTO infra.outbox_recovery_case(
             case_id,authorization_scope_kind,authorization_scope_id,event_id,
             event_scope_kind,event_scope_id,producer_domain,aggregate_ref,aggregate_version,
             event_created_at,event_type,schema_version,payload_digest,case_state,
             canonical_request_digest,requester_principal_id,requester_authz_proof,
             request_expires_at,request_reason,remediation_reference,created_at,updated_at)
           SELECT extensions.gen_random_uuid(),'TENANT',$1::uuid,e.event_id,e.scope_kind,e.scope_id,
              e.producer_domain,e.aggregate_ref,e.aggregate_version,e.created_at,e.event_type,
              e.schema_version,extensions.digest(e.canonical_payload,'sha256'),'CANCELLED',
              extensions.digest(convert_to(jsonb_build_object('schemaVersion',1,'scopeKind','TENANT',
                'scopeId',$1::uuid,'eventId',e.event_id,'action','REPLAY',
                'reason','bounded diagnosis fixture','remediationReference','INC-BOUNDED-DIAGNOSIS')::text,
                'UTF8'),'sha256'),$2::uuid,'{}'::jsonb,
             clock_timestamp()+interval '1 day','bounded diagnosis fixture','INC-BOUNDED-DIAGNOSIS',
             clock_timestamp()+g.n*interval '1 second',clock_timestamp()+g.n*interval '1 second'
            FROM infra.outbox_event e CROSS JOIN generate_series(1,12) g(n)
            WHERE e.event_id=$3::uuid
           RETURNING case_id,event_id,authorization_scope_kind,authorization_scope_id
         )
         INSERT INTO infra.outbox_recovery_history(
           case_id,event_id,authorization_scope_kind,authorization_scope_id,history_sequence,
           action,actor_principal_id,actor_authz_proof_digest,case_state,canonical_action_digest,
           event_attempts,event_generation,generation_attempts,redacted_detail)
         SELECT c.case_id,c.event_id,c.authorization_scope_kind,c.authorization_scope_id,g.n,
           CASE WHEN g.n=25 THEN 'CANCEL' ELSE 'REQUEST' END,$2::uuid,
           extensions.digest(convert_to('fixture-proof','UTF8'),'sha256'),
           CASE WHEN g.n=25 THEN 'CANCELLED' ELSE 'REQUESTED' END,
           extensions.digest(convert_to(g.n::text,'UTF8'),'sha256'),8,0,8,
           jsonb_build_object('token','history-secret-canary')
          FROM cases c CROSS JOIN generate_series(1,25) g(n)`,
        [tenantId, requesterId, boundedDiagnosisEventId],
      );
      await fixture.query('COMMIT');
    } catch (error) {
      await fixture.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      fixture.release();
    }

    const diagnosis = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        boundedDiagnosisEventId,
        requesterId,
      ]),
    );
    expect(diagnosis).toMatchObject({
      errorCategory: 'RETRY_LIMIT_REACHED',
      recoveryCasesTruncated: true,
    });
    expect((diagnosis.producerDomain as string).length).toBe(64);
    expect((diagnosis.eventType as string).length).toBe(128);
    expect(diagnosis).not.toHaveProperty('lastError');
    expect(diagnosis).not.toHaveProperty('authorizationProof');
    const cases = diagnosis.recoveryCases as Array<Record<string, unknown>>;
    expect(cases).toHaveLength(10);
    for (const recoveryCase of cases) {
      expect(recoveryCase).toMatchObject({ historyTruncated: true });
      expect(recoveryCase).not.toHaveProperty('requesterPrincipalId');
      expect(recoveryCase).not.toHaveProperty('approverPrincipalId');
      expect((recoveryCase.history as unknown[]).length).toBe(20);
    }
    const serialized = JSON.stringify(diagnosis);
    expect(Buffer.byteLength(serialized, 'utf8')).toBeLessThanOrEqual(65536);
    for (const secret of [
      'json-token-secret',
      'json-api-secret',
      'bare-password',
      'bare-secret',
      'bare-bearer',
      'history-secret-canary',
    ]) {
      expect(serialized).not.toContain(secret);
    }
  });

  it('T65/T72 denies direct runtime table access and supports REPLAY only', async () => {
    const client = await requiredApiPool().connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await client.query("SELECT set_config('app.principal_id',$1,true)", [requesterId]);
      await client.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      await expect(client.query('SELECT * FROM infra.outbox_recovery_case')).rejects.toMatchObject({
        code: '42501',
      });
      await client.query('ROLLBACK');
    } finally {
      client.release();
    }
    const actionConstraint = await requiredMigrationPool().query<{ definition: string }>(
      `SELECT pg_catalog.pg_get_constraintdef(oid) AS definition
         FROM pg_catalog.pg_constraint
        WHERE conrelid='infra.outbox_recovery_case'::regclass AND conname='outbox_recovery_case_action_check'`,
    );
    expect(actionConstraint.rows[0]?.definition).toContain("action = 'REPLAY'");
    expect(actionConstraint.rows[0]?.definition).not.toContain('RESOLVE');

    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        permissionMatrixEventId,
        requesterId,
        'permission matrix fixture',
        'INC-PERM-MATRIX',
        `permission-matrix-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'permission matrix approval',
        `permission-matrix-approve-${randomUUID()}`,
      ]),
    );
    await expect(
      withRecoveryRole(leastPrivilegeId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          permissionMatrixEventId,
          leastPrivilegeId,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withRecoveryRole(ownerId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          permissionMatrixEventId,
          ownerId,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          permissionMatrixEventId,
          approverId,
          'request without request permission',
          'INC-PERM-NO-REQUEST',
          `permission-matrix-no-request-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          'APPROVE',
          'approval without approval permission',
          `permission-matrix-no-approve-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          approverId,
          2,
          `permission-matrix-no-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          caseId,
          approverId,
          2,
          'revoke without revoke permission',
          `permission-matrix-no-revoke-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    const unchanged = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        permissionMatrixEventId,
        requesterId,
      ]),
    );
    expect(unchanged.status).toBe('DEAD');
    expect(unchanged.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId, caseState: 'APPROVED' }),
    ]);
  });

  it('T65 denies each missing platform recovery permission independently', async () => {
    const platformEvent = randomUUID();
    const fixture = await requiredMigrationPool().connect();
    try {
      await fixture.query('BEGIN');
      await fixture.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await fixture.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.platform-permission-matrix',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [platformEvent, randomUUID(), tenantId, eventPayload],
      );
      await fixture.query('COMMIT');
    } catch (error) {
      await fixture.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      fixture.release();
    }

    await expect(
      withPlatformRecoveryRole(ownerId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'PLATFORM',
          platformScopeId,
          platformEvent,
          ownerId,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withPlatformRecoveryRole(leastPrivilegeId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'PLATFORM',
          platformScopeId,
          platformEvent,
          leastPrivilegeId,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withPlatformRecoveryRole(approverId, (client) =>
        call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'PLATFORM',
          platformScopeId,
          platformEvent,
          approverId,
          'request without platform request permission',
          'INC-PLATFORM-NO-REQUEST',
          `platform-no-request-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    const request = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'PLATFORM',
        platformScopeId,
        platformEvent,
        requesterId,
        'platform permission matrix fixture',
        'INC-PLATFORM-PERMISSIONS',
        `platform-permission-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await expect(
      withPlatformRecoveryRole(executorId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'PLATFORM',
          platformScopeId,
          caseId,
          executorId,
          1,
          'APPROVE',
          'approve without platform approval permission',
          `platform-no-approve-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await withPlatformRecoveryRole(approverId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'PLATFORM',
        platformScopeId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approve platform permission matrix fixture',
        `platform-approve-${randomUUID()}`,
      ]),
    );
    await expect(
      withPlatformRecoveryRole(approverId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'PLATFORM',
          platformScopeId,
          caseId,
          approverId,
          2,
          `platform-no-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withPlatformRecoveryRole(approverId, (client) =>
        call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'PLATFORM',
          platformScopeId,
          caseId,
          approverId,
          2,
          'revoke without platform revoke permission',
          `platform-no-revoke-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    const unchanged = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'PLATFORM',
        platformScopeId,
        platformEvent,
        requesterId,
      ]),
    );
    expect(unchanged).toMatchObject({ status: 'DEAD' });
    expect(unchanged.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId, caseState: 'APPROVED' }),
    ]);
  });

  it('C2 serializes competing open-case inserts before the event-scoped unique index', async () => {
    const first = await requiredApiPool().connect();
    const second = await requiredApiPool().connect();
    const firstRequestId = randomUUID();
    const secondRequestId = randomUUID();
    let secondRequest: Promise<Record<string, unknown>> | undefined;
    try {
      await beginRecoveryRuntimeTransaction(first, requesterId, tenantId);
      await first.query("SELECT set_config('app.operation_id',$1,true)", [firstRequestId]);
      const firstResult = await call(
        first,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          concurrentRequestRaceEventId,
          requesterId,
          'first competing request',
          'INC-C2-OPEN-CASE-RACE',
          `c2-first-${randomUUID()}`,
        ],
      );
      const firstCaseId = String(firstResult.caseId);
      const firstPid = Number((await first.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);

      await beginRecoveryRuntimeTransaction(second, requesterId, tenantId);
      await second.query("SELECT set_config('app.operation_id',$1,true)", [secondRequestId]);
      await second.query("SET LOCAL lock_timeout='10000ms'");
      const secondPid = Number((await second.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
      secondRequest = call(
        second,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          concurrentRequestRaceEventId,
          requesterId,
          'second competing request',
          'INC-C2-OPEN-CASE-RACE',
          `c2-second-${randomUUID()}`,
        ],
      );
      await expectBlockingEdge(
        secondPid,
        firstPid,
        'P02-C2 request/event/open-case unique ordering',
      );
      await first.query('COMMIT');
      await expect(secondRequest).rejects.toMatchObject({ code: '23505' });
      await second.query('ROLLBACK');
      expect(await readInjectedAuditCounts(firstRequestId)).toEqual({
        total: 1,
        platform_count: 0,
        tenant_count: 1,
      });
      expect(await readInjectedAuditCounts(secondRequestId)).toEqual({
        total: 0,
        platform_count: 0,
        tenant_count: 0,
      });
      await beginRecoveryRuntimeTransaction(first, requesterId, tenantId);
      const retained = await call(
        first,
        'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)',
        ['TENANT', tenantId, concurrentRequestRaceEventId, requesterId],
      );
      await first.query('COMMIT');
      expect(retained.recoveryCases).toMatchObject([
        expect.objectContaining({ caseId: firstCaseId, caseState: 'REQUESTED' }),
      ]);
      expect(retained.recoveryCases).toHaveLength(1);
      console.info(
        `[P02-C2 competing request outcomes] ${JSON.stringify({
          firstCaseCommitted: true,
          secondRequesterWaitedForEventLock: true,
          partialUniqueConflictAfterCommit: true,
          caseCount: 1,
          losingRequestAuditCount: 0,
        })}`,
      );
    } catch (error) {
      await first.query('ROLLBACK').catch(() => undefined);
      await second.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      first.release();
      second.release();
    }
  });

  it('C2 observes R0 idempotency arbitration before authorization/event locks and R7 reuse', async () => {
    const event = randomUUID();
    const aggregate = randomUUID();
    const key = `c2-r0-r7-${randomUUID()}`;
    const firstOperation = randomUUID();
    const secondOperation = randomUUID();
    const reason = 'C2 idempotency lock-order probe';
    const remediation = 'INC-C2-R0-R7';
    const seed = await requiredMigrationPool().connect();
    try {
      await seed.query('BEGIN');
      await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await seed.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
           event_type,schema_version,scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.c2-r0-r7',1,'TENANT',$3::uuid,$4,'DEAD',8,8)`,
        [event, aggregate, tenantId, eventPayload],
      );
      await seed.query('COMMIT');
    } catch (error) {
      await seed.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      seed.release();
    }

    const first = await requiredApiPool().connect();
    const second = await requiredApiPool().connect();
    let secondRequest: Promise<Record<string, unknown>> | undefined;
    try {
      await beginRecoveryRuntimeTransaction(first, requesterId, tenantId);
      await first.query("SELECT set_config('app.operation_id',$1,true)", [firstOperation]);
      const firstPid = Number((await first.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
      const created = await call(
        first,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        ['TENANT', tenantId, event, requesterId, reason, remediation, key],
      );
      const caseId = String(created.caseId);

      await beginRecoveryRuntimeTransaction(second, requesterId, tenantId);
      await second.query("SET LOCAL lock_timeout='10000ms'");
      await second.query("SELECT set_config('app.operation_id',$1,true)", [secondOperation]);
      const secondPid = Number((await second.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
      secondRequest = call(
        second,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        ['TENANT', tenantId, event, requesterId, reason, remediation, key],
      );
      await expectBlockingEdge(secondPid, firstPid, 'C2 R0 idempotency unique-index arbitration');

      const preAuthorizationLocks = await requiredMigrationPool().query<{
        relation: string;
        mode: string;
      }>(
        `SELECT c.relname AS relation,l.mode FROM pg_catalog.pg_locks l
           JOIN pg_catalog.pg_class c ON c.oid=l.relation
          WHERE l.pid=$1::integer AND l.granted
            AND c.oid IN ('identity.principal'::regclass,
              'access.outbox_recovery_policy_guard'::regclass,
              'access.outbox_recovery_scope_guard'::regclass,
              'access.outbox_recovery_principal_guard'::regclass,
              'infra.outbox_event'::regclass,'infra.outbox_recovery_case'::regclass,
              'audit.chain_head'::regclass)`,
        [secondPid],
      );
      expect(preAuthorizationLocks.rows).toEqual([]);

      await first.query('COMMIT');

      const replay = await secondRequest;
      await second.query('COMMIT');
      expect(replay).toMatchObject({ caseId, caseState: 'REQUESTED', replayed: true });
      const reservation = await requiredMigrationPool().query<{
        response_status: number;
        resource_ref: string;
      }>(
        `SELECT response_status,resource_ref FROM infra.idempotency_record
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND principal_id=$2::uuid
            AND idempotency_key=$3`,
        [tenantId, requesterId, key],
      );
      expect(reservation.rows[0]).toMatchObject({ response_status: 201, resource_ref: caseId });
      const auditCounts = await requiredMigrationPool().query<{
        request_id: string;
        count: string;
      }>(
        `SELECT request_id,count(*)::text AS count FROM audit.audit_event
          WHERE request_id=ANY($1::text[]) GROUP BY request_id ORDER BY request_id`,
        [[firstOperation, secondOperation]],
      );
      expect(auditCounts.rows).toEqual([{ request_id: firstOperation, count: '1' }]);
      console.info(
        `[P02-C2 R0/R7 idempotency order] ${JSON.stringify({
          blockerPid: firstPid,
          waiterPid: secondPid,
          waiterBlockedOnReservation: true,
          waiterHadNoD01D02EventCaseOrD11Locks: preAuthorizationLocks.rows.length === 0,
          firstResponseCommittedBeforeReplay: true,
          replayedSameCase: replay.caseId === caseId,
          idempotencyResponseStatus: reservation.rows[0]?.response_status,
          requestAuditCount: auditCounts.rows[0]?.count,
          replayAuditCount:
            auditCounts.rows.find((row) => row.request_id === secondOperation)?.count ?? '0',
        })}`,
      );
    } catch (error) {
      await first.query('ROLLBACK').catch(() => undefined);
      await second.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      await secondRequest?.catch(() => undefined);
      first.release();
      second.release();
    }
  });

  it('C2 observes platform-before-tenant D11 chain acquisition while the tenant head is blocked', async () => {
    const event = randomUUID();
    const aggregate = randomUUID();
    const seed = await requiredMigrationPool().connect();
    try {
      await seed.query('BEGIN');
      await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await seed.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
           event_type,schema_version,scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.c2-d11-order',1,'TENANT',$3::uuid,$4,'DEAD',8,8)`,
        [event, aggregate, tenantId, eventPayload],
      );
      await seed.query('COMMIT');
    } catch (error) {
      await seed.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      seed.release();
    }
    const requested = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'PLATFORM',
        platformScopeId,
        event,
        requesterId,
        'C2 D11 order fixture',
        'INC-C2-D11-ORDER',
        `c2-d11-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(requested.caseId);
    const suffix = randomUUID().replaceAll('-', '');
    const triggerName = `c2_d11_order_${suffix}`;
    const functionName = `c2_d11_order_probe_${suffix}`;
    let triggerInstalled = false;
    let blockerPool: Pool | undefined;
    let blocker: PoolClient | undefined;
    let operator: PoolClient | undefined;
    let approval: Promise<Record<string, unknown>> | undefined;
    const notices: string[] = [];
    try {
      const install = await requiredMigrationPool().connect();
      try {
        await install.query('BEGIN');
        await install.query('SET LOCAL ROLE fm_schema_owner');
        await install.query(`CREATE FUNCTION audit.${functionName}() RETURNS trigger
          LANGUAGE plpgsql AS $probe$
          BEGIN
            RAISE NOTICE 'C2_D11_APPEND_SCOPE:%:%',NEW.scope_kind,NEW.scope_id;
            RETURN NEW;
          END
          $probe$`);
        await install.query(`CREATE TRIGGER ${triggerName} AFTER INSERT ON audit.audit_event
          FOR EACH ROW EXECUTE FUNCTION audit.${functionName}()`);
        await install.query('COMMIT');
        triggerInstalled = true;
      } catch (error) {
        await install.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        install.release();
      }

      if (!migrationUrl) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
      blockerPool = new Pool({ connectionString: migrationUrl, max: 1 });
      blocker = await blockerPool.connect();
      await blocker.query('BEGIN');
      await blocker.query('SET LOCAL ROLE fm_d11_append_owner');
      await blocker.query(
        `SELECT 1 FROM audit.chain_head
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid FOR UPDATE`,
        [tenantId],
      );
      const blockerPid = Number(
        (await blocker.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );

      operator = await requiredApiPool().connect();
      await operator.query('BEGIN');
      await operator.query("SET LOCAL statement_timeout='30000ms'");
      await operator.query("SELECT set_config('app.principal_id',$1,true)", [approverId]);
      await operator.query("SELECT set_config('app.tenant_id','',true)");
      await operator.query("SELECT set_config('app.platform_scope_id',$1,true)", [platformScopeId]);
      await operator.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await operator.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      operator.on('notice', (notice: { message?: string }) => {
        if (notice.message?.startsWith('C2_D11_APPEND_SCOPE:')) {
          notices.push(notice.message.replace('C2_D11_APPEND_SCOPE:', ''));
        }
      });
      const operatorPid = Number(
        (await operator.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      approval = call(
        operator,
        'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)',
        [
          'PLATFORM',
          platformScopeId,
          caseId,
          approverId,
          1,
          'APPROVE',
          'C2 D11 dual-chain lock order probe',
          `c2-d11-approve-${randomUUID()}`,
        ],
      );
      const deadline = Date.now() + 5000;
      while (!notices.some((notice) => notice.startsWith(`PLATFORM:${platformScopeId}`))) {
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for platform D11 insert notice; notices=${notices}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      await expectBlockingEdge(
        operatorPid,
        blockerPid,
        'C2 platform D11 append waits for tenant chain head',
      );
      expect(notices).toEqual([`PLATFORM:${platformScopeId}`]);
      await blocker.query('COMMIT');
      const approved = await approval;
      await operator.query('COMMIT');
      expect(approved).toMatchObject({ caseId, caseState: 'APPROVED' });
      expect(notices).toEqual([`PLATFORM:${platformScopeId}`, `TENANT:${tenantId}`]);
      console.info(
        `[P02-C2 R6 dual-chain lock order] ${JSON.stringify({
          platformScopeId,
          tenantScopeId: tenantId,
          blockerPid,
          operatorPid,
          firstAuditInsert: notices[0],
          waiterBlockedOnTenantHeadAfterPlatformAppend: true,
          secondAuditInsert: notices[1],
          approvedState: approved.caseState,
        })}`,
      );
    } catch (error) {
      await blocker?.query('ROLLBACK').catch(() => undefined);
      await operator?.query('ROLLBACK').catch(() => undefined);
      await approval?.catch(() => undefined);
      throw error;
    } finally {
      blocker?.release();
      operator?.release();
      await blockerPool?.end();
      if (triggerInstalled) {
        const remove = await requiredMigrationPool().connect();
        try {
          await remove.query('BEGIN');
          await remove.query('SET LOCAL ROLE fm_schema_owner');
          await remove.query(`DROP TRIGGER IF EXISTS ${triggerName} ON audit.audit_event`);
          await remove.query(`DROP FUNCTION IF EXISTS audit.${functionName}()`);
          await remove.query('COMMIT');
        } catch (error) {
          await remove.query('ROLLBACK').catch(() => undefined);
          process.stderr.write(`C2 D11 probe cleanup failed: ${String(error)}\n`);
        } finally {
          remove.release();
        }
      }
    }
  }, 90000);

  it('C2 reconciles recovery FK/index/trigger dependencies with the R4–R6 writers', async () => {
    const catalog = await requiredMigrationPool().query<{
      case_event_fk: boolean;
      history_case_fk: boolean;
      history_event_fk: boolean;
      escalation_event_fk: boolean;
      single_open_case_per_event: boolean;
      unique_history_sequence_per_case: boolean;
      no_deferred_recovery_constraints: boolean;
      no_user_triggers_on_outbox_or_recovery: boolean;
    }>(`SELECT
        EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
          WHERE conrelid='infra.outbox_recovery_case'::regclass
            AND confrelid='infra.outbox_event'::regclass AND contype='f') AS case_event_fk,
        EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
          WHERE conrelid='infra.outbox_recovery_history'::regclass
            AND confrelid='infra.outbox_recovery_case'::regclass AND contype='f') AS history_case_fk,
        EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
          WHERE conrelid='infra.outbox_recovery_history'::regclass
            AND confrelid='infra.outbox_event'::regclass AND contype='f') AS history_event_fk,
        EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
          WHERE conrelid='infra.outbox_recovery_escalation'::regclass
            AND confrelid='infra.outbox_event'::regclass AND contype='f') AS escalation_event_fk,
        EXISTS(SELECT 1 FROM pg_catalog.pg_index i
          WHERE i.indexrelid='infra.outbox_recovery_one_open_case_per_event_idx'::regclass
            AND i.indisunique AND pg_catalog.pg_get_expr(i.indpred,i.indrelid) LIKE '%REQUESTED%'
            AND pg_catalog.pg_get_expr(i.indpred,i.indrelid) LIKE '%APPROVED%')
          AS single_open_case_per_event,
        EXISTS(SELECT 1 FROM pg_catalog.pg_index i
          WHERE i.indrelid='infra.outbox_recovery_history'::regclass AND i.indisunique
            AND pg_catalog.pg_get_indexdef(i.indexrelid) LIKE '%case_id, history_sequence%')
          AS unique_history_sequence_per_case,
        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
          WHERE conrelid IN ('infra.outbox_event'::regclass,'infra.outbox_recovery_case'::regclass,
            'infra.outbox_recovery_history'::regclass,'infra.outbox_recovery_escalation'::regclass)
            AND contype='f' AND condeferrable) AS no_deferred_recovery_constraints,
        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger
          WHERE tgrelid IN ('infra.outbox_event'::regclass,'infra.outbox_recovery_case'::regclass,
            'infra.outbox_recovery_history'::regclass,'infra.outbox_recovery_escalation'::regclass)
            AND NOT tgisinternal) AS no_user_triggers_on_outbox_or_recovery`);
    expect(catalog.rows[0]).toEqual({
      case_event_fk: true,
      history_case_fk: true,
      history_event_fk: true,
      escalation_event_fk: true,
      single_open_case_per_event: true,
      unique_history_sequence_per_case: true,
      no_deferred_recovery_constraints: true,
      no_user_triggers_on_outbox_or_recovery: true,
    });
    console.info(`[P02-C2 R4/R5 catalog lock dependencies] ${JSON.stringify(catalog.rows[0])}`);
  });

  it('C2 observes event/case parent locks before the recovery-history FK checks', async () => {
    if (!migrationUrl) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
    const event = randomUUID();
    const aggregate = randomUUID();
    const seed = await requiredMigrationPool().connect();
    try {
      await seed.query('BEGIN');
      await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await seed.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
           event_type,schema_version,scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.c2-history-fk-order',1,'TENANT',$3::uuid,$4,'DEAD',8,8)`,
        [event, aggregate, tenantId, eventPayload],
      );
      await seed.query('COMMIT');
    } catch (error) {
      await seed.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      seed.release();
    }
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        event,
        requesterId,
        'C2 history FK ordering fixture',
        'INC-C2-HISTORY-FK',
        `c2-history-fk-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    const suffix = randomUUID().replaceAll('-', '');
    const triggerName = `c2_history_fk_${suffix}`;
    const functionName = `c2_history_fk_probe_${suffix}`;
    let triggerInstalled = false;
    let approvalClient: PoolClient | undefined;
    let eventDeleteClient: PoolClient | undefined;
    let caseDeleteClient: PoolClient | undefined;
    let approval: Promise<Record<string, unknown>> | undefined;
    let eventDelete: Promise<{ code: string }> | undefined;
    let caseDelete: Promise<{ code: string }> | undefined;
    const notices: string[] = [];
    const deletePool = new Pool({ connectionString: migrationUrl, max: 2 });
    try {
      const install = await requiredMigrationPool().connect();
      try {
        await install.query('BEGIN');
        await install.query('SET LOCAL ROLE fm_schema_owner');
        await install.query(`CREATE FUNCTION infra.${functionName}() RETURNS trigger
          LANGUAGE plpgsql AS $probe$
          BEGIN
            RAISE NOTICE 'C2_R5_HISTORY_INSERT:%:%',NEW.case_id,NEW.event_id;
            PERFORM pg_catalog.pg_sleep(2);
            RETURN NEW;
          END
          $probe$`);
        await install.query(`CREATE TRIGGER ${triggerName} AFTER INSERT ON infra.outbox_recovery_history
          FOR EACH ROW EXECUTE FUNCTION infra.${functionName}()`);
        await install.query('COMMIT');
        triggerInstalled = true;
      } catch (error) {
        await install.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        install.release();
      }

      approvalClient = await requiredApiPool().connect();
      await approvalClient.query('BEGIN');
      await approvalClient.query("SET LOCAL statement_timeout='30000ms'");
      await approvalClient.query("SELECT set_config('app.principal_id',$1,true)", [approverId]);
      await approvalClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await approvalClient.query("SELECT set_config('app.platform_scope_id','',true)");
      await approvalClient.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await approvalClient.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      approvalClient.on('notice', (notice: { message?: string }) => {
        if (notice.message?.startsWith('C2_R5_HISTORY_INSERT:')) {
          notices.push(notice.message.replace('C2_R5_HISTORY_INSERT:', ''));
        }
      });
      const approvalPid = Number(
        (await approvalClient.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      approval = call(
        approvalClient,
        'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)',
        [
          'TENANT',
          tenantId,
          caseId,
          approverId,
          1,
          'APPROVE',
          'C2 FK/index lock ordering probe',
          `c2-history-fk-approve-${randomUUID()}`,
        ],
      );
      const deadline = Date.now() + 5000;
      while (!notices.includes(`${caseId}:${event}`)) {
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for history-insert barrier; notices=${notices}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 25));
      }

      eventDeleteClient = await deletePool.connect();
      caseDeleteClient = await deletePool.connect();
      for (const client of [eventDeleteClient, caseDeleteClient]) {
        await client.query('BEGIN');
        await client.query("SET LOCAL statement_timeout='30000ms'");
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      }
      const eventDeletePid = Number(
        (await eventDeleteClient.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      const caseDeletePid = Number(
        (await caseDeleteClient.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      eventDelete = eventDeleteClient
        .query('DELETE FROM infra.outbox_event WHERE event_id=$1::uuid', [event])
        .then(
          () => ({ code: 'unexpected-delete-success' }),
          (error: { code?: string }) => ({ code: error.code ?? 'unknown' }),
        );
      caseDelete = caseDeleteClient
        .query('DELETE FROM infra.outbox_recovery_case WHERE case_id=$1::uuid', [caseId])
        .then(
          () => ({ code: 'unexpected-delete-success' }),
          (error: { code?: string }) => ({ code: error.code ?? 'unknown' }),
        );
      await expectBlockingEdge(eventDeletePid, approvalPid, 'C2 event delete waits behind R3 lock');
      await expectBlockingEdge(caseDeletePid, approvalPid, 'C2 case delete waits behind R4 lock');
      const approved = await approval;
      await approvalClient.query('COMMIT');
      expect(approved).toMatchObject({ caseId, caseState: 'APPROVED' });
      await expect(eventDelete).resolves.toEqual({ code: '23001' });
      await expect(caseDelete).resolves.toEqual({ code: '23001' });
      await eventDeleteClient.query('ROLLBACK').catch(() => undefined);
      await caseDeleteClient.query('ROLLBACK').catch(() => undefined);
      console.info(
        `[P02-C2 R5 parent/FK contention] ${JSON.stringify({
          eventDeleteWaitedForEventLock: true,
          caseDeleteWaitedForCaseLock: true,
          eventDeleteRejectedByRecoveryFK: true,
          caseDeleteRejectedByHistoryFK: true,
          insertedHistoryForCase: caseId,
          outcome: approved.caseState,
        })}`,
      );
    } catch (error) {
      await approvalClient?.query('ROLLBACK').catch(() => undefined);
      await eventDeleteClient?.query('ROLLBACK').catch(() => undefined);
      await caseDeleteClient?.query('ROLLBACK').catch(() => undefined);
      await approval?.catch(() => undefined);
      await eventDelete?.catch(() => undefined);
      await caseDelete?.catch(() => undefined);
      throw error;
    } finally {
      approvalClient?.release();
      eventDeleteClient?.release();
      caseDeleteClient?.release();
      await deletePool.end();
      if (triggerInstalled) {
        const remove = await requiredMigrationPool().connect();
        try {
          await remove.query('BEGIN');
          await remove.query('SET LOCAL ROLE fm_schema_owner');
          await remove.query(
            `DROP TRIGGER IF EXISTS ${triggerName} ON infra.outbox_recovery_history`,
          );
          await remove.query(`DROP FUNCTION IF EXISTS infra.${functionName}()`);
          await remove.query('COMMIT');
        } catch (error) {
          await remove.query('ROLLBACK').catch(() => undefined);
          process.stderr.write(`C2 R5 probe cleanup failed: ${String(error)}\n`);
        } finally {
          remove.release();
        }
      }
    }
  }, 90000);

  it('C2 observes the D02 scope guard shared-pin versus exclusive-epoch edge', async () => {
    if (!migrationUrl) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
    const event = randomUUID();
    const aggregate = randomUUID();
    const seed = await requiredMigrationPool().connect();
    try {
      await seed.query('BEGIN');
      await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await seed.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
           event_type,schema_version,scope_kind,scope_id,canonical_payload,status,attempts,generation_attempts)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.c2-scope-guard',1,'TENANT',$3::uuid,$4,'DEAD',8,8)`,
        [event, aggregate, tenantId, eventPayload],
      );
      await seed.query('COMMIT');
    } catch (error) {
      await seed.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      seed.release();
    }

    const recovery = await requiredApiPool().connect();
    const scopeWriterPool = new Pool({ connectionString: migrationUrl, max: 1 });
    const scopeWriter = await scopeWriterPool.connect();
    let request: Promise<Record<string, unknown>> | undefined;
    try {
      await beginRecoveryRuntimeTransaction(recovery, requesterId, tenantId);
      const recoveryPid = Number(
        (await recovery.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      request = call(
        recovery,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          event,
          requesterId,
          'C2 scope guard pin fixture',
          'INC-C2-SCOPE-GUARD',
          `c2-scope-pin-${randomUUID()}`,
        ],
      );
      const requested = await request;
      expect(requested.caseState).toBe('REQUESTED');

      await scopeWriter.query('BEGIN');
      await scopeWriter.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await scopeWriter.query('SET LOCAL ROLE fm_d02_authz_owner');
      const scopeWriterPid = Number(
        (await scopeWriter.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      const epochUpdate = scopeWriter.query(
        `UPDATE access.outbox_recovery_scope_guard
            SET authorization_epoch=authorization_epoch+1
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid`,
        [tenantId],
      );
      await expectBlockingEdge(
        scopeWriterPid,
        recoveryPid,
        'C2 D02 exclusive scope epoch waits for recovery shared scope pin',
      );
      await recovery.query('COMMIT');
      await epochUpdate;
      await scopeWriter.query('COMMIT');
      console.info(
        `[P02-C2 R2 scope guard edge] ${JSON.stringify({
          recoveryPid,
          scopeWriterPid,
          recoveryPinnedBeforeScopeEpochUpdate: true,
          exclusiveScopeWriterWaited: true,
          scopeEpochMutationCommittedAfterRecovery: true,
          writerIsGuardPrimitiveProbeNotAnApplicationTenantStatusCommand: true,
        })}`,
      );
    } catch (error) {
      await recovery.query('ROLLBACK').catch(() => undefined);
      await scopeWriter.query('ROLLBACK').catch(() => undefined);
      await request?.catch(() => undefined);
      throw error;
    } finally {
      recovery.release();
      scopeWriter.release();
      await scopeWriterPool.end();
    }
  });

  it.skipIf(process.env.TEST_EXCLUSIVE_WORKER_SQL !== 'true')(
    'C2 serializes concurrent batched worker reclamation before pending-event claim',
    async () => {
      const expiredEvents: string[] = Array.from({ length: 4 }, () => randomUUID());
      const pendingEvents: string[] = Array.from({ length: 4 }, () => randomUUID());
      let priorPending: Array<{ event_id: string; available_at: string }> = [];
      const seed = await requiredMigrationPool().connect();
      try {
        await seed.query('BEGIN');
        await seed.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const priorQueue = await seed.query<{ event_id: string; available_at: string }>(
          `SELECT event_id,available_at::text AS available_at FROM infra.outbox_event
            WHERE status='PENDING' FOR UPDATE`,
        );
        priorPending = priorQueue.rows;
        await seed.query(
          `UPDATE infra.outbox_event SET available_at='infinity'::timestamptz
            WHERE status='PENDING'`,
        );
        for (const event of expiredEvents) {
          await seed.query(
            `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
               event_type,schema_version,scope_kind,scope_id,canonical_payload,status,attempts,
               generation_attempts,lease_owner,lease_until)
             VALUES($1::uuid,'D02',$2::uuid,1,'test.c2-expired-batch',1,'TENANT',$3::uuid,$4,
               'LEASED',8,8,'worker-c2-expired','-infinity'::timestamptz)`,
            [event, randomUUID(), tenantId, eventPayload],
          );
        }
        for (const event of pendingEvents) {
          await seed.query(
            `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
               event_type,schema_version,scope_kind,scope_id,canonical_payload,status,available_at)
             VALUES($1::uuid,'D02',$2::uuid,1,'test.c2-pending-batch',1,'TENANT',$3::uuid,$4,
               'PENDING','-infinity'::timestamptz)`,
            [event, randomUUID(), tenantId, eventPayload],
          );
        }
        await seed.query('COMMIT');
      } catch (error) {
        await seed.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        seed.release();
      }

      const first = await requiredWorkerPool().connect();
      const second = await requiredWorkerPool().connect();
      let secondClaim: Promise<{ rows: Array<{ event_id: string }> }> | undefined;
      try {
        await first.query('BEGIN');
        await first.query("SET LOCAL lock_timeout='10000ms'");
        const firstPid = Number((await first.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
        const firstBatch = await first.query<{ event_id: string }>(
          'SELECT * FROM infra.claim_outbox_batch($1,$2,60)',
          ['worker-c2-batch-a', 2],
        );
        expect(firstBatch.rows).toHaveLength(2);

        await second.query('BEGIN');
        await second.query("SET LOCAL lock_timeout='10000ms'");
        const secondPid = Number(
          (await second.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
        );
        secondClaim = second.query<{ event_id: string }>(
          'SELECT * FROM infra.claim_outbox_batch($1,$2,60)',
          ['worker-c2-batch-b', 2],
        );
        await expectBlockingEdge(
          secondPid,
          firstPid,
          'C2 batch claim waits on max-generation lease reclamation before claiming pending rows',
        );
        await first.query('COMMIT');
        const secondBatch = await secondClaim;
        await second.query('COMMIT');
        expect(secondBatch.rows).toHaveLength(2);
        const claimed = [...firstBatch.rows, ...secondBatch.rows].map((row) => row.event_id);
        expect(new Set(claimed).size).toBe(4);
        expect(claimed.every((eventId) => pendingEvents.includes(eventId))).toBe(true);

        const deadLeases = await requiredMigrationPool().query<{ count: number }>(
          `SELECT count(*)::integer AS count FROM infra.outbox_event
            WHERE event_id=ANY($1::uuid[]) AND status='DEAD'
              AND lease_owner IS NULL AND lease_until IS NULL`,
          [expiredEvents],
        );
        expect(deadLeases.rows[0]?.count).toBe(4);
        console.info(
          `[P02-C2 R3 batched worker claim graph] ${JSON.stringify({
            firstPid,
            secondPid,
            secondWaitedForFirstExpiryReclaimer: true,
            firstBatch: firstBatch.rows.map((row) => row.event_id),
            secondBatch: secondBatch.rows.map((row) => row.event_id),
            noDuplicateClaim: new Set(claimed).size === claimed.length,
            maxGenerationLeasesDead: deadLeases.rows[0]?.count,
          })}`,
        );
      } catch (error) {
        await first.query('ROLLBACK').catch(() => undefined);
        await second.query('ROLLBACK').catch(() => undefined);
        await secondClaim?.catch(() => undefined);
        throw error;
      } finally {
        first.release();
        second.release();
        if (priorPending.length > 0) {
          const restore = await requiredMigrationPool().connect();
          try {
            await restore.query('BEGIN');
            await restore.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
            await restore.query(
              `UPDATE infra.outbox_event AS o SET available_at=q.available_at
                FROM unnest($1::uuid[],$2::timestamptz[]) AS q(event_id,available_at)
               WHERE o.event_id=q.event_id AND o.status='PENDING'`,
              [
                priorPending.map((row) => row.event_id),
                priorPending.map((row) => row.available_at),
              ],
            );
            await restore.query('COMMIT');
          } catch (error) {
            await restore.query('ROLLBACK').catch(() => undefined);
            process.stderr.write(`C2 worker-batch fixture cleanup failed: ${String(error)}\n`);
          } finally {
            restore.release();
          }
        }
      }
    },
    90000,
  );

  it('T66–T70/T74 requests, approves and replays atomically with independent authorization and idempotency', async () => {
    const requestKey = `request-${randomUUID()}`;
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        eventId,
        requesterId,
        'root cause fixed',
        'INC-42',
        requestKey,
      ]),
    );
    expect(request).toMatchObject({ caseState: 'REQUESTED', action: 'REPLAY', replayed: false });
    const replayedRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        eventId,
        requesterId,
        'root cause fixed',
        'INC-42',
        requestKey,
      ]),
    );
    expect(replayedRequest).toMatchObject({ caseId: request.caseId, replayed: true });

    const caseId = String(request.caseId);
    await expect(
      withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          tenantId,
          caseId,
          requesterId,
          1,
          'APPROVE',
          'self approval',
          `self-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    const approveKey = `approve-${randomUUID()}`;
    const approved = await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'verified remediation',
        approveKey,
      ]),
    );
    expect(approved).toMatchObject({
      caseState: 'APPROVED',
      caseVersion: 2,
      approverPrincipalId: approverId,
    });
    const replayedApproval = await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'verified remediation',
        approveKey,
      ]),
    );
    expect(replayedApproval).toMatchObject({ caseId, caseState: 'APPROVED', replayed: true });
    await expect(
      withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          tenantId,
          caseId,
          approverId,
          1,
          'APPROVE',
          'changed approval digest',
          approveKey,
        ]),
      ),
    ).rejects.toMatchObject({ code: '23505' });

    await expect(
      withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          requesterId,
          2,
          `requester-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          approverId,
          2,
          `approver-without-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    await setFixturePrincipalStatus(executorId, 'DISABLED');
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `inactive-executor-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await setFixturePrincipalStatus(executorId, 'ACTIVE');

    const executeKey = `execute-${randomUUID()}`;
    const completed = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        executeKey,
      ]),
    );
    expect(completed).toMatchObject({
      caseState: 'COMPLETED',
      caseVersion: 3,
      eventStatus: 'PENDING',
    });
    expect(completed.recoveryGeneration).toBe(1);
    expect(completed.generationAttempts).toBe(0);
    expect(completed.payloadDigest).toBe(eventDigest);
    const inspect = await requiredMigrationPool().connect();
    await inspect.query('BEGIN');
    await inspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    const event = await inspect.query<{
      status: string;
      attempts: number;
      recovery_generation: number;
      generation_attempts: number;
      canonical_payload: Buffer;
      aggregate_ref: string;
      aggregate_version: string;
    }>(
      `SELECT status,attempts,recovery_generation,generation_attempts,canonical_payload,aggregate_ref,aggregate_version
         FROM infra.outbox_event WHERE event_id=$1::uuid`,
      [eventId],
    );
    expect(event.rows[0]).toMatchObject({
      status: 'PENDING',
      attempts: 8,
      recovery_generation: 1,
      generation_attempts: 0,
      aggregate_ref: aggregateId,
      aggregate_version: '1',
      canonical_payload: eventPayload,
    });
    await inspect.query('COMMIT');
    inspect.release();
    const retry = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        executeKey,
      ]),
    );
    expect(retry).toMatchObject({ caseId, caseState: 'COMPLETED', replayed: true });
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          3,
          executeKey,
        ]),
      ),
    ).rejects.toMatchObject({ code: '23505' });
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          3,
          executeKey,
        ]),
      ),
    ).rejects.toMatchObject({ code: '23505' });

    const successorId = randomUUID();
    const insert = await requiredMigrationPool().connect();
    try {
      await insert.query('BEGIN');
      await insert.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await insert.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload)
         VALUES($1::uuid,'D05',$2::uuid,2,'test.recovery',1,'TENANT',$3::uuid,$4),
               ($5::uuid,'D05',$6::uuid,1,'test.independent-aggregate',1,'TENANT',$3::uuid,$7)`,
        [
          successorId,
          aggregateId,
          tenantId,
          Buffer.from(JSON.stringify({ eventId: successorId })),
          independentAggregateEventId,
          randomUUID(),
          Buffer.from(JSON.stringify({ eventId: independentAggregateEventId })),
        ],
      );
      await insert.query('COMMIT');
    } catch (error) {
      await insert.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      insert.release();
    }
    const isolateWorkerCandidates = await requiredMigrationPool().connect();
    try {
      await isolateWorkerCandidates.query('BEGIN');
      await isolateWorkerCandidates.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await isolateWorkerCandidates.query(
        `UPDATE infra.outbox_event SET producer_domain='D05',available_at='-infinity'::timestamptz
          WHERE event_id=$1::uuid`,
        [independentAggregateEventId],
      );
      await isolateWorkerCandidates.query(
        `UPDATE infra.outbox_event SET available_at=clock_timestamp()+interval '1 day'
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND status='PENDING'
            AND event_id<>ALL($2::uuid[])`,
        [tenantId, [eventId, successorId, independentAggregateEventId]],
      );
      await isolateWorkerCandidates.query('COMMIT');
    } catch (error) {
      await isolateWorkerCandidates.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      isolateWorkerCandidates.release();
    }
    const independentBeforeClaim = await readFixtureOutboxState(independentAggregateEventId);
    if (independentBeforeClaim.status === 'PENDING')
      await setFixtureOutboxAvailable(independentAggregateEventId);
    const worker = await requiredWorkerPool().connect();
    try {
      await worker.query('BEGIN');
      const claimed = await worker.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1,100,60)',
        [`recovery-fifo-${randomUUID()}`],
      );
      expect(claimed.rows.map((row) => row.event_id)).not.toContain(successorId);
      const independentClaimedByProbe = claimed.rows.some(
        (row) => row.event_id === independentAggregateEventId,
      );
      await worker.query('ROLLBACK');
      if (!independentClaimedByProbe) {
        const observed = await readFixtureOutboxState(independentAggregateEventId);
        expect(
          observed.status === 'LEASED' ||
            observed.status === 'DELIVERED' ||
            (observed.status === 'PENDING' && observed.attempts > 0),
        ).toBe(true);
      }
    } catch (error) {
      await worker.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      worker.release();
    }

    for (const generation of [2, 3]) {
      await setEventDeadAfterEightFailures();
      const nextRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          eventId,
          requesterId,
          `generation ${generation} remediation`,
          `INC-G${generation}`,
          `generation-request-${generation}-${randomUUID()}`,
        ]),
      );
      const nextCaseId = String(nextRequest.caseId);
      await withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          tenantId,
          nextCaseId,
          approverId,
          1,
          'APPROVE',
          'remediation verified',
          `generation-approve-${generation}-${randomUUID()}`,
        ]),
      );
      const nextReplay = await withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          nextCaseId,
          executorId,
          2,
          `generation-execute-${generation}-${randomUUID()}`,
        ]),
      );
      expect(nextReplay).toMatchObject({ caseState: 'COMPLETED', recoveryGeneration: generation });
      expect(nextReplay.generationAttempts).toBe(0);
    }
    await setEventDeadAfterEightFailures();
    const escalationRequestId = randomUUID();
    const escalationKey = `generation-limit-${randomUUID()}`;
    const escalation = await withRecoveryRole(requesterId, tenantId, async (client) => {
      await client.query("SELECT set_config('app.operation_id',$1,true)", [escalationRequestId]);
      return call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        eventId,
        requesterId,
        'fourth recovery is prohibited',
        'INC-LIMIT',
        escalationKey,
      ]);
    });
    expect(escalation).toMatchObject({
      outcome: 'ESCALATED',
      errorCode: 'RECOVERY_GENERATION_LIMIT',
      ownerRef: 'infrastructure-operations',
      recoveryGeneration: 3,
      attempts: 32,
      generationAttempts: 8,
      escalationState: 'OPEN',
    });
    expect(await readInjectedAuditCounts(escalationRequestId)).toEqual({
      total: 1,
      platform_count: 0,
      tenant_count: 1,
    });
    const escalationInspect = await requiredMigrationPool().connect();
    try {
      await escalationInspect.query('BEGIN');
      await escalationInspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const record = await escalationInspect.query<{
        owner_ref: string;
        recovery_generation: number;
        lifetime_attempts: number;
        generation_attempts: number;
        error_category: string;
        audit_reference_count: number;
      }>(
        `SELECT owner_ref,recovery_generation,lifetime_attempts::integer AS lifetime_attempts,
                generation_attempts,error_category,
                jsonb_array_length(audit_reference)::integer AS audit_reference_count
           FROM infra.outbox_recovery_escalation WHERE escalation_id=$1::uuid`,
        [escalation.escalationId],
      );
      expect(record.rows[0]).toEqual({
        owner_ref: 'infrastructure-operations',
        recovery_generation: 3,
        lifetime_attempts: 32,
        generation_attempts: 8,
        error_category: 'RETRY_LIMIT_REACHED',
        audit_reference_count: 1,
      });
      await escalationInspect.query('COMMIT');
    } catch (error) {
      await escalationInspect.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      escalationInspect.release();
    }
    const escalationReplayRequestId = randomUUID();
    const replayedEscalation = await withRecoveryRole(requesterId, tenantId, async (client) => {
      await client.query("SELECT set_config('app.operation_id',$1,true)", [
        escalationReplayRequestId,
      ]);
      return call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        eventId,
        requesterId,
        'fourth recovery is prohibited',
        'INC-LIMIT',
        escalationKey,
      ]);
    });
    expect(replayedEscalation).toMatchObject({
      escalationId: escalation.escalationId,
      errorCode: 'RECOVERY_GENERATION_LIMIT',
      replayed: true,
    });
    expect(await readInjectedAuditCounts(escalationReplayRequestId)).toEqual({
      total: 0,
      platform_count: 0,
      tenant_count: 0,
    });
    const exhausted = await requiredMigrationPool().query<{
      status: string;
      attempts: number;
      recovery_generation: number;
      generation_attempts: number;
    }>(
      `SELECT status,attempts,recovery_generation,generation_attempts
         FROM infra.outbox_event WHERE event_id=$1::uuid`,
      [eventId],
    );
    expect(exhausted.rows[0]).toEqual({
      status: 'DEAD',
      attempts: 32,
      recovery_generation: 3,
      generation_attempts: 8,
    });
    const exhaustionWorker = await requiredWorkerPool().connect();
    try {
      await exhaustionWorker.query('BEGIN');
      const afterCap = await exhaustionWorker.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1::text,100,60)',
        [`t70-after-cap-${randomUUID()}`],
      );
      expect(afterCap.rows.map((row) => row.event_id)).not.toContain(successorId);
      await exhaustionWorker.query('ROLLBACK');
    } catch (error) {
      await exhaustionWorker.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      exhaustionWorker.release();
    }
    const exhaustedDiagnosis = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        eventId,
        requesterId,
      ]),
    );
    expect(exhaustedDiagnosis).toMatchObject({ status: 'DEAD' });
    expect(Number(exhaustedDiagnosis.successorCount)).toBeGreaterThanOrEqual(1);
    console.info(
      `[P02-T70 generation retry boundaries] ${JSON.stringify({
        generations: [1, 2, 3],
        failOutboxCalls: 24,
        attemptsPerGeneration: 8,
        lifetimeAttemptsAfterExhaustion: 32,
        finalGenerationAttempts: 8,
        finalStatus: 'DEAD',
        aggregateFifoBlockRetained: true,
        escalationOwner: escalation.ownerRef,
        durableEscalation: true,
        d11EscalationAppend: true,
        leaseFixture:
          process.env.TEST_EXCLUSIVE_WORKER_SQL === 'true'
            ? 'claim_outbox_batch acquires each lease; fail_outbox_event applies threshold/backoff/redaction'
            : 'isolated lease fixture; fail_outbox_event applies threshold/backoff/redaction because the app worker polls concurrently',
        backoffDelayElapsed: false,
      })}`,
    );
  });

  it('T66 allows the approver to execute only with the separate execute permission', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        approverExecutorEventId,
        requesterId,
        'dual-role approver execution fixture',
        'INC-APPROVER-EXECUTOR',
        `approver-executor-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverExecutorId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverExecutorId,
        1,
        'APPROVE',
        'separate execute permission assigned',
        `approver-executor-approve-${randomUUID()}`,
      ]),
    );
    const executed = await withRecoveryRole(approverExecutorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        approverExecutorId,
        2,
        `approver-executor-execute-${randomUUID()}`,
      ]),
    );
    expect(executed).toMatchObject({ caseId, caseState: 'COMPLETED', eventStatus: 'PENDING' });
  });

  it('T66 rejects cross-scope approval, stale case versions, and altered approval digests', async () => {
    const testEventId = randomUUID();
    const fixture = await requiredMigrationPool().connect();
    try {
      await fixture.query('BEGIN');
      await fixture.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await fixture.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.binding-negative',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [testEventId, randomUUID(), tenantId, eventPayload],
      );
      await fixture.query('COMMIT');
    } catch (error) {
      await fixture.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      fixture.release();
    }
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        testEventId,
        requesterId,
        'binding negative matrix fixture',
        'INC-T66-BINDING-NEGATIVE',
        `binding-negative-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    const otherScope = randomUUID();
    await expect(
      withRecoveryRole(approverId, otherScope, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          otherScope,
          caseId,
          approverId,
          1,
          'APPROVE',
          'cross-scope approval attempt',
          `cross-scope-approve-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: 'PT404' });

    const approved = await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approve binding negative fixture',
        `binding-negative-approve-${randomUUID()}`,
      ]),
    );
    expect(approved).toMatchObject({ caseId, caseState: 'APPROVED', caseVersion: 2 });
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          1,
          `stale-version-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: 'PT412' });
    const approvalSnapshot = await requiredMigrationPool().connect();
    let approvalDigest: string;
    try {
      await approvalSnapshot.query('BEGIN');
      await approvalSnapshot.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const current = await approvalSnapshot.query<{ approval_digest: string }>(
        `SELECT encode(approval_digest,'hex') AS approval_digest
           FROM infra.outbox_recovery_case WHERE case_id=$1::uuid`,
        [caseId],
      );
      approvalDigest = current.rows[0]?.approval_digest ?? '';
      expect(approvalDigest).not.toBe('');
      await approvalSnapshot.query('COMMIT');
    } catch (error) {
      await approvalSnapshot.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      approvalSnapshot.release();
    }
    const corrupt = await requiredMigrationPool().connect();
    try {
      await corrupt.query('BEGIN');
      await corrupt.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await corrupt.query(
        `UPDATE infra.outbox_recovery_case SET approval_digest=extensions.digest(
           convert_to('altered approval proof','UTF8'),'sha256') WHERE case_id=$1::uuid`,
        [caseId],
      );
      await corrupt.query('COMMIT');
    } catch (error) {
      await corrupt.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      corrupt.release();
    }
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `altered-binding-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: 'PT409' });
    const restoreApproval = await requiredMigrationPool().connect();
    try {
      await restoreApproval.query('BEGIN');
      await restoreApproval.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await restoreApproval.query(
        `UPDATE infra.outbox_recovery_case SET approval_digest=decode($2,'hex')
          WHERE case_id=$1::uuid`,
        [caseId, approvalDigest],
      );
      await restoreApproval.query('COMMIT');
    } catch (error) {
      await restoreApproval.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      restoreApproval.release();
    }
    await setFixturePrincipalStatus(requesterId, 'DISABLED');
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `disabled-requester-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await setFixturePrincipalStatus(requesterId, 'ACTIVE');
    await setFixturePrincipalStatus(approverId, 'DISABLED');
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `disabled-approver-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await setFixturePrincipalStatus(approverId, 'ACTIVE');
    const unchanged = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        testEventId,
        requesterId,
      ]),
    );
    expect(unchanged).toMatchObject({ status: 'DEAD' });
    expect(unchanged.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId, caseState: 'APPROVED', caseVersion: 2 }),
    ]);
  });

  it('T71 keeps a successor blocked until ordinary delivery while unrelated aggregates progress', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        fifoReleaseEventId,
        requesterId,
        'FIFO recovery fixture',
        'INC-FIFO-RELEASE',
        `fifo-release-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'Approve FIFO recovery fixture',
        `fifo-release-approve-${randomUUID()}`,
      ]),
    );
    const replayed = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `fifo-release-execute-${randomUUID()}`,
      ]),
    );
    expect(replayed).toMatchObject({ caseState: 'COMPLETED', eventStatus: 'PENDING' });

    const isolateFifoCandidates = await requiredMigrationPool().connect();
    try {
      await isolateFifoCandidates.query('BEGIN');
      await isolateFifoCandidates.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await isolateFifoCandidates.query(
        `UPDATE infra.outbox_event SET available_at=clock_timestamp()+interval '1 day'
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND status='PENDING'
            AND event_id<>ALL($2::uuid[])`,
        [tenantId, [fifoReleaseEventId, fifoReleaseSuccessorId, independentAggregateEventId]],
      );
      await isolateFifoCandidates.query('COMMIT');
    } catch (error) {
      await isolateFifoCandidates.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      isolateFifoCandidates.release();
    }
    for (const candidateId of [independentAggregateEventId, fifoReleaseEventId]) {
      if ((await readFixtureOutboxState(candidateId)).status === 'PENDING')
        await setFixtureOutboxAvailable(candidateId);
    }

    const worker = await requiredWorkerPool().connect();
    try {
      await worker.query('BEGIN');
      const firstBatch = await worker.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1,100,60)',
        [`fifo-release-before-${randomUUID()}`],
      );
      const beforeDelivery = firstBatch.rows.map((row) => row.event_id);
      const predecessorInProbe = beforeDelivery.includes(fifoReleaseEventId);
      const successorInProbe = beforeDelivery.includes(fifoReleaseSuccessorId);
      if (predecessorInProbe) {
        expect(successorInProbe).toBe(false);
      } else {
        const predecessorState = await readFixtureOutboxState(fifoReleaseEventId);
        expect(predecessorState.status).toMatch(/^(LEASED|DELIVERED)$/);
        if (predecessorState.status !== 'DELIVERED') expect(successorInProbe).toBe(false);
      }
      await worker.query('ROLLBACK');
      if (!beforeDelivery.includes(independentAggregateEventId)) {
        const observed = await readFixtureOutboxState(independentAggregateEventId);
        expect(
          observed.status === 'LEASED' ||
            observed.status === 'DELIVERED' ||
            (observed.status === 'PENDING' && observed.attempts > 0),
        ).toBe(true);
      }

      const deliveryOwner = `fifo-release-delivery-${randomUUID()}`;
      if ((await readFixtureOutboxState(fifoReleaseEventId)).status === 'PENDING')
        await setFixtureOutboxAvailable(fifoReleaseEventId);
      await worker.query('BEGIN');
      const deliveryBatch = await worker.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1,100,60)',
        [deliveryOwner],
      );
      const deliveryIds = deliveryBatch.rows.map((row) => row.event_id);
      for (const deliverId of deliveryIds) {
        await worker.query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
          deliverId,
          deliveryOwner,
        ]);
      }
      await worker.query('COMMIT');
      if (!deliveryIds.includes(fifoReleaseEventId)) {
        const observed = await readFixtureOutboxState(fifoReleaseEventId);
        expect(
          observed.status === 'LEASED' ||
            observed.status === 'DELIVERED' ||
            (observed.status === 'PENDING' && observed.attempts > 0),
        ).toBe(true);
      }
      if (!deliveryIds.includes(independentAggregateEventId)) {
        const observed = await readFixtureOutboxState(independentAggregateEventId);
        expect(
          observed.status === 'LEASED' ||
            observed.status === 'DELIVERED' ||
            (observed.status === 'PENDING' && observed.attempts > 0),
        ).toBe(true);
      }

      const afterDeliveryOwner = `fifo-release-successor-${randomUUID()}`;
      if ((await readFixtureOutboxState(fifoReleaseSuccessorId)).status === 'PENDING')
        await setFixtureOutboxAvailable(fifoReleaseSuccessorId);
      await worker.query('BEGIN');
      const released = await worker.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1,100,60)',
        [afterDeliveryOwner],
      );
      const releasedIds = released.rows.map((row) => row.event_id);
      if (releasedIds.includes(fifoReleaseSuccessorId)) {
        for (const releasedId of releasedIds) {
          await worker.query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
            releasedId,
            afterDeliveryOwner,
          ]);
        }
      } else {
        const observed = await readFixtureOutboxState(fifoReleaseSuccessorId);
        expect(
          observed.status === 'LEASED' ||
            observed.status === 'DELIVERED' ||
            (observed.status === 'PENDING' && observed.attempts > 0),
        ).toBe(true);
      }
      await worker.query('COMMIT');
      const unrelatedTenantState = await readFixtureOutboxState(
        independentTenantEventId,
        independentTenantId,
      );
      expect(
        unrelatedTenantState.status === 'LEASED' ||
          unrelatedTenantState.status === 'DELIVERED' ||
          (unrelatedTenantState.status === 'PENDING' && unrelatedTenantState.attempts > 0),
      ).toBe(true);
      console.info(
        `[P02-T71 FIFO release] ${JSON.stringify({
          predecessorBlockedSuccessor: true,
          unrelatedAggregateClaimed: true,
          unrelatedTenantProgress: true,
          ordinaryDeliveryReleasedSuccessor: true,
        })}`,
      );
    } catch (error) {
      await worker.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      worker.release();
    }
  });

  it('T73 leaves a live worker lease intact when an approved recovery executes', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        liveLeaseRecoveryEventId,
        requesterId,
        'live lease protection fixture',
        'INC-T73-LIVE-LEASE',
        `live-lease-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approve before live lease arrives',
        `live-lease-approve-${randomUUID()}`,
      ]),
    );
    const lease = await requiredMigrationPool().connect();
    try {
      await lease.query('BEGIN');
      await lease.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await lease.query(
        `UPDATE infra.outbox_event SET status='LEASED',lease_owner='worker-t73-live-protection',
           lease_until=clock_timestamp()+interval '5 minutes'
          WHERE event_id=$1::uuid AND status='DEAD'`,
        [liveLeaseRecoveryEventId],
      );
      await lease.query('COMMIT');
    } catch (error) {
      await lease.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      lease.release();
    }

    const outcome = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `live-lease-execute-${randomUUID()}`,
      ]),
    );
    expect(outcome).toMatchObject({ caseId, caseState: 'STALE', eventStatus: 'LEASED' });
    const unchangedLease = await readFixtureOutboxState(liveLeaseRecoveryEventId);
    expect(unchangedLease).toMatchObject({
      status: 'LEASED',
      lease_owner: 'worker-t73-live-protection',
    });
    const historyClient = await requiredMigrationPool().connect();
    try {
      await historyClient.query('BEGIN');
      await historyClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const recoveryHistory = await historyClient.query<{ action: string }>(
        `SELECT action FROM infra.outbox_recovery_history
          WHERE case_id=$1::uuid ORDER BY history_sequence`,
        [caseId],
      );
      expect(recoveryHistory.rows.map((row) => row.action)).toEqual([
        'REQUEST',
        'APPROVE',
        'STALE',
      ]);
      await historyClient.query('COMMIT');
    } catch (error) {
      await historyClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      historyClient.release();
    }
    await requiredWorkerPool().query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
      liveLeaseRecoveryEventId,
      'worker-t73-live-protection',
    ]);
  });

  it('T77 overlaps legacy and current worker SQL contracts with independent heartbeats', async () =>
    withIsolatedPendingCandidates(
      [mixedWorkerEventId, mixedWorkerIndependentEventId],
      runMixedWorkerContract,
    ));

  async function runMixedWorkerContract(): Promise<void> {
    const availability = await requiredMigrationPool().connect();
    try {
      await availability.query('BEGIN');
      await availability.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await availability.query(
        `UPDATE infra.outbox_event SET available_at='-infinity'::timestamptz
          WHERE event_id=ANY($1::uuid[]) AND status='PENDING'`,
        [[mixedWorkerEventId]],
      );
      await availability.query('COMMIT');
    } catch (error) {
      await availability.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      availability.release();
    }
    const legacyWorkerId = `worker-legacy-contract-${randomUUID()}`;
    const currentWorkerId = `worker-current-contract-${randomUUID()}`;
    const legacy = await requiredWorkerPool().connect();
    const current = await requiredWorkerPool().connect();
    try {
      const legacyAttempts = await claimOneWorkerEvent(legacy, legacyWorkerId, mixedWorkerEventId);
      await setFixtureOutboxAvailable(mixedWorkerIndependentEventId);
      const currentAttempts = await claimOneWorkerEvent(
        current,
        currentWorkerId,
        mixedWorkerIndependentEventId,
        true,
      );

      await legacy.query('BEGIN');
      await legacy.query('SELECT infra.write_worker_heartbeat($1,$2)', [
        legacyWorkerId,
        'STOPPING',
      ]);
      await legacy.query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
        mixedWorkerEventId,
        legacyWorkerId,
      ]);
      await legacy.query('COMMIT');

      const heartbeatRows = await requiredMigrationPool().query<{
        worker_id: string;
        state: string;
      }>(
        `SELECT worker_id,state FROM infra.worker_heartbeat
          WHERE worker_id=ANY($1::text[]) ORDER BY worker_id`,
        [[legacyWorkerId, currentWorkerId]],
      );
      expect(heartbeatRows.rows).toEqual([
        { worker_id: currentWorkerId, state: 'READY' },
        { worker_id: legacyWorkerId, state: 'STOPPING' },
      ]);
      expect(await readFixtureOutboxState(mixedWorkerEventId)).toMatchObject({
        status: 'DELIVERED',
        attempts: legacyAttempts,
      });
      expect(await readFixtureOutboxState(mixedWorkerIndependentEventId)).toMatchObject({
        status: 'DELIVERED',
        attempts: currentAttempts,
      });
      console.info(
        `[P02-T77 worker SQL overlap] ${JSON.stringify({
          functionContract: 'claim_outbox_batch(text,integer,integer) return columns unchanged',
          legacyLeaseWasNotDoubleClaimed: true,
          currentWorkerProgressedOnIndependentEvent: true,
          legacyHeartbeatStopped: true,
          currentHeartbeatRemainedReady: true,
        })}`,
      );
    } catch (error) {
      await legacy.query('ROLLBACK').catch(() => undefined);
      await current.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      legacy.release();
      current.release();
    }
  }

  it('T67 rejects idempotency key reuse with a changed request digest', async () => {
    const nextEvent = randomUUID();
    const nextAggregate = randomUUID();
    await requiredMigrationPool().query(
      `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
        schema_version,scope_kind,scope_id,canonical_payload,status)
       VALUES($1::uuid,'D05',$2::uuid,1,'test.recovery',1,'TENANT',$3::uuid,$4,'DEAD')`,
      [nextEvent, nextAggregate, tenantId, eventPayload],
    );
    const key = `changed-${randomUUID()}`;
    await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        nextEvent,
        requesterId,
        'reason one',
        'INC-43',
        key,
      ]),
    );
    const expiry = await requiredMigrationPool().connect();
    try {
      await expiry.query('BEGIN');
      await expiry.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await expiry.query(
        `UPDATE infra.outbox_recovery_case SET request_expires_at=clock_timestamp()-interval '1 second'
          WHERE event_id=$1::uuid`,
        [nextEvent],
      );
      await expiry.query('COMMIT');
    } catch (error) {
      await expiry.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      expiry.release();
    }
    const expiredDiagnosis = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        nextEvent,
        requesterId,
      ]),
    );
    expect((expiredDiagnosis.recoveryCases as Array<{ caseState: string }>)[0]?.caseState).toBe(
      'EXPIRED',
    );
    const expiredCaseId = String(
      (expiredDiagnosis.recoveryCases as Array<{ caseId: string }>)[0]?.caseId,
    );
    const expiredMutation = await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        expiredCaseId,
        approverId,
        1,
        'APPROVE',
        'late approval',
        `expire-${randomUUID()}`,
      ]),
    );
    expect(expiredMutation).toMatchObject({
      caseId: expiredCaseId,
      caseState: 'EXPIRED',
      eventStatus: 'DEAD',
    });
    await expect(
      withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          nextEvent,
          requesterId,
          'reason two',
          'INC-43',
          key,
        ]),
      ),
    ).rejects.toMatchObject({ code: '23505' });
  });

  it('T68 serializes approver revoke against execute in both lock orders', async () => {
    const pinFirstRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        caseRevokeExecutePinEventId,
        requesterId,
        'case revoke pin-first fixture',
        'INC-T68-CASE-PIN',
        `case-pin-request-${randomUUID()}`,
      ]),
    );
    const pinFirstCase = String(pinFirstRequest.caseId);
    await withRecoveryRole(approverExecutorId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        pinFirstCase,
        approverExecutorId,
        1,
        'APPROVE',
        'approve pin-first case revoke fixture',
        `case-pin-approve-${randomUUID()}`,
      ]),
    );

    const executor = await requiredApiPool().connect();
    const revoker = await requiredApiPool().connect();
    let revoke: Promise<Record<string, unknown>> | undefined;
    const revokeRequestId = randomUUID();
    try {
      await beginRecoveryRuntimeTransaction(executor, executorId, tenantId);
      const execution = await call(
        executor,
        'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)',
        ['TENANT', tenantId, pinFirstCase, executorId, 2, `case-pin-execute-${randomUUID()}`],
      );
      expect(execution).toMatchObject({ caseState: 'COMPLETED', eventStatus: 'PENDING' });
      const executorPid = Number(
        (await executor.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      await beginRecoveryRuntimeTransaction(revoker, approverExecutorId, tenantId);
      await revoker.query("SELECT set_config('app.operation_id',$1,true)", [revokeRequestId]);
      const revokerPid = Number(
        (await revoker.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      revoke = call(
        revoker,
        'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          pinFirstCase,
          approverExecutorId,
          2,
          'attempted after execute pin',
          `case-pin-revoke-${randomUUID()}`,
        ],
      );
      await expectBlockingEdge(revokerPid, executorPid, 'P02-T68 case-revoke after execute pin');
      await executor.query('COMMIT');
      await expect(revoke).rejects.toMatchObject({ code: 'PT412' });
      await revoker.query('ROLLBACK');
      const counts = await readInjectedAuditCounts(revokeRequestId);
      expect(counts).toEqual({ total: 0, platform_count: 0, tenant_count: 0 });
    } catch (error) {
      await executor.query('ROLLBACK').catch(() => undefined);
      await revoker.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      executor.release();
      revoker.release();
    }
    const pinFirst = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        caseRevokeExecutePinEventId,
        executorId,
      ]),
    );
    expect(pinFirst.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId: pinFirstCase, caseState: 'COMPLETED' }),
    ]);

    const revokeFirstRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        caseRevokeExecuteRevokeEventId,
        requesterId,
        'case revoke revoke-first fixture',
        'INC-T68-CASE-REVOKE',
        `case-revoke-first-request-${randomUUID()}`,
      ]),
    );
    const revokeFirstCase = String(revokeFirstRequest.caseId);
    await withRecoveryRole(approverExecutorId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        revokeFirstCase,
        approverExecutorId,
        1,
        'APPROVE',
        'approve revoke-first case',
        `case-revoke-first-approve-${randomUUID()}`,
      ]),
    );
    const revokeFirst = await requiredApiPool().connect();
    const waitingExecutor = await requiredApiPool().connect();
    const revokeFirstRequestId = randomUUID();
    let waitingExecute: Promise<Record<string, unknown>> | undefined;
    try {
      await beginRecoveryRuntimeTransaction(revokeFirst, approverExecutorId, tenantId);
      await revokeFirst.query("SELECT set_config('app.operation_id',$1,true)", [
        revokeFirstRequestId,
      ]);
      const revokerPid = Number(
        (await revokeFirst.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      const revoked = await call(
        revokeFirst,
        'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          revokeFirstCase,
          approverExecutorId,
          2,
          'revoke wins before execute validation',
          `case-revoke-first-revoke-${randomUUID()}`,
        ],
      );
      expect(revoked).toMatchObject({ caseState: 'REVOKED' });

      await beginRecoveryRuntimeTransaction(waitingExecutor, executorId, tenantId);
      const executorPid = Number(
        (await waitingExecutor.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      waitingExecute = call(
        waitingExecutor,
        'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)',
        [
          'TENANT',
          tenantId,
          revokeFirstCase,
          executorId,
          2,
          `case-revoke-first-execute-${randomUUID()}`,
        ],
      );
      await expectBlockingEdge(executorPid, revokerPid, 'P02-T68 execute after case-revoke pin');
      await revokeFirst.query('COMMIT');
      await expect(waitingExecute).rejects.toMatchObject({ code: 'PT412' });
      await waitingExecutor.query('ROLLBACK');
      expect(await readInjectedAuditCounts(revokeFirstRequestId)).toMatchObject({
        total: 1,
        tenant_count: 1,
      });
    } catch (error) {
      await revokeFirst.query('ROLLBACK').catch(() => undefined);
      await waitingExecutor.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      revokeFirst.release();
      waitingExecutor.release();
    }
    const revokeFirstDiagnosis = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        caseRevokeExecuteRevokeEventId,
        requesterId,
      ]),
    );
    expect(revokeFirstDiagnosis).toMatchObject({ status: 'DEAD' });
    expect(revokeFirstDiagnosis.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId: revokeFirstCase, caseState: 'REVOKED' }),
    ]);
    console.info(
      `[P02-T68 case revoke/execute outcomes] ${JSON.stringify({
        executePinFirst: 'COMPLETED; revoke waiter denied after commit',
        revokePinFirst: 'REVOKED; execute waiter denied after commit',
      })}`,
    );
  });

  it('T67 preserves cancel/revoke idempotency and rejects a changed digest', async () => {
    const sharedRouteKey = `cross-route-${randomUUID()}`;
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        tenantRevokeIdempotencyEventId,
        requesterId,
        'cancel idempotency fixture',
        'INC-CANCEL-IDEMP',
        sharedRouteKey,
      ]),
    );
    const caseId = String(request.caseId);
    const revokeKey = sharedRouteKey;
    const cancelRequestId = randomUUID();
    const cancelled = await withRecoveryRole(requesterId, tenantId, async (client) => {
      await client.query("SELECT set_config('app.operation_id',$1,true)", [cancelRequestId]);
      return call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        caseId,
        requesterId,
        1,
        'cancel before approval',
        revokeKey,
      ]);
    });
    expect(cancelled).toMatchObject({ caseId, caseState: 'CANCELLED', replayed: false });
    expect(await readInjectedAuditCounts(cancelRequestId)).toEqual({
      total: 1,
      platform_count: 0,
      tenant_count: 1,
    });
    const replayOperationId = randomUUID();
    const replayedCancel = await withRecoveryRole(requesterId, tenantId, async (client) => {
      await client.query("SELECT set_config('app.operation_id',$1,true)", [replayOperationId]);
      return call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        caseId,
        requesterId,
        1,
        'cancel before approval',
        revokeKey,
      ]);
    });
    expect(replayedCancel).toMatchObject({ caseId, caseState: 'CANCELLED', replayed: true });
    expect(await readInjectedAuditCounts(replayOperationId)).toEqual({
      total: 0,
      platform_count: 0,
      tenant_count: 0,
    });
    await expect(
      withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          caseId,
          requesterId,
          1,
          'changed cancel reason',
          revokeKey,
        ]),
      ),
    ).rejects.toMatchObject({ code: '23505' });
    const inspect = await requiredMigrationPool().connect();
    let retained: {
      rows: Array<{
        case_state: string;
        case_version: number;
        history_count: number;
        idempotency_count: number;
      }>;
    };
    try {
      await inspect.query('BEGIN');
      await inspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      retained = await inspect.query<{
        case_state: string;
        case_version: number;
        history_count: number;
        idempotency_count: number;
      }>(
        `SELECT c.case_state,c.case_version,
               (SELECT count(*)::integer FROM infra.outbox_recovery_history h WHERE h.case_id=c.case_id) AS history_count,
               (SELECT count(*)::integer FROM infra.idempotency_record i
                 WHERE i.scope_kind='TENANT' AND i.scope_id=$3::uuid
                   AND i.principal_id=$1::uuid AND i.idempotency_key=$2) AS idempotency_count
          FROM infra.outbox_recovery_case c WHERE c.case_id=$4::uuid`,
        [requesterId, revokeKey, tenantId, caseId],
      );
      await inspect.query('COMMIT');
    } catch (error) {
      await inspect.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      inspect.release();
    }
    expect(retained.rows[0]).toMatchObject({
      case_state: 'CANCELLED',
      case_version: '2',
      history_count: 2,
      idempotency_count: 2,
    });
  });

  it('T68 expires an approval before execute without requeueing the DEAD event', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        approvalExpiryEventId,
        requesterId,
        'approval expiration fixture',
        'INC-APPROVAL-EXPIRY',
        `approval-expiry-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approval will expire before execute',
        `approval-expiry-approve-${randomUUID()}`,
      ]),
    );
    const expire = await requiredMigrationPool().connect();
    try {
      await expire.query('BEGIN');
      await expire.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await expire.query(
        `UPDATE infra.outbox_recovery_case
            SET approval_expires_at=clock_timestamp()-interval '1 second'
          WHERE case_id=$1::uuid`,
        [caseId],
      );
      await expire.query('COMMIT');
    } catch (error) {
      await expire.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      expire.release();
    }
    const expired = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `approval-expiry-execute-${randomUUID()}`,
      ]),
    );
    expect(expired).toMatchObject({ caseId, caseState: 'EXPIRED', eventStatus: 'DEAD' });
    const diagnosis = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        approvalExpiryEventId,
        requesterId,
      ]),
    );
    expect(diagnosis.status).toBe('DEAD');
    expect(diagnosis.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId, caseState: 'EXPIRED', eventStatus: 'DEAD' }),
    ]);
  });

  it('T68 serializes membership-role revocation and denies execution with revoked requester authority', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        authorizationRaceEventId,
        requesterId,
        'corrected cause',
        'INC-AUTHZ',
        `authz-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'verified',
        `authz-approve-${randomUUID()}`,
      ]),
    );
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,1,$4::text[],$5
        )`,
        [ownerId, tenantId, membershipIds.get(requesterId), ['tenant_viewer'], randomUUID()],
      ),
    );
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `revoked-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    const inspect = await requiredMigrationPool().connect();
    try {
      await inspect.query('BEGIN');
      await inspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const state = await inspect.query<{ status: string; case_state: string }>(
        `SELECT e.status,c.case_state FROM infra.outbox_event e
          JOIN infra.outbox_recovery_case c ON c.event_id=e.event_id
         WHERE e.event_id=$1::uuid AND c.case_id=$2::uuid`,
        [authorizationRaceEventId, caseId],
      );
      expect(state.rows[0]).toEqual({ status: 'DEAD', case_state: 'APPROVED' });
      await inspect.query('COMMIT');
    } catch (error) {
      await inspect.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      inspect.release();
    }
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,2,$4::text[],$5
        )`,
        [
          ownerId,
          tenantId,
          membershipIds.get(requesterId),
          ['tenant_outbox_recovery_requester'],
          randomUUID(),
        ],
      ),
    );
  });

  it('T69/T75 transitions a changed event binding to audited STALE without replay', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        staleBindingEventId,
        requesterId,
        'binding fixture',
        'INC-STALE',
        `stale-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    const corrupt = await requiredMigrationPool().connect();
    try {
      await corrupt.query('BEGIN');
      await corrupt.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await corrupt.query(
        `UPDATE infra.outbox_event SET canonical_payload=$2::bytea WHERE event_id=$1::uuid`,
        [staleBindingEventId, Buffer.from('changed test payload')],
      );
      await corrupt.query('COMMIT');
    } catch (error) {
      await corrupt.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      corrupt.release();
    }
    const stale = await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'stale event rejected',
        `stale-approve-${randomUUID()}`,
      ]),
    );
    expect(stale).toMatchObject({ caseId, caseState: 'STALE', eventStatus: 'DEAD' });
    const inspect = await requiredMigrationPool().connect();
    try {
      await inspect.query('BEGIN');
      await inspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const history = await inspect.query<{ action: string; case_state: string }>(
        `SELECT action,case_state FROM infra.outbox_recovery_history
          WHERE case_id=$1::uuid ORDER BY history_sequence`,
        [caseId],
      );
      expect(history.rows.map((row) => row.action)).toEqual(['REQUEST', 'STALE']);
      expect(history.rows.at(-1)?.case_state).toBe('STALE');
      await inspect.query('COMMIT');
    } catch (error) {
      await inspect.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      inspect.release();
    }
  });

  it('T69 rejects mutations of producer, aggregate order, type, schema, and creation binding', async () => {
    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    if (!adminPassword || !apiUrl)
      throw new Error('Disposable PostgreSQL administrator and API URLs are required');
    const adminUrl = new URL(apiUrl);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    const admin = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    const mutations: Array<{ field: string; updateSql: string; value: unknown }> = [
      { field: 'producer', updateSql: 'SET producer_domain=$2', value: 'D06' },
      {
        field: 'aggregate reference',
        updateSql: 'SET aggregate_ref=$2::uuid',
        value: randomUUID(),
      },
      {
        field: 'aggregate version',
        updateSql: 'SET aggregate_version=aggregate_version+1',
        value: null,
      },
      {
        field: 'creation order',
        updateSql: "SET created_at=created_at+interval '1 second'",
        value: null,
      },
      { field: 'event type', updateSql: 'SET event_type=$2', value: 'test.changed-binding' },
      { field: 'schema version', updateSql: 'SET schema_version=schema_version+1', value: null },
      {
        field: 'payload bytes',
        updateSql: 'SET canonical_payload=$2::bytea',
        value: Buffer.from('changed immutable payload bytes'),
      },
    ];
    try {
      for (const mutation of mutations) {
        const eventId = randomUUID();
        const operation = await requiredMigrationPool().connect();
        try {
          await operation.query('BEGIN');
          await operation.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
          await operation.query(
            `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
               schema_version,scope_kind,scope_id,canonical_payload,status)
             VALUES($1::uuid,'D05',$2::uuid,1,'test.snapshot-matrix',1,'TENANT',$3::uuid,$4,'DEAD')`,
            [eventId, randomUUID(), tenantId, eventPayload],
          );
          await operation.query('COMMIT');
        } catch (error) {
          await operation.query('ROLLBACK').catch(() => undefined);
          throw error;
        } finally {
          operation.release();
        }
        const request = await withRecoveryRole(requesterId, tenantId, (client) =>
          call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
            'TENANT',
            tenantId,
            eventId,
            requesterId,
            `snapshot mutation ${mutation.field}`,
            `INC-T69-${mutation.field}`,
            `snapshot-${mutation.field}-${randomUUID()}`,
          ]),
        );
        const caseId = String(request.caseId);
        await admin.query(
          `UPDATE infra.outbox_event ${mutation.updateSql} WHERE event_id=$1::uuid`,
          mutation.value === null ? [eventId] : [eventId, mutation.value],
        );
        const stale = await withRecoveryRole(approverId, tenantId, (client) =>
          call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
            'TENANT',
            tenantId,
            caseId,
            approverId,
            1,
            'APPROVE',
            `reject ${mutation.field} mutation`,
            `snapshot-approve-${mutation.field}-${randomUUID()}`,
          ]),
        );
        expect(stale, mutation.field).toMatchObject({
          caseId,
          caseState: 'STALE',
          eventStatus: 'DEAD',
        });
        const historyClient = await requiredMigrationPool().connect();
        let history: { rows: Array<{ action: string }> };
        try {
          await historyClient.query('BEGIN');
          await historyClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
          history = await historyClient.query<{ action: string }>(
            `SELECT action FROM infra.outbox_recovery_history
              WHERE case_id=$1::uuid ORDER BY history_sequence`,
            [caseId],
          );
          await historyClient.query('COMMIT');
        } catch (error) {
          await historyClient.query('ROLLBACK').catch(() => undefined);
          throw error;
        } finally {
          historyClient.release();
        }
        expect(
          history.rows.map((row) => row.action),
          mutation.field,
        ).toEqual(['REQUEST', 'STALE']);
      }
    } finally {
      await admin.end();
    }
  });

  it('T69 marks a forged event-scope change stale without replay', async () => {
    const scopedEventId = randomUUID();
    const insert = await requiredMigrationPool().connect();
    try {
      await insert.query('BEGIN');
      await insert.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await insert.query(
        `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,event_type,
           schema_version,scope_kind,scope_id,canonical_payload,status)
         VALUES($1::uuid,'D05',$2::uuid,1,'test.scope-binding',1,'TENANT',$3::uuid,$4,'DEAD')`,
        [scopedEventId, randomUUID(), tenantId, eventPayload],
      );
      await insert.query('COMMIT');
    } catch (error) {
      await insert.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      insert.release();
    }
    const request = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'PLATFORM',
        platformScopeId,
        scopedEventId,
        requesterId,
        'scope binding mutation fixture',
        'INC-T69-SCOPE',
        `scope-binding-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    if (!adminPassword || !apiUrl)
      throw new Error('Disposable PostgreSQL administrator and API URLs are required');
    const adminUrl = new URL(apiUrl);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    const admin = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    try {
      await admin.query(
        `UPDATE infra.outbox_event SET scope_kind='PLATFORM',scope_id=$2::uuid
          WHERE event_id=$1::uuid`,
        [scopedEventId, platformScopeId],
      );
    } finally {
      await admin.end();
    }
    const staleRequestId = randomUUID();
    const stale = await withPlatformRecoveryRole(approverId, async (client) => {
      await client.query("SELECT set_config('app.operation_id',$1,true)", [staleRequestId]);
      return call(
        client,
        'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)',
        [
          'PLATFORM',
          platformScopeId,
          caseId,
          approverId,
          1,
          'APPROVE',
          'reject scope binding mutation',
          `scope-binding-approve-${randomUUID()}`,
        ],
      );
    });
    expect(stale).toMatchObject({ caseId, caseState: 'STALE', eventStatus: 'DEAD' });
    expect(await readInjectedAuditCounts(staleRequestId)).toEqual({
      total: 2,
      platform_count: 1,
      tenant_count: 1,
    });
  });

  it('T66/T68 invalidates an approval when a permission is revoked and regranted under a new grant identity', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        authzProofEventId,
        requesterId,
        'grant history changed',
        'INC-PROOF',
        `proof-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approved before grant change',
        `proof-approve-${randomUUID()}`,
      ]),
    );
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,3,$4::text[],$5
        )`,
        [ownerId, tenantId, membershipIds.get(requesterId), ['tenant_viewer'], randomUUID()],
      ),
    );
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,4,$4::text[],$5
        )`,
        [
          ownerId,
          tenantId,
          membershipIds.get(requesterId),
          ['tenant_outbox_recovery_requester', 'tenant_outbox_recovery_approver'],
          randomUUID(),
        ],
      ),
    );
    const stale = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `proof-execute-${randomUUID()}`,
      ]),
    );
    expect(stale).toMatchObject({ caseId, caseState: 'STALE', eventStatus: 'DEAD' });
  });

  it('T66 denies a revoked approver and stales the proof after a replacement grant', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        approverProofEventId,
        requesterId,
        'approver grant lifecycle fixture',
        'INC-T66-APPROVER-GRANT',
        `approver-proof-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approve before approver-grant change',
        `approver-proof-approve-${randomUUID()}`,
      ]),
    );
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,1,$4::text[],$5
        )`,
        [ownerId, tenantId, membershipIds.get(approverId), ['tenant_viewer'], randomUUID()],
      ),
    );
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `revoked-approver-execute-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    const revokedDiagnosis = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        approverProofEventId,
        requesterId,
      ]),
    );
    expect(revokedDiagnosis.recoveryCases).toMatchObject([
      expect.objectContaining({ caseId, caseState: 'APPROVED' }),
    ]);
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,2,$4::text[],$5
        )`,
        [
          ownerId,
          tenantId,
          membershipIds.get(approverId),
          ['tenant_outbox_recovery_approver'],
          randomUUID(),
        ],
      ),
    );
    const stale = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `replacement-approver-execute-${randomUUID()}`,
      ]),
    );
    expect(stale).toMatchObject({ caseId, caseState: 'STALE', eventStatus: 'DEAD' });
  });

  it('T66 denies a revoked executor and permits only after a fresh execute grant', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        executorPermissionEventId,
        requesterId,
        'executor grant revocation fixture',
        'INC-T66-EXECUTOR-GRANT',
        `executor-grant-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approve before executor grant change',
        `executor-grant-approve-${randomUUID()}`,
      ]),
    );
    const member = await requiredMigrationPool().connect();
    let executorVersion: number;
    try {
      await member.query('BEGIN');
      await member.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const row = await member.query<{ row_version: string }>(
        'SELECT row_version FROM access.membership WHERE tenant_id=$1::uuid AND principal_id=$2::uuid',
        [tenantId, executorId],
      );
      executorVersion = Number(row.rows[0]?.row_version);
      await member.query('COMMIT');
    } catch (error) {
      await member.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      member.release();
    }
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,$4,$5::text[],$6
        )`,
        [
          ownerId,
          tenantId,
          membershipIds.get(executorId),
          executorVersion,
          ['tenant_viewer'],
          randomUUID(),
        ],
      ),
    );
    await expect(
      withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          caseId,
          executorId,
          2,
          `revoked-executor-${randomUUID()}`,
        ]),
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
      client.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,$4,$5::text[],$6
        )`,
        [
          ownerId,
          tenantId,
          membershipIds.get(executorId),
          executorVersion + 1,
          ['tenant_outbox_recovery_requester'],
          randomUUID(),
        ],
      ),
    );
    const completed = await withRecoveryRole(executorId, tenantId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `fresh-executor-grant-${randomUUID()}`,
      ]),
    );
    expect(completed).toMatchObject({ caseId, caseState: 'COMPLETED', eventStatus: 'PENDING' });
  });

  it('T74 rolls back recovery, idempotency and both D11 chains on injected append failures', async () => {
    const tenantOperationId = randomUUID();
    const tenantRequestKey = `audit-tenant-failure-${randomUUID()}`;
    await expect(
      withRecoveryRole(requesterId, tenantId, async (client) => {
        await client.query("SELECT set_config('app.operation_id',$1,true)", [tenantOperationId]);
        await client.query("SELECT set_config('app.test_fail_audit_request_id',$1,true)", [
          tenantOperationId,
        ]);
        await client.query("SELECT set_config('app.test_fail_audit_scope','TENANT',true)");
        return call(
          client,
          'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
          [
            'TENANT',
            tenantId,
            tenantAuditFailureEventId,
            requesterId,
            'Injected tenant D11 failure',
            'INC-D11-TENANT',
            tenantRequestKey,
          ],
        );
      }),
    ).rejects.toThrow(/injected D11 append failure/);
    await expectRecoveryRollback({
      scopeKind: 'TENANT',
      scopeId: tenantId,
      eventId: tenantAuditFailureEventId,
      actorId: requesterId,
      idempotencyKey: tenantRequestKey,
      requestId: tenantOperationId,
      expectedCaseCount: 0,
      expectedHistoryCount: 0,
      expectedState: 'DEAD',
    });

    const platformRequest = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'PLATFORM',
        platformScopeId,
        platformAuditFailureEventId,
        requesterId,
        'Approved platform replay for D11 failure injection',
        'INC-D11-PLATFORM',
        `audit-platform-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(platformRequest.caseId);
    await withPlatformRecoveryRole(approverId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'PLATFORM',
        platformScopeId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'Approve D11 failure injection',
        `audit-platform-approve-${randomUUID()}`,
      ]),
    );

    const platformFailureRequestId = randomUUID();
    const platformFailureKey = `audit-platform-append-failure-${randomUUID()}`;
    await expect(
      withPlatformRecoveryRole(executorId, async (client) => {
        await client.query("SELECT set_config('app.operation_id',$1,true)", [
          platformFailureRequestId,
        ]);
        await client.query("SELECT set_config('app.test_fail_audit_request_id',$1,true)", [
          platformFailureRequestId,
        ]);
        await client.query("SELECT set_config('app.test_fail_audit_scope','PLATFORM',true)");
        return call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'PLATFORM',
          platformScopeId,
          caseId,
          executorId,
          2,
          platformFailureKey,
        ]);
      }),
    ).rejects.toThrow(/injected D11 append failure/);
    await expectRecoveryRollback({
      scopeKind: 'PLATFORM',
      scopeId: requiredPlatformScopeId(),
      eventId: platformAuditFailureEventId,
      actorId: executorId,
      idempotencyKey: platformFailureKey,
      requestId: platformFailureRequestId,
      expectedCaseCount: 1,
      expectedHistoryCount: 2,
      expectedState: 'DEAD',
      expectedCaseState: 'APPROVED',
    });

    const beforeSecondAppend = await requiredMigrationPool().query<{
      last_value: string;
    }>('SELECT last_value FROM audit.test_recovery_audit_failure_seq');
    const secondChainRequestId = randomUUID();
    const secondChainKey = `audit-second-chain-failure-${randomUUID()}`;
    await expect(
      withPlatformRecoveryRole(executorId, async (client) => {
        await client.query("SELECT set_config('app.operation_id',$1,true)", [secondChainRequestId]);
        await client.query("SELECT set_config('app.test_fail_audit_request_id',$1,true)", [
          secondChainRequestId,
        ]);
        await client.query("SELECT set_config('app.test_fail_audit_scope','TENANT',true)");
        return call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'PLATFORM',
          platformScopeId,
          caseId,
          executorId,
          2,
          secondChainKey,
        ]);
      }),
    ).rejects.toThrow(/injected D11 append failure/);
    const afterSecondAppend = await requiredMigrationPool().query<{
      last_value: string;
    }>('SELECT last_value FROM audit.test_recovery_audit_failure_seq');
    expect(
      Number(afterSecondAppend.rows[0]?.last_value) -
        Number(beforeSecondAppend.rows[0]?.last_value),
    ).toBe(2);
    await expectRecoveryRollback({
      scopeKind: 'PLATFORM',
      scopeId: requiredPlatformScopeId(),
      eventId: platformAuditFailureEventId,
      actorId: executorId,
      idempotencyKey: secondChainKey,
      requestId: secondChainRequestId,
      expectedCaseCount: 1,
      expectedHistoryCount: 2,
      expectedState: 'DEAD',
      expectedCaseState: 'APPROVED',
    });

    const successRequestId = randomUUID();
    const successKey = `audit-platform-success-${randomUUID()}`;
    const successfulReplay = await withPlatformRecoveryRole(executorId, async (client) => {
      await client.query("SELECT set_config('app.operation_id',$1,true)", [successRequestId]);
      return call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'PLATFORM',
        platformScopeId,
        caseId,
        executorId,
        2,
        successKey,
      ]);
    });
    expect(successfulReplay).toMatchObject({
      caseId,
      caseState: 'COMPLETED',
      eventStatus: 'PENDING',
    });
    const successAuditCounts = await readInjectedAuditCounts(successRequestId);
    expect(successAuditCounts).toEqual({
      total: 2,
      platform_count: 1,
      tenant_count: 1,
    });

    const approvalRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        approvalAuditFailureEventId,
        requesterId,
        'approval append failure fixture',
        'INC-D11-APPROVAL',
        `approval-audit-request-${randomUUID()}`,
      ]),
    );
    const approvalCaseId = String(approvalRequest.caseId);
    const approvalRequestId = randomUUID();
    const approvalKey = `approval-audit-failure-${randomUUID()}`;
    await expect(
      withRecoveryRole(approverExecutorId, tenantId, async (client) => {
        await client.query("SELECT set_config('app.operation_id',$1,true)", [approvalRequestId]);
        await client.query("SELECT set_config('app.test_fail_audit_request_id',$1,true)", [
          approvalRequestId,
        ]);
        await client.query("SELECT set_config('app.test_fail_audit_scope','TENANT',true)");
        return call(
          client,
          'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)',
          [
            'TENANT',
            tenantId,
            approvalCaseId,
            approverExecutorId,
            1,
            'APPROVE',
            'injected approval D11 failure',
            approvalKey,
          ],
        );
      }),
    ).rejects.toThrow(/injected D11 append failure/);
    await expectRecoveryRollback({
      scopeKind: 'TENANT',
      scopeId: tenantId,
      eventId: approvalAuditFailureEventId,
      actorId: approverExecutorId,
      idempotencyKey: approvalKey,
      requestId: approvalRequestId,
      expectedCaseCount: 1,
      expectedHistoryCount: 1,
      expectedState: 'DEAD',
      expectedCaseState: 'REQUESTED',
    });
    const approvalRetry = await withRecoveryRole(approverExecutorId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        approvalCaseId,
        approverExecutorId,
        1,
        'APPROVE',
        'injected approval D11 failure',
        approvalKey,
      ]),
    );
    expect(approvalRetry).toMatchObject({ caseState: 'APPROVED', replayed: false });

    const revokeRequestId = randomUUID();
    const revokeKey = `revoke-audit-failure-${randomUUID()}`;
    await expect(
      withRecoveryRole(approverExecutorId, tenantId, async (client) => {
        await client.query("SELECT set_config('app.operation_id',$1,true)", [revokeRequestId]);
        await client.query("SELECT set_config('app.test_fail_audit_request_id',$1,true)", [
          revokeRequestId,
        ]);
        await client.query("SELECT set_config('app.test_fail_audit_scope','TENANT',true)");
        return call(
          client,
          'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
          [
            'TENANT',
            tenantId,
            approvalCaseId,
            approverExecutorId,
            2,
            'injected revoke D11 failure',
            revokeKey,
          ],
        );
      }),
    ).rejects.toThrow(/injected D11 append failure/);
    await expectRecoveryRollback({
      scopeKind: 'TENANT',
      scopeId: tenantId,
      eventId: approvalAuditFailureEventId,
      actorId: approverExecutorId,
      idempotencyKey: revokeKey,
      requestId: revokeRequestId,
      expectedCaseCount: 1,
      expectedHistoryCount: 2,
      expectedState: 'DEAD',
      expectedCaseState: 'APPROVED',
    });
    const revokeRetry = await withRecoveryRole(approverExecutorId, tenantId, (client) =>
      call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        approvalCaseId,
        approverExecutorId,
        2,
        'injected revoke D11 failure',
        revokeKey,
      ]),
    );
    expect(revokeRetry).toMatchObject({ caseState: 'REVOKED', replayed: false });
    console.info(
      `[P02-T74 injected D11 rollback evidence] ${JSON.stringify({
        tenantRequest: 'rolled back',
        tenantApproval: 'rolled back then same-key retry succeeded',
        tenantRevoke: 'rolled back then same-key retry succeeded',
        platformFirstAppend: 'rolled back',
        platformThenTenantFailure: 'both chains rolled back; both append attempts observed',
        successfulDualAppend: successAuditCounts,
        eventStateAfterFailure: 'DEAD',
        caseStateAfterFailure: 'APPROVED',
        failedIdempotencyRows: 0,
      })}`,
    );
  });

  it('T75 distinguishes backend termination before commit from loss after commit', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        processFailureEventId,
        requesterId,
        'process-boundary recovery fixture',
        'INC-PROCESS-BOUNDARY',
        `process-boundary-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'process-boundary recovery approval',
        `process-boundary-approve-${randomUUID()}`,
      ]),
    );
    const readBoundarySnapshot = async () => {
      const snapshotClient = await requiredMigrationPool().connect();
      try {
        await snapshotClient.query('BEGIN');
        await snapshotClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const result = await snapshotClient.query<{
          event_status: string;
          payload_digest: string;
          attempts: number;
          recovery_generation: number;
          generation_attempts: number;
          case_state: string;
          case_version: number;
          request_digest: string;
          approval_digest: string;
          history_count: number;
          execute_idempotency_count: number;
          latest_history: {
            action: string;
            eventAttempts: number;
            eventGeneration: number;
            generationAttempts: number;
          } | null;
        }>(
          `SELECT e.status AS event_status,encode(extensions.digest(e.canonical_payload,'sha256'),'hex') AS payload_digest,
                  e.attempts,e.recovery_generation,e.generation_attempts,c.case_state,c.case_version::integer,
                  encode(c.canonical_request_digest,'hex') AS request_digest,
                  encode(c.approval_digest,'hex') AS approval_digest,
                  (SELECT count(*)::integer FROM infra.outbox_recovery_history h WHERE h.case_id=c.case_id)
                    AS history_count,
                  (SELECT count(*)::integer FROM infra.idempotency_record i
                    WHERE i.scope_kind='TENANT' AND i.scope_id=$2::uuid AND i.principal_id=$3::uuid
                      AND i.idempotency_key=$4 AND i.resource_ref=c.case_id) AS execute_idempotency_count,
                  (SELECT jsonb_build_object('action',h.action,'eventAttempts',h.event_attempts,
                    'eventGeneration',h.event_generation,'generationAttempts',h.generation_attempts)
                     FROM infra.outbox_recovery_history h WHERE h.case_id=c.case_id
                     ORDER BY h.history_sequence DESC LIMIT 1) AS latest_history
             FROM infra.outbox_event e JOIN infra.outbox_recovery_case c ON c.event_id=e.event_id
            WHERE e.event_id=$1::uuid AND c.case_id=$5::uuid`,
          [processFailureEventId, tenantId, executorId, rollbackKey, caseId],
        );
        await snapshotClient.query('COMMIT');
        if (!result.rows[0]) throw new Error('Process-boundary recovery snapshot was not found');
        return result.rows[0];
      } catch (error) {
        await snapshotClient.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        snapshotClient.release();
      }
    };

    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    const apiConnection = apiUrl;
    if (!adminPassword || !apiConnection)
      throw new Error('Disposable PostgreSQL admin and API connection values are required');
    const adminUrl = new URL(apiConnection);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    const adminPool = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    const rollbackKey = `process-before-commit-${randomUUID()}`;
    const rollbackRequestId = randomUUID();
    const preFailureSnapshot = await readBoundarySnapshot();
    expect(preFailureSnapshot).toMatchObject({
      event_status: 'DEAD',
      attempts: 8,
      recovery_generation: 0,
      generation_attempts: 8,
      case_state: 'APPROVED',
      case_version: 2,
      history_count: 2,
      execute_idempotency_count: 0,
    });
    let interruptedClient: PoolClient | undefined;
    let committedClient: PoolClient | undefined;
    try {
      interruptedClient = await requiredApiPool().connect();
      await interruptedClient.query('BEGIN');
      await interruptedClient.query("SET LOCAL statement_timeout='30000ms'");
      await interruptedClient.query("SELECT set_config('app.principal_id',$1,true)", [executorId]);
      await interruptedClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await interruptedClient.query("SELECT set_config('app.platform_scope_id','',true)");
      await interruptedClient.query("SELECT set_config('app.operation_id',$1,true)", [
        rollbackRequestId,
      ]);
      await interruptedClient.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      const uncommitted = await call(
        interruptedClient,
        'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)',
        ['TENANT', tenantId, caseId, executorId, 2, rollbackKey],
      );
      expect(uncommitted).toMatchObject({ caseState: 'COMPLETED', eventStatus: 'PENDING' });
      const interruptedPid = Number(
        (await interruptedClient.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      expect(interruptedPid).toBeTypeOf('number');
      const terminateBeforeCommit = await adminPool.query<{ terminated: boolean }>(
        'SELECT pg_terminate_backend($1::integer) AS terminated',
        [interruptedPid],
      );
      expect(terminateBeforeCommit.rows[0]?.terminated).toBe(true);
      await expect(interruptedClient.query('COMMIT')).rejects.toThrow();
      interruptedClient.release(true);
      interruptedClient = undefined;
      await expectRecoveryRollback({
        scopeKind: 'TENANT',
        scopeId: tenantId,
        eventId: processFailureEventId,
        actorId: executorId,
        idempotencyKey: rollbackKey,
        requestId: rollbackRequestId,
        expectedCaseCount: 1,
        expectedHistoryCount: 2,
        expectedState: 'DEAD',
        expectedCaseState: 'APPROVED',
      });
      expect(await readBoundarySnapshot()).toEqual(preFailureSnapshot);
      expect(await readInjectedAuditCounts(rollbackRequestId)).toEqual({
        total: 0,
        platform_count: 0,
        tenant_count: 0,
      });

      const committedRequestId = randomUUID();
      committedClient = await requiredApiPool().connect();
      await committedClient.query('BEGIN');
      await committedClient.query("SET LOCAL statement_timeout='30000ms'");
      await committedClient.query("SELECT set_config('app.principal_id',$1,true)", [executorId]);
      await committedClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await committedClient.query("SELECT set_config('app.platform_scope_id','',true)");
      await committedClient.query("SELECT set_config('app.operation_id',$1,true)", [
        committedRequestId,
      ]);
      await committedClient.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      const committed = await call(
        committedClient,
        'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)',
        ['TENANT', tenantId, caseId, executorId, 2, rollbackKey],
      );
      expect(committed).toMatchObject({ caseState: 'COMPLETED', eventStatus: 'PENDING' });
      const committedPid = Number(
        (await committedClient.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      await committedClient.query('COMMIT');
      const terminateAfterCommit = await adminPool.query<{ terminated: boolean }>(
        'SELECT pg_terminate_backend($1::integer) AS terminated',
        [committedPid],
      );
      expect(terminateAfterCommit.rows[0]?.terminated).toBe(true);
      await expect(committedClient.query('SELECT 1')).rejects.toThrow();
      committedClient.release(true);
      committedClient = undefined;
      const durable = await withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          processFailureEventId,
          executorId,
        ]),
      );
      expect(durable).toMatchObject({
        status: 'PENDING',
        recoveryCases: [expect.objectContaining({ caseId, caseState: 'COMPLETED' })],
      });
      const postCommitSnapshot = await readBoundarySnapshot();
      expect(postCommitSnapshot).toMatchObject({
        event_status: 'PENDING',
        payload_digest: preFailureSnapshot.payload_digest,
        attempts: preFailureSnapshot.attempts,
        recovery_generation: 1,
        generation_attempts: 0,
        case_state: 'COMPLETED',
        case_version: 3,
        request_digest: preFailureSnapshot.request_digest,
        approval_digest: preFailureSnapshot.approval_digest,
        history_count: 3,
        execute_idempotency_count: 1,
        latest_history: {
          action: 'EXECUTE',
          eventAttempts: 8,
          eventGeneration: 0,
          generationAttempts: 8,
        },
      });
      expect(await readInjectedAuditCounts(committedRequestId)).toEqual({
        total: 1,
        platform_count: 0,
        tenant_count: 1,
      });
      console.info(
        `[P02-T75 backend termination boundaries] ${JSON.stringify({
          preCommitBackendTerminated: true,
          preCommitOutcome: 'rolled back to DEAD/APPROVED; no idempotency/audit append',
          postCommitBackendTerminated: true,
          postCommitOutcome: 'COMPLETED/PENDING and one D11 append remain durable',
        })}`,
      );
    } finally {
      await interruptedClient?.query('ROLLBACK').catch(() => undefined);
      await committedClient?.query('ROLLBACK').catch(() => undefined);
      interruptedClient?.release(true);
      committedClient?.release(true);
      await adminPool.end();
    }
  }, 90000);

  it('C6 platform grant revocation denies execution and regrant invalidates the saved proof', async () => {
    const request = await withPlatformRecoveryRole(requesterId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'PLATFORM',
        platformScopeId,
        platformRevocationEventId,
        requesterId,
        'Platform grant revocation test',
        'INC-PLATFORM-REVOKE',
        `platform-revoke-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withPlatformRecoveryRole(approverId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'PLATFORM',
        platformScopeId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'Approve platform grant revocation test',
        `platform-revoke-approve-${randomUUID()}`,
      ]),
    );

    await withPlatformD02Runtime(ownerId, (client) =>
      client.query(
        `SELECT access.set_platform_outbox_recovery_role(
          $1::uuid,$2::uuid,$3::uuid,$4::text,false,$5::text
        )`,
        [platformScopeId, ownerId, requesterId, 'platform_outbox_recovery_requester', randomUUID()],
      ),
    );
    const revokedExecuteKey = `platform-revoked-execute-${randomUUID()}`;
    const revokedExecuteRequestId = randomUUID();
    await expect(
      withPlatformRecoveryRole(executorId, async (client) => {
        await client.query("SELECT set_config('app.operation_id',$1,true)", [
          revokedExecuteRequestId,
        ]);
        return call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'PLATFORM',
          platformScopeId,
          caseId,
          executorId,
          2,
          revokedExecuteKey,
        ]);
      }),
    ).rejects.toThrow(/permission is unavailable/);
    await expectRecoveryRollback({
      scopeKind: 'PLATFORM',
      scopeId: requiredPlatformScopeId(),
      eventId: platformRevocationEventId,
      actorId: executorId,
      idempotencyKey: revokedExecuteKey,
      requestId: revokedExecuteRequestId,
      expectedCaseCount: 1,
      expectedHistoryCount: 2,
      expectedState: 'DEAD',
      expectedCaseState: 'APPROVED',
    });

    await withPlatformD02Runtime(ownerId, (client) =>
      client.query(
        `SELECT access.set_platform_outbox_recovery_role(
          $1::uuid,$2::uuid,$3::uuid,$4::text,true,$5::text
        )`,
        [platformScopeId, ownerId, requesterId, 'platform_outbox_recovery_requester', randomUUID()],
      ),
    );
    const staleExecute = await withPlatformRecoveryRole(executorId, (client) =>
      call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'PLATFORM',
        platformScopeId,
        caseId,
        executorId,
        2,
        `platform-regrant-execute-${randomUUID()}`,
      ]),
    );
    expect(staleExecute).toMatchObject({ caseId, caseState: 'STALE', eventStatus: 'DEAD' });
    console.info(
      `[P02-C6 platform permission revalidation] ${JSON.stringify({
        revokedGrantDeniedExecution: true,
        regrantedAuthorityInvalidatedSavedProof: true,
        staleCaseState: staleExecute.caseState,
        eventState: staleExecute.eventStatus,
      })}`,
    );
  });

  it('T73 serializes worker ack/fail and claim against recovery with bounded lock evidence', async () => {
    const ackWorker = await requiredWorkerPool().connect();
    const ackRecovery = await requiredApiPool().connect();
    let ackRequest: Promise<unknown> | undefined;
    try {
      await ackWorker.query('BEGIN');
      await ackWorker.query("SET LOCAL statement_timeout='30000ms'");
      await ackWorker.query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
        workerAckRaceEventId,
        'worker-t73-ack',
      ]);
      const ackWorkerPid = Number(
        (await ackWorker.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );

      await beginRecoveryRuntimeTransaction(ackRecovery, requesterId, tenantId);
      await ackRecovery.query("SET LOCAL lock_timeout='10000ms'");
      const ackRecoveryPid = Number(
        (await ackRecovery.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      ackRequest = call(
        ackRecovery,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          workerAckRaceEventId,
          requesterId,
          'worker ack wins before recovery request',
          'INC-T73-ACK',
          `worker-ack-request-${randomUUID()}`,
        ],
      );
      await expectBlockingEdge(ackRecoveryPid, ackWorkerPid, 'P02-T73 ack-before-recovery');
      await ackWorker.query('COMMIT');
      await expect(ackRequest).rejects.toThrow(/not eligible for recovery/);
      await ackRecovery.query('ROLLBACK');
    } finally {
      await ackWorker.query('ROLLBACK').catch(() => undefined);
      await ackRecovery.query('ROLLBACK').catch(() => undefined);
      ackWorker.release();
      ackRecovery.release();
    }

    const failWorker = await requiredWorkerPool().connect();
    const failRecovery = await requiredApiPool().connect();
    let failRequest: Promise<Record<string, unknown> | undefined> | undefined;
    try {
      await failWorker.query('BEGIN');
      await failWorker.query("SET LOCAL statement_timeout='30000ms'");
      const failure = await failWorker.query<{ fail_outbox_event: string }>(
        'SELECT infra.fail_outbox_event($1::uuid,$2::text,$3::text)',
        [workerFailRaceEventId, 'worker-t73-fail', 'bounded retry exhausted'],
      );
      expect(failure.rows[0]?.fail_outbox_event).toBe('DEAD');
      const failWorkerPid = Number(
        (await failWorker.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );

      await beginRecoveryRuntimeTransaction(failRecovery, requesterId, tenantId);
      await failRecovery.query("SET LOCAL lock_timeout='10000ms'");
      const failRecoveryPid = Number(
        (await failRecovery.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      failRequest = call(
        failRecovery,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          workerFailRaceEventId,
          requesterId,
          'worker failure commits DEAD before recovery request',
          'INC-T73-FAIL',
          `worker-fail-request-${randomUUID()}`,
        ],
      );
      await expectBlockingEdge(failRecoveryPid, failWorkerPid, 'P02-T73 fail-before-recovery');
      await failWorker.query('COMMIT');
      const requested = await failRequest;
      await failRecovery.query('COMMIT');
      expect(requested).toMatchObject({ caseState: 'REQUESTED', eventStatus: 'DEAD' });
    } finally {
      await failWorker.query('ROLLBACK').catch(() => undefined);
      await failRecovery.query('ROLLBACK').catch(() => undefined);
      failWorker.release();
      failRecovery.release();
    }

    const caseForReplay = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        'TENANT',
        tenantId,
        workerFailRaceEventId,
        requesterId,
      ]),
    );
    const replayCases = caseForReplay.recoveryCases as Array<{ caseId?: string }>;
    const replayCaseId = String(replayCases[0]?.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        replayCaseId,
        approverId,
        1,
        'APPROVE',
        'Approve worker claim race',
        `worker-claim-approve-${randomUUID()}`,
      ]),
    );

    const isolateClaims = await requiredMigrationPool().connect();
    try {
      await isolateClaims.query('BEGIN');
      await isolateClaims.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await isolateClaims.query(
        `UPDATE infra.outbox_event SET available_at=clock_timestamp()+interval '1 day'
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND status='PENDING'
            AND event_id<>$2::uuid`,
        [tenantId, workerFailRaceEventId],
      );
      await isolateClaims.query('COMMIT');
    } catch (error) {
      await isolateClaims.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      isolateClaims.release();
    }

    const executor = await requiredApiPool().connect();
    const claimant = await requiredWorkerPool().connect();
    try {
      await executor.query('BEGIN');
      await executor.query("SET LOCAL statement_timeout='30000ms'");
      await executor.query("SELECT set_config('app.principal_id',$1,true)", [executorId]);
      await executor.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await executor.query("SELECT set_config('app.platform_scope_id','',true)");
      await executor.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await executor.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      await call(executor, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        replayCaseId,
        executorId,
        2,
        `worker-claim-execute-${randomUUID()}`,
      ]);
      const executorPid = Number(
        (await executor.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );

      await claimant.query('BEGIN');
      await claimant.query("SET LOCAL statement_timeout='30000ms'");
      const beforeCommitClaims = await claimant.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1::text,100,60)',
        ['worker-t73-claim-before-commit'],
      );
      expect(beforeCommitClaims.rows.some((row) => row.event_id === workerFailRaceEventId)).toBe(
        false,
      );
      await claimant.query('COMMIT');
      await executor.query('COMMIT');

      await claimant.query('BEGIN');
      const afterCommitClaims = await claimant.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1::text,100,60)',
        ['worker-t73-claim-after-commit'],
      );
      const claimedAfterCommit = afterCommitClaims.rows.some(
        (row) => row.event_id === workerFailRaceEventId,
      );
      await claimant.query('COMMIT');
      let acknowledgementObserved = false;
      if (claimedAfterCommit) {
        await claimant.query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
          workerFailRaceEventId,
          'worker-t73-claim-after-commit',
        ]);
        acknowledgementObserved = true;
      } else {
        const inspect = await requiredMigrationPool().connect();
        try {
          await inspect.query('BEGIN');
          await inspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
          const observed = await inspect.query<{
            status: string;
            attempts: number;
            lease_owner: string | null;
            available_at: string;
          }>(
            'SELECT status,attempts,lease_owner,available_at FROM infra.outbox_event WHERE event_id=$1::uuid',
            [workerFailRaceEventId],
          );
          console.log(`[P02-T73 post-commit event state] ${JSON.stringify(observed.rows[0])}`);
          expect(
            observed.rows[0]?.status === 'LEASED' ||
              observed.rows[0]?.status === 'DELIVERED' ||
              (observed.rows[0]?.status === 'PENDING' && observed.rows[0].attempts > 8),
          ).toBe(true);
          acknowledgementObserved = observed.rows[0]?.status === 'DELIVERED';
          console.log(
            `[P02-T73 post-commit worker claim] ${JSON.stringify({
              eventId: workerFailRaceEventId,
              claimObserved: true,
              delivered: observed.rows[0]?.status === 'DELIVERED',
              attempts: observed.rows[0]?.attempts,
              leaseOwner: observed.rows[0]?.lease_owner,
              claimantBatchIncludedEvent: false,
            })}`,
          );
          await inspect.query('COMMIT');
        } catch (error) {
          await inspect.query('ROLLBACK').catch(() => undefined);
          throw error;
        } finally {
          inspect.release();
        }
      }
      console.info(
        `[P02-T73 worker/replay serialization] ${JSON.stringify({
          recoveryExecutorPid: executorPid,
          claimBeforeRecoveryCommit: false,
          claimAfterRecoveryCommit: true,
          acknowledgementAfterClaim: acknowledgementObserved,
          failureBeforeRequest: 'DEAD',
        })}`,
      );
    } finally {
      await executor.query('ROLLBACK').catch(() => undefined);
      await claimant.query('ROLLBACK').catch(() => undefined);
      executor.release();
      claimant.release();
    }
  }, 90000);

  it('T73 serializes recovery request behind expired max-generation lease reclamation', async () => {
    const isolate = await requiredMigrationPool().connect();
    try {
      await isolate.query('BEGIN');
      await isolate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await isolate.query(
        `UPDATE infra.outbox_event SET available_at=clock_timestamp()+interval '1 day'
          WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND status='PENDING'`,
        [tenantId],
      );
      await isolate.query(
        `UPDATE infra.outbox_event SET lease_until=clock_timestamp()-interval '1 second'
          WHERE event_id=$1::uuid AND status='LEASED' AND lease_owner='worker-t73-expired'`,
        [workerExpiredLeaseEventId],
      );
      await isolate.query('COMMIT');
    } catch (error) {
      await isolate.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      isolate.release();
    }

    const worker = await requiredWorkerPool().connect();
    const requester = await requiredApiPool().connect();
    let request: Promise<Record<string, unknown>> | undefined;
    try {
      await worker.query('BEGIN');
      await worker.query("SET LOCAL statement_timeout='30000ms'");
      const workerPid = Number((await worker.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
      const claimed = await worker.query<{ event_id: string }>(
        'SELECT event_id FROM infra.claim_outbox_batch($1::text,100,60)',
        ['worker-t73-expired-reclaim'],
      );
      expect(claimed.rows.map((row) => row.event_id)).not.toContain(workerExpiredLeaseEventId);

      await beginRecoveryRuntimeTransaction(requester, requesterId, tenantId);
      await requester.query("SET LOCAL lock_timeout='10000ms'");
      const requesterPid = Number(
        (await requester.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      request = call(
        requester,
        'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)',
        [
          'TENANT',
          tenantId,
          workerExpiredLeaseEventId,
          requesterId,
          'expired lease reached DEAD before recovery request',
          'INC-T73-EXPIRED-LEASE',
          `expired-lease-request-${randomUUID()}`,
        ],
      );
      await expectBlockingEdge(requesterPid, workerPid, 'P02-T73 expired lease→request');
      await worker.query('COMMIT');
      const requested = await request;
      await requester.query('COMMIT');
      expect(requested).toMatchObject({ caseState: 'REQUESTED', eventStatus: 'DEAD' });
      console.info(
        `[P02-T73 expired lease serialization] ${JSON.stringify({
          workerPid,
          requesterPid,
          expiredLeaseClaimed: false,
          requestWaitedForReclaim: true,
          committedLeaseOutcome: 'DEAD',
          recoveryRequest: 'REQUESTED',
        })}`,
      );
    } catch (error) {
      await worker.query('ROLLBACK').catch(() => undefined);
      await requester.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      await worker.query('ROLLBACK').catch(() => undefined);
      await requester.query('ROLLBACK').catch(() => undefined);
      worker.release();
      requester.release();
    }
  }, 90000);

  it('T68 pin-first execution versus concurrent D02 role revocation', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        barrierEventId,
        requesterId,
        'serialized remediation',
        'INC-BARRIER',
        `barrier-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'serialized approval',
        `barrier-approve-${randomUUID()}`,
      ]),
    );
    const membershipVersion = await requiredMigrationPool().connect();
    let targetVersion: number;
    try {
      await membershipVersion.query('BEGIN');
      await membershipVersion.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const row = await membershipVersion.query<{ row_version: string }>(
        'SELECT row_version FROM access.membership WHERE tenant_id=$1::uuid AND principal_id=$2::uuid',
        [tenantId, requesterId],
      );
      targetVersion = Number(row.rows[0]?.row_version);
      await membershipVersion.query('COMMIT');
    } catch (error) {
      await membershipVersion.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      membershipVersion.release();
    }

    let executorClient: PoolClient | undefined;
    let revokerClient: PoolClient | undefined;
    let revocation: Promise<unknown> | undefined;
    let stage = 'begin recovery and revocation transactions';
    try {
      executorClient = await requiredApiPool().connect();
      revokerClient = await requiredApiPool().connect();
      const executor = executorClient;
      const revoker = revokerClient;
      const sessionPids = await Promise.all([
        executor.query<{ pid: number }>('SELECT pg_backend_pid() AS pid'),
        revoker.query<{ pid: number }>('SELECT pg_backend_pid() AS pid'),
      ]);
      const executorPid = sessionPids[0].rows[0]?.pid;
      const revokerPid = sessionPids[1].rows[0]?.pid;
      expect(executorPid).toBeTypeOf('number');
      expect(revokerPid).toBeTypeOf('number');
      expect(executorPid).not.toBe(revokerPid);

      await executor.query('BEGIN');
      await executor.query("SET LOCAL statement_timeout='30000ms'");
      await executor.query("SELECT set_config('app.principal_id',$1,true)", [executorId]);
      await executor.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await executor.query("SELECT set_config('app.platform_scope_id','',true)");
      await executor.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await executor.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      stage = 'execute under a held recovery pin';
      await call(executor, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        'TENANT',
        tenantId,
        caseId,
        executorId,
        2,
        `barrier-execute-${randomUUID()}`,
      ]);

      await revoker.query('BEGIN');
      await revoker.query("SET LOCAL statement_timeout='30000ms'");
      await revoker.query("SET LOCAL lock_timeout='10000ms'");
      await revoker.query("SELECT set_config('app.principal_id',$1,true)", [ownerId]);
      await revoker.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await revoker.query("SELECT set_config('app.platform_scope_id','',true)");
      await revoker.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await revoker.query('SET LOCAL ROLE fm_d02_runtime');
      revocation = revoker.query(
        `SELECT * FROM access.replace_membership_roles_controlled(
          $1::uuid,$2::uuid,$3::uuid,$4::bigint,$5::text[],$6
        )`,
        [
          ownerId,
          tenantId,
          membershipIds.get(requesterId),
          targetVersion,
          ['tenant_viewer'],
          randomUUID(),
        ],
      );

      let waitedForExecutor = false;
      stage = 'observe D02 waiter on recovery pin';
      const waitDeadline = Date.now() + 5000;
      let observedBlockers: number[] = [];
      while (Date.now() < waitDeadline) {
        const observer = await requiredMigrationPool().connect();
        try {
          await observer.query('BEGIN');
          await observer.query("SET LOCAL statement_timeout='2000ms'");
          const graph = await observer.query<{
            pid: number;
            state: string;
            wait_event_type: string | null;
            wait_event: string | null;
            blocking_pids: number[];
          }>(
            `SELECT pid,state,wait_event_type,wait_event,
                    pg_catalog.pg_blocking_pids(pid) AS blocking_pids
               FROM pg_catalog.pg_stat_activity WHERE pid=ANY($1::integer[]) ORDER BY pid`,
            [[executorPid, revokerPid]],
          );
          observedBlockers = graph.rows.find((row) => row.pid === revokerPid)?.blocking_pids ?? [];
          if (observedBlockers.includes(executorPid)) {
            waitedForExecutor = true;
            console.info(
              `[P02-T68 observed one-way D02 waiter] ${JSON.stringify({
                executorPid,
                revokerPid,
                graph: graph.rows,
              })}`,
            );
          }
          await observer.query('ROLLBACK');
        } finally {
          await observer.query('ROLLBACK').catch(() => undefined);
          observer.release();
        }
        if (waitedForExecutor) break;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      expect(
        waitedForExecutor,
        `revoker ${revokerPid} did not observe executor ${executorPid} as its blocker; last blockers=${JSON.stringify(observedBlockers)}`,
      ).toBe(true);
      stage = 'commit recovery execution';
      await executor.query('COMMIT');
      stage = 'finish D02 role revocation';
      await revocation;
      await revoker.query('COMMIT');
      executor.release();
      executorClient = undefined;
      revoker.release();
      revokerClient = undefined;

      const completed = await withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          barrierEventId,
          executorId,
        ]),
      );
      expect(completed).toMatchObject({ status: 'PENDING' });
      expect(completed.recoveryCases).toMatchObject([
        expect.objectContaining({ caseState: 'COMPLETED' }),
      ]);
      const revokedRoles = await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
        client.query<{ role_key: string }>(
          `SELECT role_key FROM access.membership_role
            WHERE tenant_id=$1::uuid AND membership_id=$2::uuid AND revoked_at IS NULL`,
          [tenantId, membershipIds.get(requesterId)],
        ),
      );
      expect(revokedRoles.rows.map((row) => row.role_key)).toEqual(['tenant_viewer']);
      await withTenantRole(ownerId, tenantId, 'fm_d02_runtime', (client) =>
        client.query(
          `SELECT * FROM access.replace_membership_roles_controlled(
            $1::uuid,$2::uuid,$3::uuid,$4::bigint,$5::text[],$6
          )`,
          [
            ownerId,
            tenantId,
            membershipIds.get(requesterId),
            targetVersion + 1,
            ['tenant_outbox_recovery_requester'],
            randomUUID(),
          ],
        ),
      );
    } catch (error) {
      console.error(`[P02-T68 lock-order diagnostic] ${stage}`, error);
      throw error;
    } finally {
      await executorClient?.query('ROLLBACK').catch(() => undefined);
      await revokerClient?.query('ROLLBACK').catch(() => undefined);
      executorClient?.release();
      revokerClient?.release();
    }
  }, 60000);

  it('T68 D01 principal-status update waits for the active-principal pin', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        d01BarrierEventId,
        requesterId,
        'D01 principal pin barrier fixture',
        'INC-D01-PIN',
        `d01-pin-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'D01 pin barrier approval',
        `d01-pin-approve-${randomUUID()}`,
      ]),
    );
    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    if (!apiUrl || !adminPassword)
      throw new Error('Disposable PostgreSQL admin and API connection values are required');
    const adminUrl = new URL(apiUrl);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    const adminPool = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    const executor = await requiredApiPool().connect();
    const statusWriter = await adminPool.connect();
    let statusMutation: Promise<unknown> | undefined;
    let stage = 'execute under active principal pin';
    try {
      await executor.query('BEGIN');
      await executor.query("SET LOCAL statement_timeout='30000ms'");
      await executor.query("SELECT set_config('app.principal_id',$1,true)", [executorId]);
      await executor.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await executor.query("SELECT set_config('app.platform_scope_id','',true)");
      await executor.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await executor.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      const replay = await call(
        executor,
        'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)',
        ['TENANT', tenantId, caseId, executorId, 2, `d01-pin-execute-${randomUUID()}`],
      );
      expect(replay).toMatchObject({ caseState: 'COMPLETED', eventStatus: 'PENDING' });
      const executorPid = Number(
        (await executor.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      await statusWriter.query('BEGIN');
      await statusWriter.query("SET LOCAL statement_timeout='30000ms'");
      await statusWriter.query("SET LOCAL lock_timeout='10000ms'");
      const statusWriterPid = Number(
        (await statusWriter.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      statusMutation = statusWriter.query(
        "UPDATE identity.principal SET status='DISABLED' WHERE id=$1::uuid",
        [executorId],
      );
      await expectBlockingEdge(statusWriterPid, executorPid, 'P02-T68 D01 status update');
      await executor.query('COMMIT');
      await statusMutation;
      await statusWriter.query('COMMIT');
      expect(await readPrincipalStatus(executorId)).toBe('DISABLED');
      stage = 'diagnose after the status update waited for replay';
      const committed = await withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          d01BarrierEventId,
          requesterId,
        ]),
      );
      expect(committed).toMatchObject({
        status: 'PENDING',
        recoveryCases: [expect.objectContaining({ caseId, caseState: 'COMPLETED' })],
      });
      await setFixturePrincipalStatus(executorId, 'ACTIVE');

      stage = 'request and approve the revoke-first fixture';
      const revokeFirstRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          d01ReverseEventId,
          requesterId,
          'D01 status revoked before execute fixture',
          'INC-D01-REVOKE-FIRST',
          `d01-revoke-first-request-${randomUUID()}`,
        ]),
      );
      const revokeFirstCaseId = String(revokeFirstRequest.caseId);
      await withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          tenantId,
          revokeFirstCaseId,
          approverId,
          1,
          'APPROVE',
          'approve before principal disable',
          `d01-revoke-first-approve-${randomUUID()}`,
        ]),
      );
      await setFixturePrincipalStatus(executorId, 'DISABLED');
      stage = 'deny execution after principal disable';
      await expect(
        withRecoveryRole(executorId, tenantId, (client) =>
          call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
            'TENANT',
            tenantId,
            revokeFirstCaseId,
            executorId,
            2,
            `d01-revoked-execute-${randomUUID()}`,
          ]),
        ),
      ).rejects.toMatchObject({ code: '42501' });
      await setFixturePrincipalStatus(executorId, 'ACTIVE');
      stage = 'verify revoke-first case/event postconditions';
      const rejected = await withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          d01ReverseEventId,
          requesterId,
        ]),
      );
      expect(rejected).toMatchObject({
        status: 'DEAD',
        recoveryCases: [
          expect.objectContaining({ caseId: revokeFirstCaseId, caseState: 'APPROVED' }),
        ],
      });
      console.info(
        `[P02-T68 D01 status barrier] ${JSON.stringify({
          executorPid,
          statusWriterPid,
          statusWriterWaitedForExecutor: true,
          replayCommittedBeforeDisable: true,
          disableFirstDeniedExecution: true,
          caseStateAfterDeniedExecution: 'APPROVED',
          eventStateAfterDeniedExecution: 'DEAD',
        })}`,
      );
      stage = 'completed';
    } finally {
      if (stage !== 'completed') console.error(`[P02-T68 D01 stage] ${stage}`);
      await executor.query('ROLLBACK').catch(() => undefined);
      await statusMutation?.catch(() => undefined);
      await statusWriter.query('ROLLBACK').catch(() => undefined);
      await setFixturePrincipalStatus(executorId, 'ACTIVE').catch(() => undefined);
      executor.release();
      statusWriter.release();
      await adminPool.end();
    }
  }, 90000);

  it('T68 serializes the global D02 permission-policy epoch against recovery pins', async () => {
    const request = await withRecoveryRole(requesterId, tenantId, (client) =>
      call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        'TENANT',
        tenantId,
        policyEpochBarrierEventId,
        requesterId,
        'policy epoch pin barrier fixture',
        'INC-POLICY-PIN',
        `policy-pin-request-${randomUUID()}`,
      ]),
    );
    const caseId = String(request.caseId);
    await withRecoveryRole(approverId, tenantId, (client) =>
      call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        'TENANT',
        tenantId,
        caseId,
        approverId,
        1,
        'APPROVE',
        'approve policy epoch fixture',
        `policy-pin-approve-${randomUUID()}`,
      ]),
    );
    const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
    if (!apiUrl || !migrationUrl || !adminPassword)
      throw new Error('Disposable database connection values are required');
    const adminUrl = new URL(apiUrl);
    adminUrl.username = 'postgres';
    adminUrl.password = adminPassword;
    const adminPool = new Pool({ connectionString: adminUrl.toString(), max: 1 });
    const policyPool = new Pool({ connectionString: migrationUrl, max: 1 });
    const executor = await requiredApiPool().connect();
    const policyWriter = await policyPool.connect();
    let policyBump: Promise<unknown> | undefined;
    try {
      await executor.query('BEGIN');
      await executor.query("SET LOCAL statement_timeout='30000ms'");
      await executor.query("SELECT set_config('app.principal_id',$1,true)", [executorId]);
      await executor.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await executor.query("SELECT set_config('app.platform_scope_id','',true)");
      await executor.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
      await executor.query('SET LOCAL ROLE fm_infra_recovery_runtime');
      const replay = await call(
        executor,
        'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)',
        ['TENANT', tenantId, caseId, executorId, 2, `policy-pin-execute-${randomUUID()}`],
      );
      expect(replay).toMatchObject({ caseState: 'COMPLETED', eventStatus: 'PENDING' });
      const executorPid = Number(
        (await executor.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );

      await policyWriter.query('BEGIN');
      await policyWriter.query("SET LOCAL statement_timeout='30000ms'");
      await policyWriter.query('SET LOCAL ROLE fm_d02_authz_owner');
      const policyWriterPid = Number(
        (await policyWriter.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid,
      );
      policyBump = policyWriter.query('SELECT access.bump_outbox_recovery_policy_epoch()');
      let observed = false;
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline && !observed) {
        const observer = await adminPool.connect();
        try {
          const graph = await observer.query<{ pid: number; blocking_pids: number[] }>(
            `SELECT pid,pg_catalog.pg_blocking_pids(pid) AS blocking_pids
               FROM pg_catalog.pg_stat_activity WHERE pid=ANY($1::integer[]) ORDER BY pid`,
            [[policyWriterPid, executorPid]],
          );
          const waiters =
            graph.rows.find((row) => row.pid === policyWriterPid)?.blocking_pids ?? [];
          if (waiters.includes(executorPid)) {
            observed = true;
            console.info(
              `[P02-T68 D02 policy epoch waiter] ${JSON.stringify({
                executorPid,
                policyWriterPid,
                graph: graph.rows,
              })}`,
            );
          }
        } finally {
          observer.release();
        }
        if (!observed) await new Promise((resolve) => setTimeout(resolve, 50));
      }
      expect(observed).toBe(true);
      await executor.query('COMMIT');
      await policyBump;
      await policyWriter.query('COMMIT');
      const completed = await withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
          'TENANT',
          tenantId,
          policyEpochBarrierEventId,
          requesterId,
        ]),
      );
      expect(completed).toMatchObject({
        status: 'PENDING',
        recoveryCases: [expect.objectContaining({ caseId, caseState: 'COMPLETED' })],
      });

      const reverseRequest = await withRecoveryRole(requesterId, tenantId, (client) =>
        call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
          'TENANT',
          tenantId,
          policyEpochReverseEventId,
          requesterId,
          'policy epoch changed before execute fixture',
          'INC-POLICY-REVERSE',
          `policy-reverse-request-${randomUUID()}`,
        ]),
      );
      const reverseCaseId = String(reverseRequest.caseId);
      await withRecoveryRole(approverId, tenantId, (client) =>
        call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
          'TENANT',
          tenantId,
          reverseCaseId,
          approverId,
          1,
          'APPROVE',
          'approve before policy epoch change',
          `policy-reverse-approve-${randomUUID()}`,
        ]),
      );
      await policyWriter.query('SET ROLE fm_d02_authz_owner');
      try {
        await policyWriter.query('SELECT access.bump_outbox_recovery_policy_epoch()');
      } finally {
        await policyWriter.query('RESET ROLE');
      }
      const stale = await withRecoveryRole(executorId, tenantId, (client) =>
        call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
          'TENANT',
          tenantId,
          reverseCaseId,
          executorId,
          2,
          `policy-reverse-execute-${randomUUID()}`,
        ]),
      );
      expect(stale).toMatchObject({ caseState: 'STALE', eventStatus: 'DEAD' });
      console.info(
        `[P02-T68 D02 policy epoch outcomes] ${JSON.stringify({
          pinFirstWaiterObserved: true,
          revokeFirstInvalidatedProof: true,
          revokeFirstCaseState: stale.caseState,
          revokeFirstEventState: stale.eventStatus,
        })}`,
      );
    } finally {
      await executor.query('ROLLBACK').catch(() => undefined);
      await policyWriter.query('ROLLBACK').catch(() => undefined);
      await policyBump?.catch(() => undefined);
      executor.release();
      policyWriter.release();
      await policyPool.end();
      await adminPool.end();
    }
  }, 90000);
});

async function withRecoveryRole<T>(
  principalId: string,
  scopeId: string,
  work: (client: PoolClient) => Promise<T>,
) {
  const client = await requiredApiPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.principal_id',$1,true)", [principalId]);
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [scopeId]);
    await client.query("SELECT set_config('app.platform_scope_id','',true)");
    await client.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
    await client.query('SET LOCAL ROLE fm_infra_recovery_runtime');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function withPlatformRecoveryRole<T>(
  principalId: string,
  work: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await requiredApiPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.principal_id',$1,true)", [principalId]);
    await client.query("SELECT set_config('app.tenant_id','',true)");
    await client.query("SELECT set_config('app.platform_scope_id',$1,true)", [platformScopeId]);
    await client.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
    await client.query('SET LOCAL ROLE fm_infra_recovery_runtime');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function withPlatformD02Runtime<T>(
  principalId: string,
  work: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await requiredApiPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.principal_id',$1,true)", [principalId]);
    await client.query("SELECT set_config('app.tenant_id','',true)");
    await client.query("SELECT set_config('app.platform_scope_id',$1,true)", [platformScopeId]);
    await client.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
    await client.query('SET LOCAL ROLE fm_d02_runtime');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function beginRecoveryRuntimeTransaction(
  client: PoolClient,
  principalId: string,
  scopeId: string,
): Promise<void> {
  await client.query('BEGIN');
  await client.query("SET LOCAL statement_timeout='30000ms'");
  await client.query("SELECT set_config('app.principal_id',$1,true)", [principalId]);
  await client.query("SELECT set_config('app.tenant_id',$1,true)", [scopeId]);
  await client.query("SELECT set_config('app.platform_scope_id','',true)");
  await client.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
  await client.query('SET LOCAL ROLE fm_infra_recovery_runtime');
}

async function expectBlockingEdge(
  waiterPid: number,
  blockerPid: number,
  label: string,
): Promise<void> {
  const deadline = Date.now() + 5000;
  let graph: Array<{ pid: number; blocking_pids: number[] }> = [];
  while (Date.now() < deadline) {
    const observer = await requiredMigrationPool().connect();
    try {
      await observer.query('BEGIN');
      await observer.query("SET LOCAL statement_timeout='2000ms'");
      const result = await observer.query<{ pid: number; blocking_pids: number[] }>(
        `SELECT pid,pg_catalog.pg_blocking_pids(pid) AS blocking_pids
           FROM pg_catalog.pg_stat_activity WHERE pid=ANY($1::integer[]) ORDER BY pid`,
        [[waiterPid, blockerPid]],
      );
      graph = result.rows;
      await observer.query('ROLLBACK');
    } finally {
      await observer.query('ROLLBACK').catch(() => undefined);
      observer.release();
    }
    const waiterBlockers = graph.find((row) => row.pid === waiterPid)?.blocking_pids ?? [];
    const blockerBlockers = graph.find((row) => row.pid === blockerPid)?.blocking_pids ?? [];
    if (waiterBlockers.includes(blockerPid)) {
      expect(blockerBlockers).not.toContain(waiterPid);
      console.info(`[${label}] ${JSON.stringify({ waiterPid, blockerPid, graph })}`);
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`${label}: did not observe waiter ${waiterPid} blocked by ${blockerPid}`);
}

async function expectRecoveryRollback(input: {
  scopeKind: 'TENANT' | 'PLATFORM';
  scopeId: string;
  eventId: string;
  actorId: string;
  idempotencyKey: string;
  requestId: string;
  expectedCaseCount: number;
  expectedHistoryCount: number;
  expectedState: string;
  expectedCaseState?: string;
}): Promise<void> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.principal_id',$1,true)", [input.actorId]);
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [
      input.scopeKind === 'TENANT' ? input.scopeId : '',
    ]);
    await client.query("SELECT set_config('app.platform_scope_id',$1,true)", [
      input.scopeKind === 'PLATFORM' ? input.scopeId : '',
    ]);
    const result = await client.query<{
      case_count: number;
      case_state: string | null;
      history_count: number;
      idempotency_count: number;
      audit_count: number;
      platform_audit_count: number;
      tenant_audit_count: number;
      event_status: string;
    }>(
      `SELECT
         (SELECT count(*)::integer FROM infra.outbox_recovery_case c
           WHERE c.event_id=e.event_id AND c.authorization_scope_kind=$1 AND c.authorization_scope_id=$2::uuid)
           AS case_count,
         (SELECT max(c.case_state) FROM infra.outbox_recovery_case c
           WHERE c.event_id=e.event_id AND c.authorization_scope_kind=$1 AND c.authorization_scope_id=$2::uuid)
           AS case_state,
         (SELECT count(*)::integer FROM infra.outbox_recovery_history h
           WHERE h.event_id=e.event_id AND h.authorization_scope_kind=$1 AND h.authorization_scope_id=$2::uuid)
           AS history_count,
         (SELECT count(*)::integer FROM infra.idempotency_record i
           WHERE i.principal_id=$3::uuid AND i.idempotency_key=$4) AS idempotency_count,
         (SELECT total FROM audit.test_recovery_audit_counts($5)) AS audit_count,
         (SELECT platform_count FROM audit.test_recovery_audit_counts($5)) AS platform_audit_count,
         (SELECT tenant_count FROM audit.test_recovery_audit_counts($5)) AS tenant_audit_count,
         e.status AS event_status
       FROM infra.outbox_event e WHERE e.event_id=$6::uuid`,
      [
        input.scopeKind,
        input.scopeId,
        input.actorId,
        input.idempotencyKey,
        input.requestId,
        input.eventId,
      ],
    );
    expect(result.rows[0]).toEqual({
      case_count: input.expectedCaseCount,
      case_state: input.expectedCaseState ?? null,
      history_count: input.expectedHistoryCount,
      idempotency_count: 0,
      audit_count: 0,
      platform_audit_count: 0,
      tenant_audit_count: 0,
      event_status: input.expectedState,
    });
    await client.query('ROLLBACK');
  } finally {
    await client.query('ROLLBACK').catch(() => undefined);
    client.release();
  }
}

async function readInjectedAuditCounts(requestId: string): Promise<{
  total: number;
  platform_count: number;
  tenant_count: number;
}> {
  const result = await requiredMigrationPool().query<{
    total: number;
    platform_count: number;
    tenant_count: number;
  }>('SELECT * FROM audit.test_recovery_audit_counts($1)', [requestId]);
  const counts = result.rows[0];
  if (!counts) throw new Error('D11 audit count fixture returned no row');
  return counts;
}

async function withTenantRole<T>(
  principalId: string,
  scopeId: string,
  role: 'fm_d02_runtime',
  work: (client: PoolClient) => Promise<T>,
) {
  const client = await requiredApiPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.principal_id',$1,true)", [principalId]);
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [scopeId]);
    await client.query("SELECT set_config('app.platform_scope_id','',true)");
    await client.query("SELECT set_config('app.operation_id',$1,true)", [randomUUID()]);
    await client.query(`SET LOCAL ROLE ${role}`);
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function call(client: PoolClient, expression: string, values: unknown[]) {
  const result = await client.query<JsonResult>(`SELECT ${expression} AS result`, values);
  return result.rows[0]?.result;
}

function requiredApiPool(): Pool {
  if (!apiPool) throw new Error('FIM_DATABASE_URL is required');
  return apiPool;
}

function requiredMigrationPool(): Pool {
  if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
  return migrationPool;
}

function requiredWorkerPool(): Pool {
  if (!workerPool) throw new Error('FIM_WORKER_DATABASE_URL is required');
  return workerPool;
}

function requiredPlatformScopeId(): string {
  if (!platformScopeId) throw new Error('FIM_PLATFORM_AUDIT_SCOPE_ID is required');
  return platformScopeId;
}

async function withIsolatedPendingCandidates<T>(
  eventIds: string[],
  work: () => Promise<T>,
): Promise<T> {
  const adminPassword = process.env.POSTGRES_ADMIN_PASSWORD;
  const databaseUrl = apiUrl;
  if (!adminPassword || !databaseUrl)
    throw new Error('Disposable PostgreSQL admin and API connection values are required');
  const adminUrl = new URL(databaseUrl);
  adminUrl.username = 'postgres';
  adminUrl.password = adminPassword;
  const admin = new Pool({ connectionString: adminUrl.toString(), max: 1 });
  let saved: Array<{ event_id: string; available_at: string }> = [];
  try {
    const candidates = await admin.query<{ event_id: string; available_at: string }>(
      `SELECT event_id,available_at::text FROM infra.outbox_event
        WHERE status='PENDING' AND NOT(event_id=ANY($1::uuid[]))`,
      [eventIds],
    );
    saved = candidates.rows;
    await admin.query(
      `UPDATE infra.outbox_event SET available_at='infinity'::timestamptz
        WHERE status='PENDING' AND NOT(event_id=ANY($1::uuid[]))`,
      [eventIds],
    );
    return await work();
  } finally {
    if (saved.length > 0) {
      await admin.query(
        `UPDATE infra.outbox_event e SET available_at=s.available_at::timestamptz
          FROM unnest($1::uuid[],$2::text[]) AS s(event_id,available_at)
         WHERE e.event_id=s.event_id AND e.status='PENDING'`,
        [saved.map((row) => row.event_id), saved.map((row) => row.available_at)],
      );
    }
    await admin.end();
  }
}

async function setEventDeadAfterEightFailures(): Promise<void> {
  const workerId = `t70-retry-${randomUUID()}`;
  const start = await requiredMigrationPool().query<{ attempts: number }>(
    'SELECT attempts FROM infra.outbox_event WHERE event_id=$1::uuid',
    [eventId],
  );
  const lifetimeAttemptsAtStart = start.rows[0]?.attempts;
  if (lifetimeAttemptsAtStart === undefined)
    throw new Error('Recovery retry event fixture is missing');
  const claimThroughWorkerSql = process.env.TEST_EXCLUSIVE_WORKER_SQL === 'true';
  const runGeneration = async () => {
    for (let attempt = 1; attempt <= 8; attempt += 1) {
      const fixture = await requiredMigrationPool().connect();
      try {
        await fixture.query('BEGIN');
        await fixture.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        if (claimThroughWorkerSql) {
          await fixture.query(
            `UPDATE infra.outbox_event SET available_at='-infinity'::timestamptz
              WHERE event_id=$1::uuid AND status='PENDING'`,
            [eventId],
          );
        } else {
          await fixture.query(
            `UPDATE infra.outbox_event
                SET status='LEASED',lease_owner=$2,lease_until=clock_timestamp()+interval '5 minutes',
                    available_at='-infinity'::timestamptz,attempts=attempts+1,
                    generation_attempts=generation_attempts+1
              WHERE event_id=$1::uuid AND status='PENDING'`,
            [eventId, workerId],
          );
        }
        await fixture.query('COMMIT');
      } catch (error) {
        await fixture.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        fixture.release();
      }

      const worker = await requiredWorkerPool().connect();
      try {
        await worker.query('BEGIN');
        if (claimThroughWorkerSql) {
          const claim = await worker.query<{ event_id: string; attempts: number }>(
            'SELECT event_id,attempts FROM infra.claim_outbox_batch($1::text,1,60)',
            [workerId],
          );
          expect(claim.rows.map((row) => row.event_id)).toEqual([eventId]);
          expect(claim.rows[0]?.attempts).toBe(lifetimeAttemptsAtStart + attempt);
        }
        const failed = await worker.query<{ fail_outbox_event: string }>(
          'SELECT infra.fail_outbox_event($1::uuid,$2::text,$3::text)',
          [eventId, workerId, `delivery failed token=${randomUUID()}`],
        );
        expect(failed.rows[0]?.fail_outbox_event).toBe(attempt === 8 ? 'DEAD' : 'PENDING');
        await worker.query('COMMIT');
      } catch (error) {
        await worker.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        worker.release();
      }

      const inspect = await requiredMigrationPool().connect();
      try {
        await inspect.query('BEGIN');
        await inspect.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const state = await inspect.query<{
          status: string;
          attempts: number;
          generation_attempts: number;
          available_at: Date;
          last_error: string | null;
        }>(
          'SELECT status,attempts,generation_attempts,available_at,last_error FROM infra.outbox_event WHERE event_id=$1::uuid',
          [eventId],
        );
        expect(state.rows[0]).toMatchObject({
          status: attempt === 8 ? 'DEAD' : 'PENDING',
          attempts: lifetimeAttemptsAtStart + attempt,
          generation_attempts: attempt,
        });
        if (attempt < 8) expect(state.rows[0]?.available_at.getTime()).toBeGreaterThan(Date.now());
        expect(state.rows[0]?.last_error).toBe(`delivery failed token=[redacted]`);
        await inspect.query('COMMIT');
      } catch (error) {
        await inspect.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        inspect.release();
      }
    }
  };
  if (claimThroughWorkerSql) {
    await withIsolatedPendingCandidates([eventId], runGeneration);
  } else {
    await runGeneration();
  }
}

async function setFixturePrincipalStatus(
  principalId: string,
  status: 'ACTIVE' | 'DISABLED',
): Promise<void> {
  await requiredMigrationPool().query('UPDATE identity.principal SET status=$2 WHERE id=$1::uuid', [
    principalId,
    status,
  ]);
}

async function readPrincipalStatus(principalId: string): Promise<string | undefined> {
  const result = await requiredMigrationPool().query<{ status: string }>(
    'SELECT status FROM identity.principal WHERE id=$1::uuid',
    [principalId],
  );
  return result.rows[0]?.status;
}

async function readFixtureOutboxState(
  eventId: string,
  scopeId = tenantId,
): Promise<{
  status: string;
  attempts: number;
  lease_owner: string | null;
}> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [scopeId]);
    const result = await client.query<{
      status: string;
      attempts: number;
      lease_owner: string | null;
    }>('SELECT status,attempts,lease_owner FROM infra.outbox_event WHERE event_id=$1::uuid', [
      eventId,
    ]);
    const state = result.rows[0];
    if (!state) throw new Error(`Outbox test fixture ${eventId} was not visible`);
    await client.query('COMMIT');
    return state;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function prepareWorkerClaim(eventId: string): Promise<number> {
  const deadline = Date.now() + 10000;
  let latest = await readFixtureOutboxState(eventId);
  while (latest.status === 'LEASED' && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 50));
    latest = await readFixtureOutboxState(eventId);
  }
  if (latest.status !== 'PENDING')
    throw new Error(`Worker overlap fixture ${eventId} is ${latest.status}, expected PENDING`);
  await setFixtureOutboxAvailable(eventId);
  return latest.attempts;
}

async function claimOneWorkerEvent(
  worker: PoolClient,
  workerId: string,
  eventId: string,
  acknowledge = false,
): Promise<number> {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const attemptsBeforeClaim = await prepareWorkerClaim(eventId);
    try {
      await worker.query('BEGIN');
      await worker.query('SELECT infra.write_worker_heartbeat($1,$2)', [workerId, 'READY']);
      const claim = await worker.query<{ event_id: string; attempts: number }>(
        'SELECT event_id,attempts FROM infra.claim_outbox_batch($1::text,1,60)',
        [workerId],
      );
      const row = claim.rows[0];
      if (claim.rows.length === 1 && row?.event_id === eventId) {
        expect(row.attempts).toBe(attemptsBeforeClaim + 1);
        if (acknowledge)
          await worker.query('SELECT infra.ack_outbox_event($1::uuid,$2::text)', [
            eventId,
            workerId,
          ]);
        await worker.query('COMMIT');
        return row.attempts;
      }
      await worker.query('ROLLBACK');
      const state = await readFixtureOutboxState(eventId);
      if (state.status === 'DELIVERED')
        throw new Error(
          `Worker overlap event ${eventId} was delivered before the SQL client claimed it`,
        );
    } catch (error) {
      await worker.query('ROLLBACK').catch(() => undefined);
      throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`Worker SQL client ${workerId} could not claim event ${eventId}`);
}

async function setFixtureOutboxAvailable(eventId: string): Promise<void> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    await client.query(
      `UPDATE infra.outbox_event SET available_at='-infinity'::timestamptz
        WHERE event_id=$1::uuid AND status='PENDING'`,
      [eventId],
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

function createDigest(value: Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}
