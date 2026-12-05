import { createHash, createHmac, randomUUID } from 'node:crypto';
import canonicalize from 'canonicalize';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IdentityService } from '../../src/domains/identity/identity.service.js';
import { DatabaseService } from '../../src/infrastructure/database.service.js';
import { SessionService } from '../../src/infrastructure/session.service.js';

const phase02 = process.env.TEST_PHASE === 'p02';
const migrationPool = process.env.FIM_MIGRATION_DATABASE_URL
  ? new Pool({ connectionString: process.env.FIM_MIGRATION_DATABASE_URL, max: 1 })
  : undefined;
const applicationPool = process.env.FIM_DATABASE_URL
  ? new Pool({ connectionString: process.env.FIM_DATABASE_URL, max: 4 })
  : undefined;
const diagnosticPool =
  process.env.TEST_ISOLATED_DB === 'true' &&
  process.env.POSTGRES_ADMIN_PASSWORD &&
  process.env.TEST_DATABASE_NAME
    ? new Pool({
        connectionString: `postgresql://postgres:${process.env.POSTGRES_ADMIN_PASSWORD}@db:5432/${process.env.TEST_DATABASE_NAME}`,
        max: 4,
      })
    : undefined;
const database = new DatabaseService();
const identity = new IdentityService(database);
const sessions = new SessionService(database, identity);
const api = process.env.TEST_API_URL ?? 'https://localhost:3000';
const origin = new URL(process.env.APP_BASE_URL ?? 'https://localhost:3000').origin;
const tenantId = randomUUID();
const otherTenantId = randomUUID();
const principals = {
  owner: randomUUID(),
  editor: randomUUID(),
  viewer: randomUUID(),
  auditReader: randomUUID(),
  otherOwner: randomUUID(),
};
let sessionsByRole: Record<
  'owner' | 'editor' | 'viewer' | 'auditReader' | 'otherOwner',
  { sessionId: string; csrfToken: string }
>;

function requiredMigrationPool(): Pool {
  if (!migrationPool) throw new Error('P02 isolated migration database is required');
  return migrationPool;
}

function requiredApplicationPool(): Pool {
  if (!applicationPool) throw new Error('P02 isolated application database is required');
  return applicationPool;
}

function requiredDiagnosticPool(): Pool {
  if (!diagnosticPool) throw new Error('P02 isolated PostgreSQL diagnostic session is required');
  return diagnosticPool;
}

async function startDatabaseSplitterRetirement(
  client: import('pg').PoolClient,
  input: {
    tenantId: string;
    principalId: string;
    equipmentId: string;
    version: number;
    requestId: string;
    idempotencyKey: string;
  },
): Promise<{
  pid: number;
  arguments: typeof input;
  result: Promise<import('pg').QueryResult<{ resource: unknown }>>;
}> {
  await client.query('BEGIN');
  await client.query("SELECT set_config('app.tenant_id',$1,true)", [input.tenantId]);
  await client.query("SELECT set_config('app.principal_id',$1,true)", [input.principalId]);
  const pidResult = await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
  await client.query('SET LOCAL ROLE fm_d05_runtime');
  const requestHash = createHash('sha256')
    .update(
      canonicalize({
        equipmentId: input.equipmentId,
        version: input.version,
        operation: 'RETIRE',
      }) ?? '',
    )
    .digest();
  const result = client
    .query(
      `SELECT fiber.retire_splitter_equipment_with_connectivity(
         $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea) AS resource`,
      [
        input.tenantId,
        input.principalId,
        input.requestId,
        input.equipmentId,
        input.version,
        input.idempotencyKey,
        requestHash,
      ],
    )
    .then(async (value) => {
      await client.query('ROLLBACK');
      return value;
    })
    .catch(async (error: unknown) => {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    });
  return { pid: pidResult.rows[0]?.pid ?? -1, arguments: input, result };
}

async function captureDatabaseLockState(pids: number[]) {
  const activity = await requiredDiagnosticPool().query(
    `SELECT pid,usename,application_name,state,wait_event_type,wait_event,
            backend_xid::text,xact_start,query
       FROM pg_catalog.pg_stat_activity WHERE pid=ANY($1::integer[]) ORDER BY pid`,
    [pids],
  );
  const waiting = await requiredDiagnosticPool().query(
    `SELECT pid,locktype,mode,
            CASE WHEN relation IS NULL THEN NULL ELSE relation::regclass::text END AS relation,
            transactionid::text,classid::text,objid::text,objsubid,
            pg_catalog.pg_blocking_pids(pid) AS blocker_pids
       FROM pg_catalog.pg_locks
      WHERE pid=ANY($1::integer[]) AND NOT granted
      ORDER BY pid,locktype,mode,relation,transactionid`,
    [pids],
  );
  const heldRows = await requiredDiagnosticPool().query(
    `SELECT pid,locktype,mode,
            CASE WHEN relation IS NULL THEN NULL ELSE relation::regclass::text END AS relation,
            transactionid::text,classid::text,objid::text,objsubid
       FROM pg_catalog.pg_locks WHERE pid=ANY($1::integer[]) AND granted
        AND locktype IN ('transactionid','tuple','advisory') ORDER BY pid,locktype,mode`,
    [pids],
  );
  const heldRelations = await requiredDiagnosticPool().query(
    `SELECT pid,mode,relation::regclass::text AS relation,count(*)::integer AS lock_count
       FROM pg_catalog.pg_locks WHERE pid=ANY($1::integer[]) AND granted AND locktype='relation'
       GROUP BY pid,mode,relation ORDER BY pid,mode,relation`,
    [pids],
  );
  return {
    activity: activity.rows,
    waiting: waiting.rows,
    heldRows: heldRows.rows,
    heldRelations: heldRelations.rows,
  };
}

async function executeAsP02Owner(
  role: 'fm_d11_append_owner' | 'fm_infra_api_owner' | 'fm_d04_command_owner',
  sql: string,
): Promise<void> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${role}`);
    await client.query(sql);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

function headers(role: keyof typeof sessionsByRole) {
  const session = sessionsByRole[role];
  return {
    cookie: `__Host-fm_session=${session.sessionId}`,
    origin,
    'x-csrf-token': session.csrfToken,
    'content-type': 'application/json',
  };
}

describe.skipIf(!phase02)('P02-M2–M4 tenant fiber plant and connectivity API', () => {
  beforeAll(async () => {
    const pool = requiredMigrationPool();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const [role, principalId] of Object.entries(principals)) {
        await client.query(
          `INSERT INTO identity.principal(id,issuer,subject,display_name)
           VALUES($1::uuid,'https://p02-fiber.invalid',$2,$3)`,
          [principalId, principalId, `P02 ${role}`],
        );
      }
      for (const [id, slug, name] of [
        [tenantId, 'fiber-owner', 'Fiber Tenant'],
        [otherTenantId, 'fiber-other', 'Other Fiber Tenant'],
      ] as const) {
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [id]);
        await client.query(
          `INSERT INTO access.tenant(id,slug,slug_key,display_name)
           VALUES($1::uuid,$2,$2,$3)`,
          [id, `${slug}-${id.slice(0, 8)}`, name],
        );
        await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [
          id,
        ]);
      }
      for (const [principalId, tenant, role] of [
        [principals.owner, tenantId, 'tenant_owner'],
        [principals.editor, tenantId, 'tenant_editor'],
        [principals.viewer, tenantId, 'tenant_viewer'],
        [principals.auditReader, tenantId, 'audit_reader'],
        [principals.otherOwner, otherTenantId, 'tenant_owner'],
      ] as const) {
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
        const membership = await client.query<{ id: string }>(
          'INSERT INTO access.membership(tenant_id,principal_id) VALUES($1::uuid,$2::uuid) RETURNING id',
          [tenant, principalId],
        );
        await client.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1::uuid,$2::uuid,$3,$4::uuid)`,
          [tenant, membership.rows[0]?.id, role, principals.owner],
        );
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
    sessionsByRole = {
      owner: await sessions.create(principals.owner),
      editor: await sessions.create(principals.editor),
      viewer: await sessions.create(principals.viewer),
      auditReader: await sessions.create(principals.auditReader),
      otherOwner: await sessions.create(principals.otherOwner),
    };
  }, 30000);

  afterAll(async () => {
    for (const session of Object.values(sessionsByRole ?? {})) {
      if (session?.sessionId) await sessions.revoke(session.sessionId);
    }
    await database.onModuleDestroy();
    await migrationPool?.end();
    await applicationPool?.end();
    await diagnosticPool?.end();
  }, 30000);

  it('validates inventory, creates topology and mappings, traces, and coordinates D04 port retirement', async () => {
    const ownerHeaders = headers('owner');
    const previewAndConfirmLifecycle = async (
      input: {
        operation: 'REPLACE_STRAND' | 'REPLACE_CABLE' | 'RETIRE_CABLE';
        targetKind: 'strand' | 'cable';
        targetId: string;
        targetVersion: number;
      },
      verifyPartialGate = false,
    ) => {
      const targetPath = `/api/v1/tenants/${tenantId}/fiber/${input.targetKind}s/${input.targetId}`;
      const start = await fetch(`${api}${targetPath}/lifecycle-impact`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${input.targetVersion}"`,
          'idempotency-key': `p02-impact-start-${randomUUID()}`,
        },
        body: JSON.stringify(input.targetKind === 'cable' ? { operation: input.operation } : {}),
      });
      expect(start.status).toBe(201);
      const summary = (await start.json()) as {
        previewId: string;
        claimCount: number;
        pageCount: number;
        impactDigest: string;
      };
      let cursor: string | null = null;
      let pageNumber = 1;
      const claimIds: string[] = [];
      do {
        const pageResponse = await fetch(
          `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/claims${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`,
          { headers: ownerHeaders },
        );
        expect(pageResponse.status).toBe(200);
        const page = (await pageResponse.json()) as {
          pageNumber: number;
          pageCount: number;
          pageDigest: string;
          pageReceipt: string;
          items: Array<{ claimId: string; endpoints: Array<{ endpointId: string }> }>;
          nextCursor?: string | null;
        };
        expect(page).toMatchObject({ pageNumber, pageCount: summary.pageCount });
        claimIds.push(...page.items.map((item) => item.claimId));
        if (verifyPartialGate && pageNumber === 1) {
          const partialConfirm = await fetch(
            `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
            {
              method: 'POST',
              headers: {
                ...ownerHeaders,
                'idempotency-key': `p02-impact-partial-confirm-${randomUUID()}`,
              },
              body: JSON.stringify({ acknowledgeCompleteImpact: true }),
            },
          );
          expect(partialConfirm.status).toBe(412);
        }
        const ack = await fetch(
          `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/pages/${page.pageNumber}/acknowledge`,
          {
            method: 'POST',
            headers: {
              ...ownerHeaders,
              'idempotency-key': `p02-impact-ack-${summary.previewId}-${page.pageNumber}`,
            },
            body: JSON.stringify({ pageDigest: page.pageDigest, pageReceipt: page.pageReceipt }),
          },
        );
        expect(ack.status).toBe(200);
        const ackBody = await ack.json();
        if (verifyPartialGate && pageNumber === 1) {
          const ackReplay = await fetch(
            `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/pages/${page.pageNumber}/acknowledge`,
            {
              method: 'POST',
              headers: {
                ...ownerHeaders,
                'idempotency-key': `p02-impact-ack-${summary.previewId}-${page.pageNumber}`,
              },
              body: JSON.stringify({ pageDigest: page.pageDigest, pageReceipt: page.pageReceipt }),
            },
          );
          expect(ackReplay.status).toBe(200);
          expect(await ackReplay.json()).toEqual(ackBody);
        }
        cursor = page.nextCursor ?? null;
        pageNumber += 1;
      } while (cursor);
      expect(claimIds).toHaveLength(summary.claimCount);
      const confirmKey = `p02-impact-confirm-${randomUUID()}`;
      const confirmation = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
        {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': confirmKey },
          body: JSON.stringify({ acknowledgeCompleteImpact: true }),
        },
      );
      expect(confirmation.status).toBe(200);
      const confirmedBody = (await confirmation.json()) as { impactToken: string };
      const confirmationReplay = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
        {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': confirmKey },
          body: JSON.stringify({ acknowledgeCompleteImpact: true }),
        },
      );
      expect(confirmationReplay.status).toBe(200);
      expect(await confirmationReplay.json()).toEqual(confirmedBody);
      const token = confirmedBody.impactToken;
      expect(token).toContain(summary.previewId);
      return { token, previewId: summary.previewId, claimIds };
    };
    const placeResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-place-${randomUUID()}` },
      body: JSON.stringify({ name: 'D05 Reference Place', kind: 'PREMISES' }),
    });
    expect(placeResponse.status).toBe(201);
    const place = (await placeResponse.json()) as { placeId: string };

    const siteResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/sites`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-site-${randomUUID()}` },
      body: JSON.stringify({
        siteCode: `p02-${randomUUID().slice(0, 8)}`,
        name: 'D05 Site',
        placeId: place.placeId,
      }),
    });
    expect(siteResponse.status).toBe(201);
    const site = (await siteResponse.json()) as { siteId: string };

    const supportResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-support-${randomUUID()}` },
        body: JSON.stringify({
          kind: 'DUCT',
          assetCode: `duct-${randomUUID().slice(0, 8)}`,
          name: 'Fiber Duct',
        }),
      },
    );
    expect(supportResponse.status).toBe(201);
    const support = (await supportResponse.json()) as {
      supportAssetId: string;
      connectivityState: string;
      rowVersion: number;
    };

    const cableBody = {
      cableCode: `FDR-${randomUUID().slice(0, 8)}`,
      name: 'North feeder',
      cableType: 'OUTSIDE_PLANT',
      route: {
        type: 'MultiLineString',
        coordinates: [
          [
            [-122.33, 47.61],
            [-122.32, 47.62],
          ],
        ],
      },
      placeId: place.placeId,
      supportAssetId: support.supportAssetId,
      specifications: { manufacturer: 'Fiber Works', model: 'F-144' },
    };
    const cableKey = `p02-cable-${randomUUID()}`;
    const cableResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': cableKey },
      body: JSON.stringify(cableBody),
    });
    expect(cableResponse.status).toBe(201);
    expect(cableResponse.headers.get('etag')).toBe('"1"');
    const cable = (await cableResponse.json()) as {
      cableId: string;
      rowVersion: number;
      supportAssetRowVersion: number;
    };
    expect(cable).toMatchObject({ rowVersion: 1, supportAssetRowVersion: support.rowVersion + 1 });

    const replay = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': cableKey },
      body: JSON.stringify(cableBody),
    });
    expect(replay.status).toBe(201);
    expect(((await replay.json()) as { cableId: string }).cableId).toBe(cable.cableId);
    const conflict = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': cableKey },
      body: JSON.stringify({ ...cableBody, name: 'Changed body' }),
    });
    expect(conflict.status).toBe(409);

    const inventoryResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/inventory`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-inventory-${randomUUID()}`,
        },
        body: JSON.stringify({
          expectedCableVersion: 1,
          tubes: [
            {
              tubeNumber: 'T01',
              color: 'BLUE',
              strands: [
                { strandNumber: '01', color: 'BLUE', fiberType: 'SINGLE_MODE' },
                { strandNumber: '02', color: 'ORANGE', fiberType: 'SINGLE_MODE' },
              ],
            },
          ],
        }),
      },
    );
    if (inventoryResponse.status !== 200) {
      throw new Error(
        `Inventory creation failed (${inventoryResponse.status}): ${await inventoryResponse.text()}`,
      );
    }
    expect(inventoryResponse.headers.get('etag')).toBe('"2"');
    const inventory = (await inventoryResponse.json()) as {
      cable: { rowVersion: number };
      tubes: Array<{
        tubeId: string;
        strands: Array<{
          strandId: string;
          rowVersion: number;
          ends: Array<{ strandEndId: string; endCode: 'A' | 'B' }>;
        }>;
      }>;
    };
    expect(inventory.cable.rowVersion).toBe(2);
    expect(inventory.tubes[0]?.strands).toHaveLength(2);
    expect(inventory.tubes[0]?.strands.every((strand) => strand.ends.length === 2)).toBe(true);

    const locationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-splitter-location-${randomUUID()}` },
        body: JSON.stringify({
          locationCode: 'splitter-rack',
          name: 'Splitter rack',
          kind: 'RACK',
        }),
      },
    );
    expect(locationResponse.status).toBe(201);
    const splitterLocation = (await locationResponse.json()) as { locationId: string };
    const splitterEquipmentResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-splitter-${randomUUID()}` },
      body: JSON.stringify({ typeKey: 'SPLITTER', displayName: '1:2 test splitter' }),
    });
    expect(splitterEquipmentResponse.status).toBe(201);
    const splitterEquipment = (await splitterEquipmentResponse.json()) as {
      equipmentId: string;
      rowVersion: number;
    };
    const installSplitter = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${splitterEquipment.equipmentId}/installations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${splitterEquipment.rowVersion}"`,
          'idempotency-key': `p02-splitter-install-${randomUUID()}`,
        },
        body: JSON.stringify({ locationId: splitterLocation.locationId }),
      },
    );
    expect(installSplitter.status).toBe(200);
    const installedSplitter = (await installSplitter.json()) as { rowVersion: number };
    const splitterPorts: Array<{ portId: string; rowVersion: number }> = [];
    for (const [index, portKey] of ['splitter-in', 'splitter-out-1', 'splitter-out-2'].entries()) {
      const portResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${splitterEquipment.equipmentId}/ports`,
        {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': `p02-splitter-port-${randomUUID()}` },
          body: JSON.stringify({
            portKey,
            label: `Splitter port ${index + 1}`,
            portType: 'OPTICAL',
            connector: 'SC/APC',
            direction: 'BIDIRECTIONAL',
            fiberMode: 'SINGLE_MODE',
            wavelengthNm: 1550,
            reachM: 10000,
          }),
        },
      );
      expect(portResponse.status).toBe(201);
      const proposedPort = (await portResponse.json()) as { portId: string; rowVersion: number };
      const activePortResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/ports/${proposedPort.portId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${proposedPort.rowVersion}"`,
            'idempotency-key': `p02-splitter-activate-${randomUUID()}`,
          },
          body: JSON.stringify({ status: 'ACTIVE' }),
        },
      );
      expect(activePortResponse.status).toBe(200);
      splitterPorts.push(
        (await activePortResponse.json()) as { portId: string; rowVersion: number },
      );
    }
    const lockRaceEquipmentResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-lock-race-equipment-${randomUUID()}` },
      body: JSON.stringify({ typeKey: 'SPLITTER', displayName: 'Lock race auxiliary splitter' }),
    });
    expect(lockRaceEquipmentResponse.status).toBe(201);
    const lockRaceEquipment = (await lockRaceEquipmentResponse.json()) as {
      equipmentId: string;
      rowVersion: number;
    };
    const lockRaceInstallResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/installations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${lockRaceEquipment.rowVersion}"`,
          'idempotency-key': `p02-lock-race-install-${randomUUID()}`,
        },
        body: JSON.stringify({ locationId: splitterLocation.locationId }),
      },
    );
    expect(lockRaceInstallResponse.status).toBe(200);
    const lockRaceInstalled = (await lockRaceInstallResponse.json()) as { rowVersion: number };
    const lockRaceProposedPortResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/ports`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-lock-race-port-${randomUUID()}` },
        body: JSON.stringify({
          portKey: 'lock-race-patch-port',
          label: 'Lock-race patch port',
          portType: 'OPTICAL',
          connector: 'SC/APC',
          direction: 'BIDIRECTIONAL',
          fiberMode: 'SINGLE_MODE',
          wavelengthNm: 1550,
          reachM: 10000,
        }),
      },
    );
    expect(lockRaceProposedPortResponse.status).toBe(201);
    const lockRaceProposedPort = (await lockRaceProposedPortResponse.json()) as {
      portId: string;
      rowVersion: number;
    };
    const lockRaceActivatePortResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${lockRaceProposedPort.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${lockRaceProposedPort.rowVersion}"`,
          'idempotency-key': `p02-lock-race-activate-port-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(lockRaceActivatePortResponse.status).toBe(200);
    const lockRaceActivePort = (await lockRaceActivatePortResponse.json()) as {
      portId: string;
      rowVersion: number;
    };
    expect(lockRaceActivePort).toMatchObject({ portId: lockRaceProposedPort.portId });
    const lockRaceOutputResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/ports`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-lock-race-output-${randomUUID()}` },
        body: JSON.stringify({
          portKey: 'lock-race-output-port',
          label: 'Lock-race output port',
          portType: 'OPTICAL',
          connector: 'SC/APC',
          direction: 'BIDIRECTIONAL',
          fiberMode: 'SINGLE_MODE',
          wavelengthNm: 1550,
          reachM: 10000,
        }),
      },
    );
    expect(lockRaceOutputResponse.status).toBe(201);
    const lockRaceOutputProposed = (await lockRaceOutputResponse.json()) as {
      portId: string;
      rowVersion: number;
    };
    const lockRaceOutputActiveResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${lockRaceOutputProposed.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${lockRaceOutputProposed.rowVersion}"`,
          'idempotency-key': `p02-lock-race-output-activate-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(lockRaceOutputActiveResponse.status).toBe(200);
    const lockRaceOutputPort = (await lockRaceOutputActiveResponse.json()) as {
      portId: string;
      rowVersion: number;
    };
    const lockRaceSplitterMapResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-lock-race-map-${randomUUID()}` },
        body: JSON.stringify({
          code: `lock-race-${randomUUID().slice(0, 8)}`,
          splitterEquipmentId: lockRaceEquipment.equipmentId,
          splitterEquipmentVersion: lockRaceInstalled.rowVersion,
          inputPort: {
            portId: lockRaceActivePort.portId,
            portVersion: lockRaceActivePort.rowVersion,
          },
          outputs: [
            {
              portId: lockRaceOutputPort.portId,
              portVersion: lockRaceOutputPort.rowVersion,
              position: 1,
            },
          ],
          declaredRatio: '1:1',
          declaredCapacity: 1,
        }),
      },
    );
    expect(lockRaceSplitterMapResponse.status).toBe(201);
    const lockRaceSplitterMap = (await lockRaceSplitterMapResponse.json()) as {
      groupId: string;
    };
    const lockRaceMapVersionClient = await requiredMigrationPool().connect();
    let lockRaceMapRowVersion: number | undefined;
    try {
      await lockRaceMapVersionClient.query('BEGIN');
      await lockRaceMapVersionClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      const mapVersion = await lockRaceMapVersionClient.query<{ row_version: number }>(
        'SELECT row_version FROM fiber.splitter_map_group WHERE tenant_id=$1::uuid AND id=$2::uuid',
        [tenantId, lockRaceSplitterMap.groupId],
      );
      lockRaceMapRowVersion = mapVersion.rows[0]?.row_version;
      await lockRaceMapVersionClient.query('COMMIT');
    } catch (error) {
      await lockRaceMapVersionClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      lockRaceMapVersionClient.release();
    }
    if (!lockRaceMapRowVersion) throw new Error('Created splitter map has no row version');
    expect(lockRaceInstalled.rowVersion).toBeGreaterThan(lockRaceEquipment.rowVersion);
    const splitterMapBody = {
      code: `splitter-${randomUUID().slice(0, 8)}`,
      splitterEquipmentId: splitterEquipment.equipmentId,
      splitterEquipmentVersion: installedSplitter.rowVersion,
      inputPort: {
        portId: splitterPorts[0]?.portId,
        portVersion: splitterPorts[0]?.rowVersion,
      },
      outputs: [
        {
          portId: splitterPorts[1]?.portId,
          portVersion: splitterPorts[1]?.rowVersion,
          position: 1,
        },
        {
          portId: splitterPorts[2]?.portId,
          portVersion: splitterPorts[2]?.rowVersion,
          position: 2,
        },
      ],
      declaredRatio: '1:2',
      declaredCapacity: 2,
    };
    expect(
      new Set([
        splitterMapBody.inputPort.portId,
        ...splitterMapBody.outputs.map((output) => output.portId),
      ]).size,
    ).toBe(3);
    const splitterMapKey = `p02-splitter-map-${randomUUID()}`;
    const splitterMapResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': splitterMapKey },
        body: JSON.stringify(splitterMapBody),
      },
    );
    if (splitterMapResponse.status !== 201) {
      throw new Error(
        `Splitter mapping failed (${splitterMapResponse.status}): ${await splitterMapResponse.text()}`,
      );
    }
    const splitterMap = (await splitterMapResponse.json()) as {
      groupId: string;
      versionId: string;
      outputPortIds: string[];
    };
    expect(splitterMap.outputPortIds).toHaveLength(2);
    const splitterTraceQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: splitterPorts[0]?.portId ?? '',
      direction: 'FORWARD',
      destinationKind: 'D04_PORT',
      destinationId: splitterPorts[1]?.portId ?? '',
    });
    const splitterTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${splitterTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(splitterTraceResponse.status).toBe(200);
    const splitterTrace = (await splitterTraceResponse.json()) as {
      status: string;
      segments: Array<{ edgeKind: string; branchPosition: number | null }>;
    };
    expect(splitterTrace.status).toBe('COMPLETE');
    expect(splitterTrace.segments).toContainEqual(
      expect.objectContaining({ edgeKind: 'SPLITTER', branchPosition: 1 }),
    );
    const currentSplitterPorts = await Promise.all(
      splitterPorts.map(async (port) => {
        const response = await fetch(`${api}/api/v1/tenants/${tenantId}/ports/${port.portId}`, {
          headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` },
        });
        expect(response.status).toBe(200);
        return {
          portId: port.portId,
          rowVersion: ((await response.json()) as { rowVersion: number }).rowVersion,
        };
      }),
    );
    const historicalPortSnapshotClient = await requiredMigrationPool().connect();
    let portSnapshotBefore:
      | {
          valid_from: string;
          mapping_valid_from: string;
          assignment_valid_from: string;
          label: string;
        }
      | undefined;
    try {
      await historicalPortSnapshotClient.query('BEGIN');
      await historicalPortSnapshotClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      const snapshotResult = await historicalPortSnapshotClient.query<{
        valid_from: string;
        mapping_valid_from: string;
        assignment_valid_from: string;
        label: string;
      }>(
        `SELECT s.valid_from,v.valid_from AS mapping_valid_from,
                (SELECT max(a.valid_from) FROM fiber.splitter_port_assignment a
                  WHERE a.tenant_id=v.tenant_id AND a.version_id=v.id) AS assignment_valid_from,
                s.snapshot_payload->'port'->>'label' AS label
           FROM fiber.d04_reference_snapshot s
           CROSS JOIN fiber.splitter_map_version v
          WHERE s.tenant_id=$1::uuid AND s.physical_port_id=$2::uuid AND s.valid_to IS NULL
            AND v.tenant_id=$1::uuid AND v.id=$3::uuid`,
        [tenantId, splitterPorts[2]?.portId, splitterMap.versionId],
      );
      portSnapshotBefore = snapshotResult.rows[0];
      await historicalPortSnapshotClient.query('COMMIT');
    } catch (error) {
      await historicalPortSnapshotClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      historicalPortSnapshotClient.release();
    }
    const labelPortId = splitterPorts[2]?.portId;
    const oldOutputLabel = portSnapshotBefore?.label;
    const oldOutputVersion = currentSplitterPorts[2]?.rowVersion;
    if (!labelPortId || !oldOutputLabel || !portSnapshotBefore || !oldOutputVersion) {
      throw new Error('Splitter output D04 snapshot fixture is incomplete');
    }
    const snapshotFailureClient = await requiredMigrationPool().connect();
    try {
      await snapshotFailureClient.query('BEGIN');
      await snapshotFailureClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await snapshotFailureClient.query(
        `UPDATE fiber.d04_reference_snapshot SET snapshot_hash=extensions.digest(
           convert_to('injected pre-transition snapshot failure','UTF8'),'sha256')
         WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid AND valid_to IS NULL`,
        [tenantId, labelPortId],
      );
      await snapshotFailureClient.query('COMMIT');
    } catch (error) {
      await snapshotFailureClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      snapshotFailureClient.release();
    }
    const readCoordinatedUpdateState = async () => {
      const client = await requiredMigrationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const result = await client.query(
          `SELECT
             (SELECT to_jsonb(p) FROM physical.physical_port p
               WHERE p.tenant_id=$1::uuid AND p.id=$2::uuid) AS port,
             (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.valid_from,s.id),'[]'::jsonb)
                FROM fiber.d04_reference_snapshot s
               WHERE s.tenant_id=$1::uuid AND s.physical_port_id=$2::uuid) AS snapshots,
             (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.operation_id),'[]'::jsonb)
                FROM physical.connectivity_clearance c
               WHERE c.tenant_id=$1::uuid AND c.port_id=$2::uuid) AS clearances,
             (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.id),'[]'::jsonb)
                FROM fiber.connection_claim c
               WHERE c.tenant_id=$1::uuid AND c.id IN (
                 SELECT ce.claim_id FROM fiber.connection_claim_endpoint ce
                 JOIN fiber.connection_endpoint e ON e.tenant_id=ce.tenant_id AND e.id=ce.endpoint_id
                 JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=e.tenant_id AND pr.endpoint_id=e.id
                 WHERE pr.physical_port_id=$2::uuid)) AS claims,
             (SELECT COALESCE(jsonb_agg(to_jsonb(ce) ORDER BY ce.claim_id,ce.role),'[]'::jsonb)
                FROM fiber.connection_claim_endpoint ce
                JOIN fiber.connection_endpoint e ON e.tenant_id=ce.tenant_id AND e.id=ce.endpoint_id
                JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=e.tenant_id AND pr.endpoint_id=e.id
               WHERE ce.tenant_id=$1::uuid AND pr.physical_port_id=$2::uuid) AS occupancy,
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
             (SELECT COALESCE(jsonb_agg(to_jsonb(o) ORDER BY o.event_id),'[]'::jsonb)
                FROM infra.outbox_event o WHERE o.scope_kind='TENANT' AND o.scope_id=$1::uuid) AS outbox,
             (SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.route,i.idempotency_key),'[]'::jsonb)
                FROM infra.idempotency_record i WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid) AS idempotency,
             (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.shard_id),'[]'::jsonb)
                FROM fiber.topology_revision_shard r WHERE r.tenant_id=$1::uuid) AS revisions`,
          [tenantId, labelPortId],
        );
        await client.query('COMMIT');
        return result.rows[0];
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    };
    const stateBeforeSnapshotFailure = await readCoordinatedUpdateState();
    const snapshotFailureKey = `p02-port-attribute-snapshot-failure-${randomUUID()}`;
    const snapshotFailureResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/ports/${labelPortId}/attributes`,
      {
        method: 'PATCH',
        headers: {
          ...ownerHeaders,
          'if-match': `"${oldOutputVersion}"`,
          'idempotency-key': snapshotFailureKey,
        },
        body: JSON.stringify({ label: 'Updated splitter output label' }),
      },
    );
    expect(snapshotFailureResponse.status).toBe(409);
    expect(await readCoordinatedUpdateState()).toEqual(stateBeforeSnapshotFailure);
    const restoreSnapshotClient = await requiredMigrationPool().connect();
    try {
      await restoreSnapshotClient.query('BEGIN');
      await restoreSnapshotClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await restoreSnapshotClient.query(
        `UPDATE fiber.d04_reference_snapshot SET snapshot_hash=extensions.digest(
           convert_to(snapshot_payload::text,'UTF8'),'sha256')
         WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid AND valid_to IS NULL`,
        [tenantId, labelPortId],
      );
      await restoreSnapshotClient.query('COMMIT');
    } catch (error) {
      await restoreSnapshotClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      restoreSnapshotClient.release();
    }
    const portAttributeUpdate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/ports/${labelPortId}/attributes`,
      {
        method: 'PATCH',
        headers: {
          ...ownerHeaders,
          'if-match': `"${oldOutputVersion}"`,
          'idempotency-key': snapshotFailureKey,
        },
        body: JSON.stringify({ label: 'Updated splitter output label' }),
      },
    );
    if (portAttributeUpdate.status !== 200) {
      throw new Error(
        `Coordinated D04 attribute update failed (${portAttributeUpdate.status}): ${await portAttributeUpdate.text()}`,
      );
    }
    const updatedOutputPort = (await portAttributeUpdate.json()) as {
      label: string;
      rowVersion: number;
    };
    expect(updatedOutputPort).toMatchObject({
      label: 'Updated splitter output label',
      rowVersion: oldOutputVersion + 1,
    });
    currentSplitterPorts[2] = { portId: labelPortId, rowVersion: updatedOutputPort.rowVersion };
    const stateBeforeD04Failure = await readCoordinatedUpdateState();
    // This D04-owned SECURITY DEFINER function originally retained PostgreSQL's
    // default PUBLIC EXECUTE grant, so revoking only the D05 grant did not block
    // the call. Migration 027 now explicitly revokes PUBLIC/runtime access; use
    // a disposable-database CHECK constraint to inject at the real D04 row write.
    const d04FailureConstraint = `it_d04_fail_${randomUUID().replaceAll('-', '')}`;
    const d04FailureSetup = await requiredMigrationPool().connect();
    try {
      await d04FailureSetup.query(
        `ALTER TABLE physical.physical_port ADD CONSTRAINT ${d04FailureConstraint} ` +
          `CHECK (label <> 'Injected D04 transition failure') NOT VALID`,
      );
      const injectedConstraint = await d04FailureSetup.query<{
        definition: string;
        validated: boolean;
      }>(
        `SELECT pg_catalog.pg_get_constraintdef(oid) AS definition,convalidated AS validated
           FROM pg_catalog.pg_constraint
          WHERE conrelid='physical.physical_port'::regclass AND conname=$1`,
        [d04FailureConstraint],
      );
      expect(injectedConstraint.rows[0]).toMatchObject({ validated: false });
      expect(injectedConstraint.rows[0]?.definition).toContain('Injected D04 transition failure');
    } finally {
      d04FailureSetup.release();
    }
    try {
      const d04FailureResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/ports/${labelPortId}/attributes`,
        {
          method: 'PATCH',
          headers: {
            ...ownerHeaders,
            'if-match': `"${updatedOutputPort.rowVersion}"`,
            'idempotency-key': `p02-d04-transition-failure-${randomUUID()}`,
          },
          body: JSON.stringify({ label: 'Injected D04 transition failure' }),
        },
      );
      expect(d04FailureResponse.status).toBe(409);
      expect(d04FailureResponse.headers.get('content-type')).toContain('application/json');
      expect(await d04FailureResponse.json()).toMatchObject({ code: 'HTTP_409' });
      expect(await readCoordinatedUpdateState()).toEqual(stateBeforeD04Failure);
    } finally {
      const cleanup = await requiredMigrationPool().connect();
      try {
        await cleanup.query(
          `ALTER TABLE physical.physical_port DROP CONSTRAINT IF EXISTS ${d04FailureConstraint}`,
        );
      } finally {
        cleanup.release();
      }
    }
    const historicalIntervalClient = await requiredMigrationPool().connect();
    let historicalInterval:
      | { has_intersection: boolean; as_of_timestamp: string | null }
      | undefined;
    try {
      await historicalIntervalClient.query('BEGIN');
      await historicalIntervalClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      const intervalResult = await historicalIntervalClient.query<{
        has_intersection: boolean;
        as_of_timestamp: string | null;
      }>(
        `WITH required_intervals AS (
           SELECT s.valid_from AS interval_start,s.valid_to AS interval_end
             FROM fiber.d04_reference_snapshot s
            WHERE s.tenant_id=$1::uuid AND
              ((s.physical_port_id=$2::uuid AND s.valid_to IS NULL) OR
               (s.physical_port_id=$3::uuid AND
                s.snapshot_payload->'port'->>'label'=$4::text))
           UNION ALL
           SELECT v.valid_from,v.valid_to
             FROM fiber.splitter_map_version v
            WHERE v.tenant_id=$1::uuid AND v.id=$5::uuid
           UNION ALL
           SELECT a.valid_from,a.valid_to
             FROM fiber.splitter_port_assignment a
            WHERE a.tenant_id=$1::uuid AND a.version_id=$5::uuid
              AND a.physical_port_id IN ($2::uuid,$3::uuid)
         )
         , bounds AS (
           SELECT max(interval_start) AS interval_start,
                  min(COALESCE(interval_end,'infinity'::timestamptz)) AS interval_end
             FROM required_intervals
         )
         SELECT interval_start<interval_end AS has_intersection,
                CASE WHEN interval_start<interval_end AND isfinite(interval_end) THEN
                  to_char((interval_start+(interval_end-interval_start)/2) AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.US')||'+00:00'
                END AS as_of_timestamp
           FROM bounds`,
        [tenantId, splitterPorts[0]?.portId, labelPortId, oldOutputLabel, splitterMap.versionId],
      );
      historicalInterval = intervalResult.rows[0];
      await historicalIntervalClient.query('COMMIT');
    } catch (error) {
      await historicalIntervalClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      historicalIntervalClient.release();
    }
    expect(historicalInterval?.has_intersection).toBe(true);
    if (!historicalInterval?.as_of_timestamp) {
      throw new Error('Historical trace fixture has no finite common D04/D05 validity interval');
    }
    // Preserve PostgreSQL microseconds: JavaScript Date would round short intervals to 1 ms.
    const snapshotBoundary = historicalInterval.as_of_timestamp;
    const historicPortTraceQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: splitterPorts[0]?.portId ?? '',
      direction: 'FORWARD',
      destinationKind: 'D04_PORT',
      destinationId: labelPortId,
      asOf: snapshotBoundary,
    });
    const historicPortTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${historicPortTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(historicPortTraceResponse.status).toBe(200);
    const historicPortTrace = (await historicPortTraceResponse.json()) as {
      status: string;
      asOf: string;
      findings: string[];
      segments: Array<{ toD04Snapshot?: { payload: { port: { label: string } } } }>;
    };
    expect(historicPortTrace.segments, JSON.stringify(historicPortTrace)).toContainEqual(
      expect.objectContaining({
        toD04Snapshot: expect.objectContaining({
          payload: expect.objectContaining({
            port: expect.objectContaining({ label: oldOutputLabel }),
          }),
        }),
      }),
    );
    const unavailableSnapshotClient = await requiredMigrationPool().connect();
    let unavailableSnapshotAsOf: string | undefined;
    try {
      await unavailableSnapshotClient.query('BEGIN');
      await unavailableSnapshotClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      const unavailableSnapshotResult = await unavailableSnapshotClient.query<{
        as_of_timestamp: string;
      }>(
        `SELECT to_char((min(valid_from)-interval '1 microsecond') AT TIME ZONE 'UTC',
                  'YYYY-MM-DD"T"HH24:MI:SS.US')||'+00:00' AS as_of_timestamp
           FROM fiber.d04_reference_snapshot
          WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid`,
        [tenantId, splitterPorts[0]?.portId],
      );
      unavailableSnapshotAsOf = unavailableSnapshotResult.rows[0]?.as_of_timestamp;
      await unavailableSnapshotClient.query('COMMIT');
    } catch (error) {
      await unavailableSnapshotClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      unavailableSnapshotClient.release();
    }
    if (!unavailableSnapshotAsOf) throw new Error('Missing-snapshot fixture has no D04 history');
    const unavailableSnapshotQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: splitterPorts[0]?.portId ?? '',
      direction: 'FORWARD',
      asOf: unavailableSnapshotAsOf,
    });
    const unavailableSnapshotTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${unavailableSnapshotQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(unavailableSnapshotTraceResponse.status).toBe(200);
    expect(await unavailableSnapshotTraceResponse.json()).toMatchObject({
      status: 'INCOMPLETE',
      findings: ['HISTORICAL_D04_SNAPSHOT_UNAVAILABLE'],
    });
    const currentPortTraceQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: splitterPorts[0]?.portId ?? '',
      direction: 'FORWARD',
      destinationKind: 'D04_PORT',
      destinationId: labelPortId,
    });
    const currentPortTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${currentPortTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(currentPortTraceResponse.status).toBe(200);
    const currentPortTrace = (await currentPortTraceResponse.json()) as {
      segments: Array<{ toD04Snapshot?: { payload: { port: { label: string } } } }>;
    };
    expect(currentPortTrace.segments).toContainEqual(
      expect.objectContaining({
        toD04Snapshot: expect.objectContaining({
          payload: expect.objectContaining({
            port: expect.objectContaining({ label: 'Updated splitter output label' }),
          }),
        }),
      }),
    );
    const nextMappingResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-splitter-map-version-${randomUUID()}`,
        },
        body: JSON.stringify({
          inputPort: {
            portId: currentSplitterPorts[0]?.portId,
            portVersion: currentSplitterPorts[0]?.rowVersion,
          },
          outputs: [
            {
              portId: currentSplitterPorts[1]?.portId,
              portVersion: currentSplitterPorts[1]?.rowVersion,
              position: 1,
            },
            {
              portId: currentSplitterPorts[2]?.portId,
              portVersion: currentSplitterPorts[2]?.rowVersion,
              position: 2,
            },
          ],
          declaredRatio: '1:2',
          declaredCapacity: 2,
        }),
      },
    );
    if (nextMappingResponse.status !== 200) {
      throw new Error(
        `Splitter version update failed (${nextMappingResponse.status}): ${await nextMappingResponse.text()}`,
      );
    }
    let activeSplitterVersion = (await nextMappingResponse.json()) as {
      versionId: string;
      version: number;
      rowVersion: number;
    };
    expect(activeSplitterVersion).toMatchObject({ version: 2, rowVersion: 2 });
    const t23MappingKey = `p02-t23-mapping-outbox-${randomUUID()}`;
    const t23MappingBody = {
      inputPort: {
        portId: currentSplitterPorts[0]?.portId,
        portVersion: currentSplitterPorts[0]?.rowVersion,
      },
      outputs: [
        {
          portId: currentSplitterPorts[1]?.portId,
          portVersion: currentSplitterPorts[1]?.rowVersion,
          position: 1,
        },
        {
          portId: currentSplitterPorts[2]?.portId,
          portVersion: currentSplitterPorts[2]?.rowVersion,
          position: 2,
        },
      ],
      declaredRatio: '1:2',
      declaredCapacity: 2,
    };
    const readT23MappingState = async (idempotencyKeys: string[]) =>
      (
        await requiredDiagnosticPool().query(
          `SELECT
             (SELECT to_jsonb(g) FROM fiber.splitter_map_group g
               WHERE g.tenant_id=$1::uuid AND g.id=$2::uuid) AS map_group,
             (SELECT to_jsonb(v) FROM fiber.splitter_map_version v
               JOIN fiber.splitter_map_group g ON g.tenant_id=v.tenant_id
                 AND g.current_version_id=v.id
              WHERE g.tenant_id=$1::uuid AND g.id=$2::uuid) AS current_version,
             (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.assignment_role,a.output_position),'[]'::jsonb)
                FROM fiber.splitter_port_assignment a
               WHERE a.tenant_id=$1::uuid AND a.group_id=$2::uuid AND a.valid_to IS NULL) AS assignments,
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
             (SELECT count(*)::integer FROM infra.idempotency_record
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid
                 AND idempotency_key=ANY($3::text[])) AS idempotency_count`,
          [tenantId, splitterMap.groupId, idempotencyKeys],
        )
      ).rows[0];
    const t23MappingAuditKey = `p02-t23-mapping-audit-${randomUUID()}`;
    const t23MappingAuditBefore = await readT23MappingState([t23MappingAuditKey]);
    await executeAsP02Owner(
      'fm_d11_append_owner',
      'REVOKE EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) FROM fm_d05_command_owner',
    );
    try {
      const failedAuditMapping = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${activeSplitterVersion.rowVersion}"`,
            'idempotency-key': t23MappingAuditKey,
          },
          body: JSON.stringify(t23MappingBody),
        },
      );
      expect(failedAuditMapping.status).toBe(404);
      expect(await readT23MappingState([t23MappingAuditKey])).toEqual(t23MappingAuditBefore);
    } finally {
      await executeAsP02Owner(
        'fm_d11_append_owner',
        'GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) TO fm_d05_command_owner',
      );
    }
    const retryAuditMapping = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${activeSplitterVersion.rowVersion}"`,
          'idempotency-key': t23MappingAuditKey,
        },
        body: JSON.stringify(t23MappingBody),
      },
    );
    expect(retryAuditMapping.status).toBe(200);
    activeSplitterVersion = (await retryAuditMapping.json()) as {
      versionId: string;
      version: number;
      rowVersion: number;
    };
    expect(activeSplitterVersion).toMatchObject({ version: 3, rowVersion: 3 });
    await executeAsP02Owner(
      'fm_infra_api_owner',
      'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
    );
    let t23MappingFailure: Response | undefined;
    const t23MappingBefore = await readT23MappingState([t23MappingKey]);
    try {
      t23MappingFailure = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${activeSplitterVersion.rowVersion}"`,
            'idempotency-key': t23MappingKey,
          },
          body: JSON.stringify(t23MappingBody),
        },
      );
      expect(t23MappingFailure.status).toBe(404);
      expect(await readT23MappingState([t23MappingKey])).toEqual(t23MappingBefore);
    } finally {
      await executeAsP02Owner(
        'fm_infra_api_owner',
        'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
      );
    }
    const t23MappingRetry = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${activeSplitterVersion.rowVersion}"`,
          'idempotency-key': t23MappingKey,
        },
        body: JSON.stringify(t23MappingBody),
      },
    );
    expect(t23MappingRetry.status).toBe(200);
    activeSplitterVersion = (await t23MappingRetry.json()) as {
      versionId: string;
      version: number;
      rowVersion: number;
    };
    expect(activeSplitterVersion).toMatchObject({ version: 4, rowVersion: 4 });
    console.info(
      '[P02 T23 splitter mapping outbox rollback/retry]',
      JSON.stringify({
        failedStatus: t23MappingFailure?.status,
        retryStatus: t23MappingRetry.status,
        auditFailureSameKeyRetry: retryAuditMapping.status,
      }),
    );

    const t24MapKeys = [
      `p02-t24-map-race-a-${randomUUID()}`,
      `p02-t24-map-race-b-${randomUUID()}`,
    ] as const;
    const t24MapBefore = await readT23MappingState([...t24MapKeys]);
    const t24MapResponses = await Promise.all(
      t24MapKeys.map((idempotencyKey) =>
        fetch(
          `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
          {
            method: 'POST',
            headers: {
              ...ownerHeaders,
              'if-match': `"${activeSplitterVersion.rowVersion}"`,
              'idempotency-key': idempotencyKey,
            },
            body: JSON.stringify(t23MappingBody),
          },
        ),
      ),
    );
    const t24MapStatuses = t24MapResponses.map((response) => response.status).sort();
    expect(t24MapStatuses).toEqual([200, 412]);
    const t24MapWinner = t24MapResponses.find((response) => response.status === 200);
    if (!t24MapWinner) throw new Error('T24 same-ETag map race did not produce a committed winner');
    activeSplitterVersion = (await t24MapWinner.json()) as {
      versionId: string;
      version: number;
      rowVersion: number;
    };
    const t24MapAfter = await readT23MappingState([...t24MapKeys]);
    expect(t24MapAfter?.idempotency_count).toBe(1);
    expect(t24MapAfter?.audit_count).toBeGreaterThan(t24MapBefore?.audit_count ?? 0);
    expect(t24MapAfter?.outbox_count).toBeGreaterThan(t24MapBefore?.outbox_count ?? 0);
    console.info(
      '[P02 T24 same-ETag splitter mapping race]',
      JSON.stringify({ statuses: t24MapStatuses, idempotencyRows: t24MapAfter?.idempotency_count }),
    );

    // P02-T49: let a D05-coordinated D04 port transition reach its owner
    // function while a splitter-map publication targets the same equipment.
    // The map publisher waits behind the L1 group lock and then rejects its
    // stale D04 port version after the owner transition commits.
    const t49PortId = currentSplitterPorts[2]?.portId;
    const t49PortVersion = currentSplitterPorts[2]?.rowVersion;
    if (!t49PortId || !t49PortVersion) throw new Error('T49 mapped D04 port fixture is missing');
    const t49AttributeKey = `p02-t49-attribute-${randomUUID()}`;
    const t49MapKey = `p02-t49-mapping-${randomUUID()}`;
    const t49StateBefore = await readT23MappingState([t49AttributeKey, t49MapKey]);
    const t49Gate = await requiredDiagnosticPool().connect();
    await t49Gate.query('BEGIN');
    await t49Gate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    const t49HeldEquipment = await t49Gate.query<{ id: string }>(
      'SELECT id FROM physical.equipment WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE',
      [tenantId, splitterEquipment.equipmentId],
    );
    expect(t49HeldEquipment.rows).toHaveLength(1);
    const t49Attribute = fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/ports/${t49PortId}/attributes`,
      {
        method: 'PATCH',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t49PortVersion}"`,
          'idempotency-key': t49AttributeKey,
        },
        body: JSON.stringify({ label: 'T49 D04 owner lock race' }),
      },
    );
    let t49AttributeBlocked = false;
    for (let attempt = 0; attempt < 250; attempt += 1) {
      const waiter = await requiredDiagnosticPool().query<{ pid: number }>(
        `SELECT pid FROM pg_catalog.pg_stat_activity
          WHERE datname=current_database() AND wait_event_type='Lock'
            AND query LIKE '%fiber.update_port_attributes_with_connectivity%'`,
      );
      if (waiter.rows.length > 0) {
        t49AttributeBlocked = true;
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(t49AttributeBlocked).toBe(true);
    const t49Mapping = fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${splitterMap.groupId}/versions`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${activeSplitterVersion.rowVersion}"`,
          'idempotency-key': t49MapKey,
        },
        body: JSON.stringify(t23MappingBody),
      },
    );
    let t49MapBlocked = false;
    for (let attempt = 0; attempt < 250; attempt += 1) {
      const waiters = await requiredDiagnosticPool().query<{ pid: number; query: string }>(
        `SELECT pid,query FROM pg_catalog.pg_stat_activity
          WHERE datname=current_database() AND wait_event_type='Lock'
            AND query LIKE '%fiber.replace_splitter_map_version%'`,
      );
      if (waiters.rows.length > 0) {
        t49MapBlocked = true;
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    await t49Gate.query('COMMIT');
    t49Gate.release();
    const [t49AttributeResponse, t49MappingResponse] = await Promise.all([
      t49Attribute,
      t49Mapping,
    ]);
    expect(t49AttributeResponse.status).toBe(200);
    expect(t49MapBlocked).toBe(true);
    expect([404, 412]).toContain(t49MappingResponse.status);
    const t49UpdatedPort = (await t49AttributeResponse.json()) as { rowVersion: number };
    currentSplitterPorts[2] = { portId: t49PortId, rowVersion: t49UpdatedPort.rowVersion };
    const t49StateAfter = await readT23MappingState([t49AttributeKey, t49MapKey]);
    expect(t49StateAfter?.idempotency_count).toBe(1);
    expect(t49StateAfter?.current_version).toEqual(t49StateBefore?.current_version);
    expect(t49StateAfter?.assignments).toEqual(t49StateBefore?.assignments);
    expect(t49StateAfter?.audit_count).toBeGreaterThan(t49StateBefore?.audit_count ?? 0);
    expect(t49StateAfter?.outbox_count).toBeGreaterThan(t49StateBefore?.outbox_count ?? 0);
    console.info(
      '[P02 T49 D04 owner transition versus mapping publication]',
      JSON.stringify({
        attributeStatus: t49AttributeResponse.status,
        mappingStatus: t49MappingResponse.status,
        attributeWaitedOnD04: t49AttributeBlocked,
        mappingWaitedOnAggregate: t49MapBlocked,
        idempotencyRows: t49StateAfter?.idempotency_count,
      }),
    );
    const splitterObservationQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: splitterPorts[0]?.portId ?? '',
      direction: 'FORWARD',
    });
    const splitterObservationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${splitterObservationQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(splitterObservationResponse.status).toBe(200);
    const splitterObservation = (await splitterObservationResponse.json()) as {
      status: string;
      scopeComplete: boolean;
      topologyToken?: string;
      segments: Array<{ fromEndpointId: string }>;
      observedEndpointIds: string[];
      revisionVector: Array<{ shardId: number; revision: number }>;
    };
    expect(splitterObservation).toMatchObject({ status: 'COMPLETE', scopeComplete: true });
    expect(splitterObservation.topologyToken).toBeTruthy();
    const encodedObservation = splitterObservation.topologyToken?.split('.')[0];
    if (!encodedObservation) throw new Error('Topology token omitted its signed payload');
    const observationPayload = JSON.parse(
      Buffer.from(encodedObservation, 'base64url').toString('utf8'),
    ) as { traceId: string; tenantId: string; digest: string; formatVersion: number };
    expect(observationPayload).toMatchObject({ tenantId, formatVersion: 1 });
    expect(observationPayload.digest).toMatch(/^[0-9a-f]{64}$/);
    const observationClient = await requiredMigrationPool().connect();
    try {
      await observationClient.query('BEGIN');
      await observationClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const storedObservation = await observationClient.query<{
        endpoint_count: number;
        shard_count: number;
        complete: boolean;
      }>(
        `SELECT o.complete,
                (SELECT count(*)::integer FROM fiber.trace_observation_endpoint e
                  WHERE e.tenant_id=o.tenant_id AND e.trace_id=o.trace_id) AS endpoint_count,
                (SELECT count(*)::integer FROM fiber.trace_observation_shard s
                  WHERE s.tenant_id=o.tenant_id AND s.trace_id=o.trace_id) AS shard_count
           FROM fiber.trace_observation o
          WHERE o.tenant_id=$1::uuid AND o.trace_id=$2::uuid AND
                encode(o.scope_digest,'hex')=$3`,
        [tenantId, observationPayload.traceId, observationPayload.digest],
      );
      await observationClient.query('COMMIT');
      expect(storedObservation.rows[0]).toMatchObject({ complete: true });
      expect(storedObservation.rows[0]?.endpoint_count).toBeGreaterThan(0);
      expect(storedObservation.rows[0]?.shard_count).toBeGreaterThan(0);
    } catch (error) {
      await observationClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      observationClient.release();
    }
    const observedSplitterEndpoint = splitterObservation.segments[0]?.fromEndpointId;
    const unobservedEnd = inventory.tubes[0]?.strands[1]?.ends[1];
    const unobservedStrand = inventory.tubes[0]?.strands[1];
    if (!observedSplitterEndpoint || !unobservedEnd || !unobservedStrand) {
      throw new Error('Complete splitter observation or unobserved strand fixture is incomplete');
    }
    expect(splitterObservation.observedEndpointIds).toContain(observedSplitterEndpoint);
    const tokenParts = splitterObservation.topologyToken?.split('.');
    if (!tokenParts?.[0] || !tokenParts[1]) throw new Error('Topology token signature is missing');
    const signatureHead = tokenParts[1][0] === 'A' ? 'B' : 'A';
    const tamperedToken = `${tokenParts[0]}.${signatureHead}${tokenParts[1].slice(1)}`;
    const tamperedTokenResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-topology-token-tamper-${randomUUID()}`,
          'if-topology-match': tamperedToken,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: {
            kind: 'STRAND_END',
            id: inventory.tubes[0]?.strands[1]?.ends[1]?.strandEndId,
          },
          endpointB: {
            kind: 'D04_PORT',
            id: splitterPorts[0]?.portId,
            version: currentSplitterPorts[0]?.rowVersion,
          },
          traceAnchorEndpointIds: [observedSplitterEndpoint],
          metadata: {},
        }),
      },
    );
    expect(tamperedTokenResponse.status).toBe(404);
    const signingKey = process.env.SESSION_HMAC_KEY;
    if (!signingKey) throw new Error('Isolated session HMAC key is required for token tests');
    const expiredPayload = Buffer.from(
      JSON.stringify({
        tenantId,
        traceId: observationPayload.traceId,
        formatVersion: 1,
        expiresAt: new Date(Date.now() - 1000).toISOString(),
        digest: observationPayload.digest,
      }),
    ).toString('base64url');
    const expiredSignature = createHmac('sha256', Buffer.from(signingKey, 'hex'))
      .update(`fiber-topology\0${expiredPayload}`)
      .digest('base64url');
    const expiredTokenResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-topology-token-expired-${randomUUID()}`,
          'if-topology-match': `${expiredPayload}.${expiredSignature}`,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: {
            kind: 'STRAND_END',
            id: unobservedEnd.strandEndId,
            version: unobservedStrand.rowVersion,
          },
          endpointB: {
            kind: 'D04_PORT',
            id: splitterPorts[0]?.portId,
            version: currentSplitterPorts[0]?.rowVersion,
          },
          traceAnchorEndpointIds: [observedSplitterEndpoint],
          metadata: {},
        }),
      },
    );
    expect(expiredTokenResponse.status).toBe(404);
    const foreignTenantTokenResponse = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...headers('otherOwner'),
          'idempotency-key': `p02-topology-token-tenant-${randomUUID()}`,
          'if-topology-match': splitterObservation.topologyToken ?? '',
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: {
            kind: 'STRAND_END',
            id: unobservedEnd.strandEndId,
            version: unobservedStrand.rowVersion,
          },
          endpointB: {
            kind: 'D04_PORT',
            id: splitterPorts[0]?.portId,
            version: currentSplitterPorts[0]?.rowVersion,
          },
          traceAnchorEndpointIds: [observedSplitterEndpoint],
          metadata: {},
        }),
      },
    );
    expect(foreignTenantTokenResponse.status).toBe(404);
    const wrongScopeResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-topology-token-scope-${randomUUID()}`,
        'if-topology-match': splitterObservation.topologyToken ?? '',
      },
      body: JSON.stringify({
        claimKind: 'TERMINATION',
        endpointA: {
          kind: 'STRAND_END',
          id: unobservedEnd.strandEndId,
          version: unobservedStrand.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: splitterPorts[0]?.portId,
          version: currentSplitterPorts[0]?.rowVersion,
        },
        traceAnchorEndpointIds: [randomUUID()],
        metadata: {},
      }),
    });
    expect(wrongScopeResponse.status).toBe(404);
    const tokenBoundConnectionBody = {
      claimKind: 'TERMINATION',
      endpointA: {
        kind: 'STRAND_END',
        id: unobservedEnd.strandEndId,
        version: unobservedStrand.rowVersion,
      },
      endpointB: {
        kind: 'D04_PORT',
        id: splitterPorts[0]?.portId,
        version: currentSplitterPorts[0]?.rowVersion,
      },
      traceAnchorEndpointIds: [observedSplitterEndpoint],
      metadata: { provenance: 'P02 topology observation integration test' },
    };
    const tokenBoundConnectionKey = `p02-topology-token-accept-${randomUUID()}`;
    const readTransactionalState = async (traceId: string) => {
      const client = await requiredMigrationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const result = await client.query<{
          claims: number;
          audit_events: number;
          outbox_events: number;
          idempotency_rows: number;
          consumed_observations: number;
          revision_rows: number;
          revision_sum: string;
        }>(
          `SELECT
             (SELECT count(*)::integer FROM fiber.connection_claim WHERE tenant_id=$1::uuid) AS claims,
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_events,
             (SELECT count(*)::integer FROM infra.outbox_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_events,
             (SELECT count(*)::integer FROM infra.idempotency_record
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS idempotency_rows,
             (SELECT count(*)::integer FROM fiber.trace_observation
                WHERE tenant_id=$1::uuid AND trace_id=$2::uuid AND consumed_at IS NOT NULL)
                AS consumed_observations,
             (SELECT count(*)::integer FROM fiber.topology_revision_shard
               WHERE tenant_id=$1::uuid) AS revision_rows,
             (SELECT COALESCE(sum(revision),0)::text FROM fiber.topology_revision_shard
               WHERE tenant_id=$1::uuid) AS revision_sum`,
          [tenantId, traceId],
        );
        await client.query('COMMIT');
        return result.rows[0];
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    };
    const stateBeforeFailure = await readTransactionalState(observationPayload.traceId);
    await executeAsP02Owner(
      'fm_d04_command_owner',
      'REVOKE EXECUTE ON FUNCTION physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint) FROM fm_d05_command_owner',
    );
    try {
      const d04FailureResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': `p02-d04-lock-failure-${randomUUID()}`,
            'if-topology-match': splitterObservation.topologyToken ?? '',
          },
          body: JSON.stringify(tokenBoundConnectionBody),
        },
      );
      expect(d04FailureResponse.status).toBe(404);
      expect(await readTransactionalState(observationPayload.traceId)).toEqual(stateBeforeFailure);
    } finally {
      await executeAsP02Owner(
        'fm_d04_command_owner',
        'GRANT EXECUTE ON FUNCTION physical.lock_port_for_connectivity(uuid,uuid,uuid,bigint) TO fm_d05_command_owner',
      );
    }
    await executeAsP02Owner(
      'fm_d11_append_owner',
      'REVOKE EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) FROM fm_d05_command_owner',
    );
    try {
      const auditFailureResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': tokenBoundConnectionKey,
            'if-topology-match': splitterObservation.topologyToken ?? '',
          },
          body: JSON.stringify(tokenBoundConnectionBody),
        },
      );
      expect(auditFailureResponse.status).toBe(404);
      expect(await readTransactionalState(observationPayload.traceId)).toEqual(stateBeforeFailure);
    } finally {
      await executeAsP02Owner(
        'fm_d11_append_owner',
        'GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) TO fm_d05_command_owner',
      );
    }
    await executeAsP02Owner(
      'fm_infra_api_owner',
      'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
    );
    try {
      const outboxFailureResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': `p02-topology-token-outbox-failure-${randomUUID()}`,
            'if-topology-match': splitterObservation.topologyToken ?? '',
          },
          body: JSON.stringify(tokenBoundConnectionBody),
        },
      );
      expect(outboxFailureResponse.status).toBe(404);
      expect(await readTransactionalState(observationPayload.traceId)).toEqual(stateBeforeFailure);
    } finally {
      await executeAsP02Owner(
        'fm_infra_api_owner',
        'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
      );
    }
    const observedShardIds = new Set(
      splitterObservation.revisionVector.map((item) => item.shardId),
    );
    let unrelatedEndpointId = randomUUID();
    const unrelatedRevisionClient = await requiredMigrationPool().connect();
    try {
      await unrelatedRevisionClient.query('BEGIN');
      await unrelatedRevisionClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await unrelatedRevisionClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      let unrelatedShardId = -1;
      do {
        unrelatedEndpointId = randomUUID();
        const unrelatedShard = await unrelatedRevisionClient.query<{ shard_id: number }>(
          'SELECT fiber.endpoint_revision_shard($1::uuid)::integer AS shard_id',
          [unrelatedEndpointId],
        );
        unrelatedShardId = unrelatedShard.rows[0]?.shard_id ?? -1;
      } while (observedShardIds.has(unrelatedShardId));
      await unrelatedRevisionClient.query(
        'SELECT fiber.bump_topology_revisions($1::uuid,ARRAY[$2::uuid])',
        [tenantId, unrelatedEndpointId],
      );
      await unrelatedRevisionClient.query('COMMIT');
    } catch (error) {
      await unrelatedRevisionClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      unrelatedRevisionClient.release();
    }
    const stateBeforeTokenRace = await readTransactionalState(observationPayload.traceId);
    const tokenUseResponses = await Promise.all(
      [0, 1].map((attempt) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': `${tokenBoundConnectionKey}-${attempt}`,
            'if-topology-match': splitterObservation.topologyToken ?? '',
          },
          body: JSON.stringify(tokenBoundConnectionBody),
        }),
      ),
    );
    expect(tokenUseResponses.map((response) => response.status).sort()).toEqual([201, 404]);
    const tokenBoundConnectionResponse = tokenUseResponses.find(
      (response) => response.status === 201,
    );
    if (!tokenBoundConnectionResponse) throw new Error('Single-use topology token had no winner');
    const stateAfterTokenRace = await readTransactionalState(observationPayload.traceId);
    expect(stateAfterTokenRace?.claims).toBe((stateBeforeTokenRace?.claims ?? 0) + 1);
    expect(stateAfterTokenRace?.audit_events).toBe((stateBeforeTokenRace?.audit_events ?? 0) + 1);
    expect(stateAfterTokenRace?.outbox_events).toBe((stateBeforeTokenRace?.outbox_events ?? 0) + 2);
    expect(stateAfterTokenRace?.idempotency_rows).toBe(
      (stateBeforeTokenRace?.idempotency_rows ?? 0) + 1,
    );
    expect(stateAfterTokenRace?.consumed_observations).toBe(
      (stateBeforeTokenRace?.consumed_observations ?? 0) + 1,
    );
    const consumedObservationClient = await requiredMigrationPool().connect();
    let consumedAt: string | null | undefined;
    try {
      await consumedObservationClient.query('BEGIN');
      await consumedObservationClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      const consumedObservation = await consumedObservationClient.query<{
        consumed_at: string | null;
      }>(
        `SELECT consumed_at FROM fiber.trace_observation
          WHERE tenant_id=$1::uuid AND trace_id=$2::uuid`,
        [tenantId, observationPayload.traceId],
      );
      consumedAt = consumedObservation.rows[0]?.consumed_at;
      await consumedObservationClient.query('COMMIT');
    } catch (error) {
      await consumedObservationClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      consumedObservationClient.release();
    }
    expect(consumedAt).toBeTruthy();
    const replayConsumedToken = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-topology-token-replay-${randomUUID()}`,
        'if-topology-match': splitterObservation.topologyToken ?? '',
      },
      body: JSON.stringify(tokenBoundConnectionBody),
    });
    expect(replayConsumedToken.status).toBe(404);
    const freshTopologyTrace = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${splitterObservationQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(freshTopologyTrace.status).toBe(200);
    const freshTopologyObservation = (await freshTopologyTrace.json()) as {
      topologyToken?: string;
    };
    expect(freshTopologyObservation.topologyToken).toBeTruthy();
    const freshObservationPayloadPart = freshTopologyObservation.topologyToken?.split('.')[0];
    if (!freshObservationPayloadPart) throw new Error('Fresh topology token has no payload');
    const freshObservationPayload = JSON.parse(
      Buffer.from(freshObservationPayloadPart, 'base64url').toString('utf8'),
    ) as { traceId: string; tenantId: string; digest: string };
    expect(freshObservationPayload.tenantId).toBe(tenantId);
    const staleTokenClient = await requiredMigrationPool().connect();
    try {
      await staleTokenClient.query('BEGIN');
      await staleTokenClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await staleTokenClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await staleTokenClient.query(
        'SELECT fiber.bump_topology_revisions($1::uuid,ARRAY[$2::uuid])',
        [tenantId, observedSplitterEndpoint],
      );
      await staleTokenClient.query('COMMIT');
    } catch (error) {
      await staleTokenClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      staleTokenClient.release();
    }
    const stateBeforeStaleTokenUse = await readTransactionalState(freshObservationPayload.traceId);
    const staleTopologyResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-topology-token-stale-${randomUUID()}`,
          'if-topology-match': freshTopologyObservation.topologyToken ?? '',
        },
        body: JSON.stringify(tokenBoundConnectionBody),
      },
    );
    expect(staleTopologyResponse.status).toBe(412);
    expect(await staleTopologyResponse.json()).toMatchObject({ code: 'STALE_TOPOLOGY_TOKEN' });
    expect(await readTransactionalState(freshObservationPayload.traceId)).toEqual(
      stateBeforeStaleTokenUse,
    );
    expect(stateBeforeStaleTokenUse?.consumed_observations).toBe(0);

    // P02-T43: after the complete observation, add a connection at a visited
    // splitter output to a strand endpoint that was not in the observation.
    // Both endpoint shards must advance, and the old observation must reject
    // a second mutation without consuming its token or leaving partial rows.
    const t43CableResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-t43-cable-${randomUUID()}` },
      body: JSON.stringify({
        cableCode: `T43-${randomUUID().slice(0, 8)}`,
        name: 'T43 token race cable',
        cableType: 'DISTRIBUTION',
      }),
    });
    expect(t43CableResponse.status).toBe(201);
    const t43Cable = (await t43CableResponse.json()) as { cableId: string };
    const t43InventoryResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${t43Cable.cableId}/inventory`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-t43-inventory-${randomUUID()}`,
        },
        body: JSON.stringify({
          expectedCableVersion: 1,
          tubes: [{ tubeNumber: 'T43', strands: [{ strandNumber: '01' }, { strandNumber: '02' }] }],
        }),
      },
    );
    expect(t43InventoryResponse.status).toBe(200);
    const t43Inventory = (await t43InventoryResponse.json()) as {
      tubes: Array<{
        strands: Array<{
          strandId: string;
          rowVersion: number;
          ends: Array<{ strandEndId: string }>;
        }>;
      }>;
    };
    const t43Strands = t43Inventory.tubes[0]?.strands;
    const t43EndA = t43Strands?.[0]?.ends[0];
    const t43EndB = t43Strands?.[1]?.ends[0];
    if (!t43Strands?.[0] || !t43EndA || !t43EndB)
      throw new Error('T43 inventory omitted its strand endpoints');
    const t43EndpointWrappers = await requiredDiagnosticPool().connect();
    const t43EndpointIds: string[] = [];
    const t43StrandShardByEndId = new Map<string, number>();
    let portObservationEndpointId: string | undefined;
    let portShardId: number | undefined;
    try {
      await t43EndpointWrappers.query('BEGIN');
      await t43EndpointWrappers.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await t43EndpointWrappers.query('SET LOCAL ROLE fm_d05_command_owner');
      for (const end of [t43EndA, t43EndB]) {
        const wrapper = await t43EndpointWrappers.query<{ endpoint_id: string }>(
          'SELECT fiber._connection_endpoint_for_strand($1::uuid,$2::uuid) AS endpoint_id',
          [tenantId, end.strandEndId],
        );
        const endpointId = wrapper.rows[0]?.endpoint_id;
        if (!endpointId) throw new Error('T43 strand-end wrapper was not created');
        t43EndpointIds.push(endpointId);
      }
      const t43PortEndpoint = await t43EndpointWrappers.query<{
        endpoint_id: string;
        shard_id: number;
      }>(
        `SELECT pr.endpoint_id,fiber.endpoint_revision_shard(pr.endpoint_id)::integer AS shard_id
           FROM fiber.endpoint_port_ref pr
          WHERE pr.tenant_id=$1::uuid AND pr.physical_port_id=$2::uuid`,
        [tenantId, splitterPorts[2]?.portId],
      );
      expect(t43PortEndpoint.rows).toHaveLength(1);
      portObservationEndpointId = t43PortEndpoint.rows[0]?.endpoint_id;
      const observedShardVector = new Map(
        splitterObservation.revisionVector.map(({ shardId, revision }) => [shardId, revision]),
      );
      if (
        !portObservationEndpointId ||
        !observedShardVector.has(t43PortEndpoint.rows[0]?.shard_id)
      ) {
        throw new Error('T43 requires an observed splitter-output revision shard');
      }
      expect(splitterObservation.observedEndpointIds).toContain(portObservationEndpointId);
      portShardId = t43PortEndpoint.rows[0]?.shard_id;
      const strandShards = await t43EndpointWrappers.query<{
        strand_end_id: string;
        shard_id: number;
      }>(
        `SELECT sr.strand_end_id,fiber.endpoint_revision_shard(sr.endpoint_id)::integer AS shard_id
           FROM fiber.endpoint_strand_end_ref sr
          WHERE sr.tenant_id=$1::uuid AND sr.endpoint_id=ANY($2::uuid[])`,
        [tenantId, t43EndpointIds],
      );
      for (const row of strandShards.rows)
        t43StrandShardByEndId.set(row.strand_end_id, row.shard_id);
      await t43EndpointWrappers.query('COMMIT');
    } catch (error) {
      await t43EndpointWrappers.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      t43EndpointWrappers.release();
    }
    if (!portObservationEndpointId || portShardId === undefined)
      throw new Error('T43 endpoint shard fixture is incomplete');
    const t43MutationStrandIndex = [t43EndA.strandEndId, t43EndB.strandEndId].findIndex(
      (strandEndId) => t43StrandShardByEndId.get(strandEndId) !== portShardId,
    );
    if (t43MutationStrandIndex < 0)
      throw new Error(
        'T43 requires a previously unseen strand endpoint on a distinct revision shard',
      );
    const t43MutationEnd = [t43EndA, t43EndB][t43MutationStrandIndex];
    const t43RejectedEnd = [t43EndA, t43EndB][1 - t43MutationStrandIndex];
    const t43MutationStrand = t43Strands[t43MutationStrandIndex];
    const t43RejectedStrand = t43Strands[1 - t43MutationStrandIndex];
    if (!t43MutationEnd || !t43RejectedEnd || !t43MutationStrand || !t43RejectedStrand)
      throw new Error('T43 strand fixture is incomplete');
    const freshT43TraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${splitterObservationQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(freshT43TraceResponse.status).toBe(200);
    const t43Trace = (await freshT43TraceResponse.json()) as {
      status: string;
      topologyToken?: string;
      traceId: string;
      observedEndpointIds: string[];
      revisionVector: Array<{ shardId: number; revision: number }>;
    };
    expect(t43Trace).toMatchObject({ status: 'COMPLETE' });
    const t43MutationEndpointId = t43EndpointIds[t43MutationStrandIndex];
    if (!t43MutationEndpointId) throw new Error('T43 selected endpoint wrapper is missing');
    expect(t43Trace.observedEndpointIds).not.toContain(t43MutationEndpointId);
    const t43TokenPart = t43Trace.topologyToken?.split('.')[0];
    if (!t43Trace.topologyToken || !t43TokenPart)
      throw new Error('T43 observation token is missing');
    const t43Port = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${splitterPorts[2]?.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(t43Port.status).toBe(200);
    const t43PortVersion = (await t43Port.json()) as { portId: string; rowVersion: number };
    const t43ObservedRevision = t43Trace.revisionVector.find(
      (item) => item.shardId === portShardId,
    );
    if (!t43ObservedRevision) throw new Error('T43 trace omitted its output endpoint shard');
    const t43RevisionBefore = await requiredDiagnosticPool().query<{
      endpoint_id: string;
      revision: string;
    }>(
      `SELECT endpoint_id,COALESCE(r.revision,0)::text AS revision
         FROM (SELECT unnest($2::uuid[]) AS endpoint_id) endpoints
         LEFT JOIN fiber.topology_revision_shard r ON r.tenant_id=$1::uuid
           AND r.shard_id=fiber.endpoint_revision_shard(endpoints.endpoint_id)`,
      [tenantId, [portObservationEndpointId, ...t43EndpointIds]],
    );
    const t43RevisionBeforeByEndpoint = new Map(
      t43RevisionBefore.rows.map((row) => [row.endpoint_id, Number(row.revision)]),
    );
    const t43Connection = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-t43-commit-${randomUUID()}` },
      body: JSON.stringify({
        claimKind: 'TERMINATION',
        endpointA: {
          kind: 'STRAND_END',
          id: t43MutationEnd.strandEndId,
          version: t43MutationStrand.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: t43PortVersion.portId,
          version: t43PortVersion.rowVersion,
        },
        metadata: { provenance: 'P02-T43 unseen endpoint race' },
      }),
    });
    expect(t43Connection.status).toBe(201);
    const t43ConnectionBody = (await t43Connection.json()) as { claimId: string };
    const t43ClaimEndpoints = await requiredDiagnosticPool().query<{
      endpoint_id: string;
      shard_id: number;
      revision: string | null;
    }>(
      `SELECT ce.endpoint_id,fiber.endpoint_revision_shard(ce.endpoint_id)::integer AS shard_id,
              r.revision::text
         FROM fiber.connection_claim_endpoint ce
         LEFT JOIN fiber.topology_revision_shard r ON r.tenant_id=ce.tenant_id
           AND r.shard_id=fiber.endpoint_revision_shard(ce.endpoint_id)
        WHERE ce.tenant_id=$1::uuid AND ce.claim_id=$2::uuid ORDER BY ce.role`,
      [tenantId, t43ConnectionBody.claimId],
    );
    expect(t43ClaimEndpoints.rows).toHaveLength(2);
    for (const row of t43ClaimEndpoints.rows) {
      const previousRevision = t43RevisionBeforeByEndpoint.get(row.endpoint_id);
      expect(previousRevision).toBeDefined();
      expect(Number(row.revision ?? 0)).toBe((previousRevision ?? 0) + 1);
    }
    const t43RejectedState = await readTransactionalState(t43Trace.traceId);
    const t43RejectedMutation = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-t43-stale-${randomUUID()}`,
        'if-topology-match': t43Trace.topologyToken,
      },
      body: JSON.stringify({
        claimKind: 'TERMINATION',
        endpointA: {
          kind: 'STRAND_END',
          id: t43RejectedEnd.strandEndId,
          version: t43RejectedStrand.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: t43PortVersion.portId,
          version: t43PortVersion.rowVersion,
        },
        traceAnchorEndpointIds: [portObservationEndpointId],
        metadata: { provenance: 'P02-T43 stale observation rejection' },
      }),
    });
    expect(t43RejectedMutation.status).toBe(412);
    expect(await t43RejectedMutation.json()).toMatchObject({ code: 'STALE_TOPOLOGY_TOKEN' });
    expect(await readTransactionalState(t43Trace.traceId)).toEqual(t43RejectedState);
    const closeT43Connection = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections/${t43ConnectionBody.claimId}/close`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-t43-close-${randomUUID()}`,
        },
      },
    );
    expect(closeT43Connection.status).toBe(200);
    console.info(
      '[P02 T43 unseen-endpoint stale-token race]',
      JSON.stringify({
        status: t43RejectedMutation.status,
        touchedEndpointShardIds: t43ClaimEndpoints.rows.map((row) => row.shard_id),
        rejectedMutationRolledBack: true,
        observationConsumed: false,
      }),
    );

    // P02-T29: build a two-strand directed physical loop through two explicit
    // PATCH claims. A valid trace must report a deterministic cycle conflict.
    const cycleCableResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-t29-cable-${randomUUID()}` },
      body: JSON.stringify({
        cableCode: `T29-${randomUUID().slice(0, 8)}`,
        name: 'T29 cycle diagnostics cable',
        cableType: 'DISTRIBUTION',
      }),
    });
    expect(cycleCableResponse.status).toBe(201);
    const cycleCable = (await cycleCableResponse.json()) as { cableId: string };
    const cycleInventoryResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cycleCable.cableId}/inventory`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-t29-inventory-${randomUUID()}`,
        },
        body: JSON.stringify({
          expectedCableVersion: 1,
          tubes: [{ tubeNumber: 'T29', strands: [{ strandNumber: '01' }, { strandNumber: '02' }] }],
        }),
      },
    );
    expect(cycleInventoryResponse.status).toBe(200);
    const cycleInventory = (await cycleInventoryResponse.json()) as {
      tubes: Array<{ strands: Array<{ ends: Array<{ strandEndId: string }> }> }>;
    };
    const cycleStrands = cycleInventory.tubes[0]?.strands;
    const cycleA1 = cycleStrands?.[0]?.ends[0];
    const cycleB1 = cycleStrands?.[0]?.ends[1];
    const cycleA2 = cycleStrands?.[1]?.ends[0];
    const cycleB2 = cycleStrands?.[1]?.ends[1];
    if (!cycleA1 || !cycleB1 || !cycleA2 || !cycleB2)
      throw new Error('T29 cycle fixture omitted a stable strand end');
    const cyclePatchRequests = [
      { endpointA: cycleB1, endpointB: cycleA2 },
      { endpointA: cycleB2, endpointB: cycleA1 },
    ];
    const cycleClaims: string[] = [];
    for (const [index, pair] of cyclePatchRequests.entries()) {
      const response = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-t29-cycle-patch-${index}-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'PATCH',
          endpointA: { kind: 'STRAND_END', id: pair.endpointA.strandEndId },
          endpointB: { kind: 'STRAND_END', id: pair.endpointB.strandEndId },
          metadata: { patchIdentifier: `P02-T29-cycle-${index}` },
        }),
      });
      if (response.status !== 201) {
        throw new Error(
          `T29 cycle PATCH ${index} failed (${response.status}): ${await response.text()}`,
        );
      }
      cycleClaims.push(((await response.json()) as { claimId: string }).claimId);
    }
    const cycleTraceQuery = new URLSearchParams({
      startKind: 'STRAND_END',
      startId: cycleA1.strandEndId,
      direction: 'FORWARD',
    });
    const cycleTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${cycleTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(cycleTraceResponse.status).toBe(200);
    expect(await cycleTraceResponse.json()).toMatchObject({
      status: 'CONFLICT',
      findings: ['CYCLE_CONFLICT'],
    });

    // Simulate a corrupted duplicate occupancy row only inside this disposable
    // transaction by removing the temporal exclusion constraint, then verify
    // tracing diagnoses the data rather than choosing one of the two routes.
    const duplicateOccupancyClient = await requiredDiagnosticPool().connect();
    try {
      await duplicateOccupancyClient.query('BEGIN');
      await duplicateOccupancyClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      const exclusion = await duplicateOccupancyClient.query<{ conname: string }>(
        `SELECT conname FROM pg_catalog.pg_constraint
          WHERE conrelid='fiber.connection_claim_endpoint'::regclass AND contype='x'`,
      );
      expect(exclusion.rows).toHaveLength(1);
      const exclusionName = exclusion.rows[0]?.conname;
      if (!exclusionName) throw new Error('T29 occupancy exclusion constraint was not found');
      await duplicateOccupancyClient.query(
        `ALTER TABLE fiber.connection_claim_endpoint DROP CONSTRAINT "${exclusionName.replaceAll('"', '""')}"`,
      );
      const claimId = randomUUID();
      const operationId = randomUUID();
      const claim = await duplicateOccupancyClient.query<{ valid_from: string }>(
        `INSERT INTO fiber.connection_claim(tenant_id,id,claim_kind,valid_from,operation_id,actor_ref,metadata)
         VALUES($1::uuid,$2::uuid,'PATCH',clock_timestamp(),$3::uuid,$4::uuid,'{"patchIdentifier":"T29 corrupt duplicate"}')
         RETURNING valid_from::text`,
        [tenantId, claimId, operationId, principals.owner],
      );
      const corruptClaimStart = claim.rows[0]?.valid_from;
      if (!corruptClaimStart)
        throw new Error('T29 corrupted claim did not return its interval start');
      const endpointWrappers = await duplicateOccupancyClient.query<{
        cycle_endpoint: string;
        free_endpoint: string;
      }>(
        `SELECT (SELECT endpoint_id FROM fiber.endpoint_strand_end_ref
                  WHERE tenant_id=$1::uuid AND strand_end_id=$2::uuid) AS cycle_endpoint,
                (SELECT endpoint_id FROM fiber.endpoint_strand_end_ref
                  WHERE tenant_id=$1::uuid AND strand_end_id=$3::uuid) AS free_endpoint`,
        [tenantId, cycleA1.strandEndId, t43RejectedEnd.strandEndId],
      );
      const cycleEndpoint = endpointWrappers.rows[0]?.cycle_endpoint;
      const freeEndpoint = endpointWrappers.rows[0]?.free_endpoint;
      if (!cycleEndpoint || !freeEndpoint)
        throw new Error('T29 duplicate fixture lacks endpoint wrappers');
      await duplicateOccupancyClient.query(
        `INSERT INTO fiber.connection_claim_endpoint(tenant_id,claim_id,claim_kind,claim_valid_from,
           role,endpoint_id,valid_from)
         VALUES($1::uuid,$2::uuid,'PATCH',$3::timestamptz,'A',$4::uuid,$3::timestamptz),
               ($1::uuid,$2::uuid,'PATCH',$3::timestamptz,'B',$5::uuid,$3::timestamptz)`,
        [tenantId, claimId, corruptClaimStart, cycleEndpoint, freeEndpoint],
      );
      await duplicateOccupancyClient.query(
        `INSERT INTO fiber.patch(tenant_id,claim_id,endpoint_a_id,endpoint_b_id,patch_identifier)
         VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,'T29 corrupt duplicate')`,
        [tenantId, claimId, cycleEndpoint, freeEndpoint],
      );
      await duplicateOccupancyClient.query('SET LOCAL ROLE fm_d05_runtime');
      await duplicateOccupancyClient.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      const duplicateTrace = await duplicateOccupancyClient.query<{
        status: string;
        findings: string[];
      }>(
        `SELECT fiber.trace_topology($1::uuid,$2::uuid,'STRAND_END',$3::uuid,'FORWARD',
           NULL,NULL,NULL,2000,100)->>'status' AS status,
                ARRAY(SELECT jsonb_array_elements_text(fiber.trace_topology($1::uuid,$2::uuid,
                  'STRAND_END',$3::uuid,'FORWARD',NULL,NULL,NULL,2000,100)->'findings')) AS findings`,
        [tenantId, principals.owner, cycleA1.strandEndId],
      );
      expect(duplicateTrace.rows[0]).toMatchObject({
        status: 'CONFLICT',
        findings: ['DUPLICATE_CONNECTION_OCCUPANCY'],
      });
      // This fixture retains the pre-existing two-strand cycle while adding
      // duplicate occupancy on its visited endpoint. The documented primary
      // finding order requires duplicate occupancy to win over cycle, while
      // the status continues to preserve the combined integrity conflict.
      expect(duplicateTrace.rows[0]?.status).toBe('CONFLICT');
      await duplicateOccupancyClient.query('ROLLBACK');
    } catch (error) {
      await duplicateOccupancyClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      duplicateOccupancyClient.release();
    }
    const closeCycleClaims = await Promise.all(
      cycleClaims.map((claimId, index) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections/${claimId}/close`, {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': '"1"',
            'idempotency-key': `p02-t29-close-${index}-${randomUUID()}`,
          },
        }),
      ),
    );
    for (const response of closeCycleClaims) expect(response.status).toBe(200);
    const deferredClaimCountBefore = await requiredDiagnosticPool().query<{ count: number }>(
      'SELECT count(*)::integer AS count FROM fiber.connection_claim WHERE tenant_id=$1::uuid',
      [tenantId],
    );
    const deferredTriggerClient = await requiredDiagnosticPool().connect();
    try {
      await deferredTriggerClient.query('BEGIN');
      await deferredTriggerClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await deferredTriggerClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await deferredTriggerClient.query('SET CONSTRAINTS ALL DEFERRED');
      await deferredTriggerClient.query(
        `INSERT INTO fiber.connection_claim(tenant_id,claim_kind,operation_id,actor_ref,metadata)
         VALUES($1::uuid,'PATCH',$2::uuid,$3::uuid,'{}'::jsonb)`,
        [tenantId, randomUUID(), principals.owner],
      );
      await expect(deferredTriggerClient.query('COMMIT')).rejects.toMatchObject({ code: '23514' });
      await deferredTriggerClient.query('ROLLBACK').catch(() => undefined);
    } finally {
      deferredTriggerClient.release();
    }
    const deferredClaimCountAfter = await requiredDiagnosticPool().query<{ count: number }>(
      'SELECT count(*)::integer AS count FROM fiber.connection_claim WHERE tenant_id=$1::uuid',
      [tenantId],
    );
    expect(deferredClaimCountAfter.rows).toEqual(deferredClaimCountBefore.rows);
    console.info(
      '[P02 T29 cycle and duplicate occupancy diagnostics]',
      JSON.stringify({ cycleStatus: 'CONFLICT', duplicateOccupancyStatus: 'CONFLICT' }),
    );
    console.info(
      '[P02 T50 deferred claim trigger rollback]',
      'incomplete claim rejected at commit',
    );

    // P02-T47: create a short-lived complete observation, prove expiry is
    // concealed, and run the bounded worker cleanup. Only the transient token
    // rows may disappear; claims, snapshots, revisions, audit and outbox remain.
    const shortTraceClient = await requiredMigrationPool().connect();
    let shortTrace: Record<string, unknown> | undefined;
    try {
      await shortTraceClient.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      await shortTraceClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await shortTraceClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await shortTraceClient.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      const trace = await shortTraceClient.query<{ resource: Record<string, unknown> }>(
        `SELECT fiber.trace_topology($1::uuid,$2::uuid,'D04_PORT',$3::uuid,'FORWARD',
          NULL,NULL,NULL,2000,100) AS resource`,
        [tenantId, principals.owner, splitterPorts[0]?.portId],
      );
      shortTrace = trace.rows[0]?.resource;
      await shortTraceClient.query('COMMIT');
    } catch (error) {
      await shortTraceClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      shortTraceClient.release();
    }
    if (
      shortTrace?.status !== 'COMPLETE' ||
      shortTrace.scopeComplete !== true ||
      shortTrace.truncated !== false
    ) {
      throw new Error('T47 short-lived cleanup observation is not complete');
    }
    const shortTraceId = String(shortTrace.traceId);
    const shortTraceEndpoint = String(portObservationEndpointId);
    const shortTraceExpiry = new Date(Date.now() + 3000).toISOString();
    const issueShortObservation = await requiredMigrationPool().connect();
    let shortObservationDigest: string | undefined;
    try {
      await issueShortObservation.query('BEGIN');
      await issueShortObservation.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await issueShortObservation.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      await issueShortObservation.query('SET LOCAL ROLE fm_d05_command_owner');
      const issued = await issueShortObservation.query<{ resource: { digest: string } }>(
        `SELECT fiber.issue_trace_observation($1::uuid,$2::uuid,$3::jsonb,1,$4::timestamptz)
           AS resource`,
        [tenantId, principals.owner, JSON.stringify(shortTrace), shortTraceExpiry],
      );
      shortObservationDigest = issued.rows[0]?.resource.digest;
      await issueShortObservation.query('COMMIT');
    } catch (error) {
      await issueShortObservation.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      issueShortObservation.release();
    }
    if (!shortObservationDigest) throw new Error('T47 cleanup observation omitted its digest');
    const shortPayload = Buffer.from(
      JSON.stringify({
        tenantId,
        traceId: shortTraceId,
        formatVersion: 1,
        expiresAt: shortTraceExpiry,
        digest: shortObservationDigest,
      }),
    ).toString('base64url');
    const shortSignature = createHmac(
      'sha256',
      Buffer.from(process.env.SESSION_HMAC_KEY ?? '', 'hex'),
    )
      .update(`fiber-topology\0${shortPayload}`)
      .digest('base64url');
    const shortToken = `${shortPayload}.${shortSignature}`;
    await new Promise((resolve) =>
      setTimeout(resolve, Math.max(0, Date.parse(shortTraceExpiry) - Date.now() + 100)),
    );
    const stateBeforeExpiredToken = await readTransactionalState(shortTraceId);
    const expiredTokenUse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-t47-expired-${randomUUID()}`,
        'if-topology-match': shortToken,
      },
      body: JSON.stringify({
        claimKind: 'TERMINATION',
        endpointA: {
          kind: 'STRAND_END',
          id: t43RejectedEnd.strandEndId,
          version: t43RejectedStrand.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: splitterPorts[2]?.portId,
          version: t43PortVersion.rowVersion,
        },
        traceAnchorEndpointIds: [shortTraceEndpoint],
        metadata: { provenance: 'P02-T47 expired token denial' },
      }),
    });
    expect(expiredTokenUse.status).toBe(404);
    expect(await readTransactionalState(shortTraceId)).toEqual(stateBeforeExpiredToken);
    const purgeClient = await requiredDiagnosticPool().connect();
    try {
      await purgeClient.query('BEGIN');
      await purgeClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await purgeClient.query('SET LOCAL ROLE fm_worker_login');
      const purged = await purgeClient.query<{ count: number }>(
        'SELECT fiber.purge_expired_trace_observations($1::uuid,100) AS count',
        [tenantId],
      );
      expect(purged.rows[0]?.count).toBe(1);
      await purgeClient.query('COMMIT');
    } catch (error) {
      await purgeClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      purgeClient.release();
    }
    const observationsAfterPurge = await requiredDiagnosticPool().query<{
      observations: number;
      endpoints: number;
      shards: number;
    }>(
      `SELECT
         (SELECT count(*)::integer FROM fiber.trace_observation WHERE tenant_id=$1::uuid AND trace_id=$2::uuid) AS observations,
         (SELECT count(*)::integer FROM fiber.trace_observation_endpoint WHERE tenant_id=$1::uuid AND trace_id=$2::uuid) AS endpoints,
         (SELECT count(*)::integer FROM fiber.trace_observation_shard WHERE tenant_id=$1::uuid AND trace_id=$2::uuid) AS shards`,
      [tenantId, shortTraceId],
    );
    expect(observationsAfterPurge.rows[0]).toEqual({ observations: 0, endpoints: 0, shards: 0 });
    expect(await readTransactionalState(shortTraceId)).toEqual(stateBeforeExpiredToken);
    const unknownAfterPurge = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-t47-after-purge-${randomUUID()}`,
        'if-topology-match': shortToken,
      },
      body: JSON.stringify({
        claimKind: 'TERMINATION',
        endpointA: {
          kind: 'STRAND_END',
          id: t43RejectedEnd.strandEndId,
          version: t43RejectedStrand.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: splitterPorts[2]?.portId,
          version: t43PortVersion.rowVersion,
        },
        traceAnchorEndpointIds: [shortTraceEndpoint],
        metadata: { provenance: 'P02-T47 purged token denial' },
      }),
    });
    expect(unknownAfterPurge.status).toBe(404);
    console.info(
      '[P02 T47 expired observation cleanup]',
      JSON.stringify({
        expiredUse: expiredTokenUse.status,
        purgedRows: 1,
        unknownReplay: unknownAfterPurge.status,
      }),
    );

    const raceTraceClient = await requiredMigrationPool().connect();
    let raceTrace: Record<string, unknown> | undefined;
    try {
      await raceTraceClient.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      await raceTraceClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await raceTraceClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await raceTraceClient.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      const traceResult = await raceTraceClient.query<{ resource: Record<string, unknown> }>(
        `SELECT fiber.trace_topology($1::uuid,$2::uuid,'D04_PORT',$3::uuid,'FORWARD',
          NULL,NULL,NULL,2000,100) AS resource`,
        [tenantId, principals.owner, splitterPorts[0]?.portId],
      );
      raceTrace = traceResult.rows[0]?.resource;
      await raceTraceClient.query('COMMIT');
    } catch (error) {
      await raceTraceClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      raceTraceClient.release();
    }
    if (raceTrace?.scopeComplete !== true) {
      throw new Error('Token issuance race fixture did not produce a complete trace');
    }
    // T18: connect an output of the mapped splitter to the input of a second
    // mapped splitter. The trace must follow an explicit PATCH edge between
    // the splitter branches, without manufacturing any assignments.
    const cascadePortIds = [splitterPorts[2]?.portId, lockRaceActivePort.portId] as const;
    if (!cascadePortIds[0]) throw new Error('Cascade splitter output port is missing');
    const cascadePortResponses = await Promise.all(
      cascadePortIds.map((portId) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/ports/${portId}`, {
          headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` },
        }),
      ),
    );
    for (const response of cascadePortResponses) expect(response.status).toBe(200);
    const cascadePorts = await Promise.all(
      cascadePortResponses.map(
        async (response) => (await response.json()) as { portId: string; rowVersion: number },
      ),
    );
    const cascadePatch = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-t18-cascade-${randomUUID()}` },
      body: JSON.stringify({
        claimKind: 'PATCH',
        endpointA: {
          kind: 'D04_PORT',
          id: cascadePorts[0]?.portId,
          version: cascadePorts[0]?.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: cascadePorts[1]?.portId,
          version: cascadePorts[1]?.rowVersion,
        },
        metadata: { patchIdentifier: 'P02-T18-cascaded-splitter-link' },
      }),
    });
    if (cascadePatch.status !== 201) {
      throw new Error(
        `T18 splitter cascade PATCH failed (${cascadePatch.status}): ${await cascadePatch.text()}`,
      );
    }
    const cascadeClaim = (await cascadePatch.json()) as { claimId: string };
    const cascadeTraceQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: splitterPorts[0]?.portId ?? '',
      direction: 'FORWARD',
      destinationKind: 'D04_PORT',
      destinationId: lockRaceOutputPort.portId,
    });
    const cascadeTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${cascadeTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(cascadeTraceResponse.status).toBe(200);
    const cascadeTrace = (await cascadeTraceResponse.json()) as {
      status: string;
      segments: Array<{
        edgeId: string;
        edgeKind: string;
        fromEndpointId: string;
        toEndpointId: string;
      }>;
    };
    expect(cascadeTrace.status).toBe('COMPLETE');
    expect(
      cascadeTrace.segments.filter((segment) => segment.edgeKind === 'SPLITTER').length,
    ).toBeGreaterThanOrEqual(2);
    expect(cascadeTrace.segments.filter((segment) => segment.edgeKind === 'PATCH')).toHaveLength(1);
    expect(
      new Set(cascadeTrace.segments.map((segment) => `${segment.edgeKind}:${segment.edgeId}`)).size,
    ).toBe(cascadeTrace.segments.length);
    const secondCascadeVersion = await requiredDiagnosticPool().query<{
      current_version_id: string;
    }>(
      'SELECT current_version_id FROM fiber.splitter_map_group WHERE tenant_id=$1::uuid AND id=$2::uuid',
      [tenantId, lockRaceSplitterMap.groupId],
    );
    const secondCascadeVersionId = secondCascadeVersion.rows[0]?.current_version_id;
    if (!secondCascadeVersionId)
      throw new Error('Second cascade splitter has no current map version');
    const cascadeAssignments = await requiredDiagnosticPool().query<{
      input_assignments: number;
      output_assignments: number;
      active_patch_claims: number;
      patch_endpoints: number;
    }>(
      `SELECT
         (SELECT count(*)::integer FROM fiber.splitter_port_assignment
           WHERE tenant_id=$1::uuid AND version_id=ANY($2::uuid[]) AND assignment_role='INPUT'
             AND valid_to IS NULL) AS input_assignments,
         (SELECT count(*)::integer FROM fiber.splitter_port_assignment
           WHERE tenant_id=$1::uuid AND version_id=ANY($2::uuid[]) AND assignment_role='OUTPUT'
             AND valid_to IS NULL) AS output_assignments,
         (SELECT count(*)::integer FROM fiber.connection_claim
           WHERE tenant_id=$1::uuid AND id=$3::uuid AND status='ACTIVE') AS active_patch_claims,
         (SELECT count(*)::integer FROM fiber.connection_claim_endpoint
           WHERE tenant_id=$1::uuid AND claim_id=$3::uuid AND valid_to IS NULL) AS patch_endpoints`,
      [tenantId, [activeSplitterVersion.versionId, secondCascadeVersionId], cascadeClaim.claimId],
    );
    expect(cascadeAssignments.rows[0]).toMatchObject({
      input_assignments: 2,
      output_assignments: 3,
      active_patch_claims: 1,
      patch_endpoints: 2,
    });
    const closeCascadePatch = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections/${cascadeClaim.claimId}/close`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-t18-close-${randomUUID()}`,
        },
      },
    );
    expect(closeCascadePatch.status).toBe(200);
    console.info(
      '[P02 T18 cascaded splitter trace]',
      JSON.stringify({
        status: cascadeTrace.status,
        splitterSegments: cascadeTrace.segments.filter((segment) => segment.edgeKind === 'SPLITTER')
          .length,
        patchSegments: cascadeTrace.segments.filter((segment) => segment.edgeKind === 'PATCH')
          .length,
        assignmentCounts: cascadeAssignments.rows[0],
      }),
    );
    const raceShardClient = await requiredMigrationPool().connect();
    try {
      await raceShardClient.query('BEGIN');
      await raceShardClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await raceShardClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await raceShardClient.query(
        'SELECT fiber.bump_topology_revisions($1::uuid,ARRAY[$2::uuid])',
        [tenantId, observedSplitterEndpoint],
      );
      await raceShardClient.query('COMMIT');
    } catch (error) {
      await raceShardClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      raceShardClient.release();
    }
    const issuanceRaceClient = await requiredMigrationPool().connect();
    try {
      await issuanceRaceClient.query('BEGIN');
      await issuanceRaceClient.query('SET LOCAL ROLE fm_d05_command_owner');
      await issuanceRaceClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await issuanceRaceClient.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      const issuanceRace = await issuanceRaceClient.query<{
        resource: Record<string, unknown> | null;
      }>(
        `SELECT fiber.issue_trace_observation($1::uuid,$2::uuid,$3::jsonb,1,
          clock_timestamp()+interval '5 minutes') AS resource`,
        [tenantId, principals.owner, JSON.stringify(raceTrace)],
      );
      expect(issuanceRace.rows[0]?.resource).toBeNull();
      await issuanceRaceClient.query('COMMIT');
    } catch (error) {
      await issuanceRaceClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      issuanceRaceClient.release();
    }
    const connectedPortId = splitterPorts[1]?.portId;
    const terminationEnd = inventory.tubes[0]?.strands[0]?.ends[1];
    if (!connectedPortId || !terminationEnd) {
      throw new Error('Splitter or strand response omitted a connectivity endpoint');
    }
    const currentPortResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${connectedPortId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(currentPortResponse.status).toBe(200);
    const currentPort = (await currentPortResponse.json()) as { rowVersion: number };
    const terminationBody = {
      claimKind: 'TERMINATION',
      endpointA: { kind: 'STRAND_END', id: terminationEnd.strandEndId },
      endpointB: { kind: 'D04_PORT', id: connectedPortId, version: currentPort.rowVersion },
      metadata: { provenance: 'P02 integration test' },
    };
    const terminationKey = `p02-termination-${randomUUID()}`;
    const terminationResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': terminationKey },
      body: JSON.stringify(terminationBody),
    });
    if (terminationResponse.status !== 201) {
      throw new Error(
        `Termination failed (${terminationResponse.status}): ${await terminationResponse.text()}`,
      );
    }
    const termination = (await terminationResponse.json()) as {
      claimId: string;
      version: number;
      validFrom: string;
    };
    const terminationReplay = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': terminationKey },
      body: JSON.stringify(terminationBody),
    });
    expect(terminationReplay.status).toBe(201);
    expect(((await terminationReplay.json()) as { claimId: string }).claimId).toBe(
      termination.claimId,
    );
    const forwardTraceQuery = new URLSearchParams({
      startKind: 'STRAND_END',
      startId: terminationEnd.strandEndId,
      direction: 'FORWARD',
      destinationKind: 'D04_PORT',
      destinationId: connectedPortId,
    });
    const forwardTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${forwardTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(forwardTraceResponse.status).toBe(200);
    const forwardTrace = (await forwardTraceResponse.json()) as {
      status: string;
      segments: Array<{ edgeKind: string }>;
      topologyToken?: string;
    };
    expect(forwardTrace.status).toBe('COMPLETE');
    expect(forwardTrace.segments.some((segment) => segment.edgeKind === 'TERMINATION')).toBe(true);
    expect(forwardTrace.topologyToken).toBeUndefined();
    const completeTraceQuery = new URLSearchParams({
      startKind: 'STRAND_END',
      startId: terminationEnd.strandEndId,
      direction: 'FORWARD',
    });
    const completeTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${completeTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(completeTraceResponse.status).toBe(200);
    const completeTrace = (await completeTraceResponse.json()) as {
      status: string;
      scopeComplete: boolean;
      truncated: boolean;
      topologyToken?: string;
    };
    expect(completeTrace).toMatchObject({
      status: 'COMPLETE',
      scopeComplete: true,
      truncated: false,
    });
    expect(completeTrace.topologyToken).toBeTruthy();
    const boundedTraceQuery = new URLSearchParams({
      startKind: 'STRAND_END',
      startId: terminationEnd.strandEndId,
      direction: 'FORWARD',
      maxNodes: '1',
    });
    const boundedTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${boundedTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(boundedTraceResponse.status).toBe(200);
    const boundedTrace = (await boundedTraceResponse.json()) as {
      status: string;
      scopeComplete: boolean;
      truncated: boolean;
      topologyToken?: string;
    };
    expect(boundedTrace).toMatchObject({
      status: 'INCOMPLETE',
      scopeComplete: false,
      truncated: true,
    });
    expect(boundedTrace.topologyToken).toBeUndefined();
    const occupancyResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/ports/${connectedPortId}/occupancy`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(occupancyResponse.status).toBe(200);
    expect(
      (await occupancyResponse.json()) as {
        physicalConnectionCount: number;
        splitterAssignmentCount: number;
      },
    ).toMatchObject({ physicalConnectionCount: 1, splitterAssignmentCount: 1 });
    const reverseTraceQuery = new URLSearchParams({
      startKind: 'D04_PORT',
      startId: connectedPortId,
      direction: 'REVERSE',
      destinationKind: 'STRAND_END',
      destinationId: terminationEnd.strandEndId,
    });
    const reverseTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${reverseTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(reverseTraceResponse.status).toBe(200);
    expect(((await reverseTraceResponse.json()) as { status: string }).status).toBe('COMPLETE');
    const historicalTraceQuery = new URLSearchParams({
      startKind: 'STRAND_END',
      startId: terminationEnd.strandEndId,
      direction: 'FORWARD',
      destinationKind: 'D04_PORT',
      destinationId: connectedPortId,
      asOf: new Date(Date.parse(termination.validFrom) + 5).toISOString(),
    });
    const historicalTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${historicalTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(historicalTraceResponse.status).toBe(200);
    const historicalTrace = (await historicalTraceResponse.json()) as {
      status: string;
      topologyToken?: string;
      segments: Array<{
        toD04Snapshot?: {
          portRowVersion: number;
          payload: { port: { lifecycle: string } };
        };
      }>;
    };
    expect(historicalTrace.status).toBe('COMPLETE');
    expect(historicalTrace.topologyToken).toBeUndefined();
    expect(historicalTrace.segments).toContainEqual(
      expect.objectContaining({
        toD04Snapshot: expect.objectContaining({
          payload: expect.objectContaining({
            port: expect.objectContaining({ lifecycle: 'ACTIVE' }),
          }),
        }),
      }),
    );
    const splitterEvidenceClient = await requiredMigrationPool().connect();
    try {
      await splitterEvidenceClient.query('BEGIN');
      await splitterEvidenceClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const splitterEvidence = await splitterEvidenceClient.query<{
        input_count: number;
        output_count: number;
        forced_rls: boolean;
        termination_count: number;
      }>(
        `SELECT
           (SELECT count(*)::integer FROM fiber.splitter_port_assignment
             WHERE tenant_id=$1::uuid AND version_id=$2::uuid AND assignment_role='INPUT') AS input_count,
           (SELECT count(*)::integer FROM fiber.splitter_port_assignment
             WHERE tenant_id=$1::uuid AND version_id=$2::uuid AND assignment_role='OUTPUT') AS output_count,
           (SELECT relrowsecurity AND relforcerowsecurity FROM pg_catalog.pg_class
             WHERE oid='fiber.splitter_port_assignment'::regclass) AS forced_rls,
           (SELECT count(*)::integer FROM fiber.termination
             WHERE tenant_id=$1::uuid AND physical_port_id=$3::uuid) AS termination_count`,
        [tenantId, activeSplitterVersion.versionId, connectedPortId],
      );
      expect(splitterEvidence.rows[0]).toEqual({
        input_count: 1,
        output_count: 2,
        forced_rls: true,
        termination_count: 1,
      });
      await splitterEvidenceClient.query('COMMIT');
    } catch (error) {
      await splitterEvidenceClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      splitterEvidenceClient.release();
    }

    const spliceAssemblyBody = { assemblyCode: `splice-${randomUUID().slice(0, 8)}` };
    const spliceAssemblyKey = `p02-splice-assembly-${randomUUID()}`;
    const spliceAssemblyResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splice-assemblies`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': spliceAssemblyKey },
        body: JSON.stringify(spliceAssemblyBody),
      },
    );
    expect(spliceAssemblyResponse.status).toBe(201);
    const spliceAssembly = (await spliceAssemblyResponse.json()) as { assemblyId: string };
    const spliceAssemblyReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splice-assemblies`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': spliceAssemblyKey },
        body: JSON.stringify(spliceAssemblyBody),
      },
    );
    expect(spliceAssemblyReplay.status).toBe(201);
    expect(((await spliceAssemblyReplay.json()) as { assemblyId: string }).assemblyId).toBe(
      spliceAssembly.assemblyId,
    );
    const spliceCableResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-splice-cable-${randomUUID()}` },
      body: JSON.stringify({
        cableCode: `SPL-${randomUUID().slice(0, 8)}`,
        name: 'Splice test cable',
        cableType: 'DISTRIBUTION',
      }),
    });
    expect(spliceCableResponse.status).toBe(201);
    const spliceCable = (await spliceCableResponse.json()) as { cableId: string };
    const spliceInventoryResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${spliceCable.cableId}/inventory`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-splice-inventory-${randomUUID()}`,
        },
        body: JSON.stringify({
          expectedCableVersion: 1,
          tubes: [{ tubeNumber: 'S01', strands: [{ strandNumber: '01' }] }],
        }),
      },
    );
    expect(spliceInventoryResponse.status).toBe(200);
    const spliceInventory = (await spliceInventoryResponse.json()) as {
      tubes: Array<{ strands: Array<{ ends: Array<{ strandEndId: string }> }> }>;
    };
    const newSpliceEnd = spliceInventory.tubes[0]?.strands[0]?.ends[0];
    const spareEnd = spliceInventory.tubes[0]?.strands[0]?.ends[1];
    if (!newSpliceEnd || !spareEnd) throw new Error('New splice inventory omitted its strand ends');
    const spliceBody = {
      claimKind: 'SPLICE',
      endpointA: { kind: 'STRAND_END', id: spareEnd.strandEndId },
      endpointB: { kind: 'STRAND_END', id: newSpliceEnd.strandEndId },
      metadata: { assemblyId: spliceAssembly.assemblyId },
    };
    const readT23SpliceState = async (key: string) =>
      (
        await requiredDiagnosticPool().query(
          `SELECT
             (SELECT count(*)::integer FROM fiber.connection_claim WHERE tenant_id=$1::uuid) AS claims,
             (SELECT count(*)::integer FROM fiber.connection_claim_endpoint WHERE tenant_id=$1::uuid) AS endpoints,
             (SELECT count(*)::integer FROM fiber.splice_joint WHERE tenant_id=$1::uuid) AS joints,
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
             (SELECT COALESCE(sum(revision),0)::text FROM fiber.topology_revision_shard
               WHERE tenant_id=$1::uuid) AS revision_sum,
             (SELECT count(*)::integer FROM infra.idempotency_record
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND idempotency_key=$2) AS idempotency_rows`,
          [tenantId, key],
        )
      ).rows[0];
    const t23SpliceFailureCases = [
      {
        name: 'audit',
        owner: 'fm_d11_append_owner' as const,
        revoke:
          'REVOKE EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) FROM fm_d05_command_owner',
        grant:
          'GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) TO fm_d05_command_owner',
        pair: { endpointA: cycleA1.strandEndId, endpointB: cycleA2.strandEndId },
      },
      {
        name: 'outbox',
        owner: 'fm_infra_api_owner' as const,
        revoke:
          'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
        grant:
          'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
        pair: { endpointA: cycleB1.strandEndId, endpointB: cycleB2.strandEndId },
      },
    ];
    for (const failureCase of t23SpliceFailureCases) {
      const key = `p02-t23-splice-${failureCase.name}-${randomUUID()}`;
      const body = {
        claimKind: 'SPLICE',
        endpointA: { kind: 'STRAND_END', id: failureCase.pair.endpointA },
        endpointB: { kind: 'STRAND_END', id: failureCase.pair.endpointB },
        metadata: { assemblyId: spliceAssembly.assemblyId },
      };
      const stateBefore = await readT23SpliceState(key);
      await executeAsP02Owner(failureCase.owner, failureCase.revoke);
      try {
        const failed = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': key },
          body: JSON.stringify(body),
        });
        expect(failed.status).toBe(404);
        expect(await readT23SpliceState(key)).toEqual(stateBefore);
      } finally {
        await executeAsP02Owner(failureCase.owner, failureCase.grant);
      }
      const retry = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': key },
        body: JSON.stringify(body),
      });
      expect(retry.status).toBe(201);
      const retryClaim = (await retry.json()) as { claimId: string };
      const closeRetry = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/connections/${retryClaim.claimId}/close`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': '"1"',
            'idempotency-key': `p02-t23-splice-close-${failureCase.name}-${randomUUID()}`,
          },
        },
      );
      expect(closeRetry.status).toBe(200);
    }
    console.info(
      '[P02 T23 splice failure/retry matrix]',
      JSON.stringify({
        auditFailureRolledBack: true,
        outboxFailureRolledBack: true,
        sameKeyRetries: 2,
      }),
    );
    const competingSpliceResponses = await Promise.all(
      [0, 1].map(() =>
        fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': `p02-splice-${randomUUID()}` },
          body: JSON.stringify(spliceBody),
        }),
      ),
    );
    expect(competingSpliceResponses.map((response) => response.status).sort()).toEqual([201, 409]);
    const spliceResponse = competingSpliceResponses.find((response) => response.status === 201);
    if (!spliceResponse) throw new Error('Concurrent splice insert did not produce a winner');
    expect(
      (await spliceResponse.json()) as { claimKind: string; assemblyId: string },
    ).toMatchObject({
      claimKind: 'SPLICE',
      assemblyId: spliceAssembly.assemblyId,
    });

    const directClearanceClient = await requiredMigrationPool().connect();
    try {
      await directClearanceClient.query('BEGIN');
      await directClearanceClient.query('SET LOCAL ROLE fm_d04_command_owner');
      await directClearanceClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await directClearanceClient.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      await expect(
        directClearanceClient.query(
          `SELECT physical.register_connectivity_clearance($1::uuid,$2::uuid,'PORT',$3::uuid,
            'RETIRE',$4::bigint,$5::uuid,$6::bytea,clock_timestamp()+interval '30 seconds')`,
          [
            tenantId,
            principals.owner,
            connectedPortId,
            currentPort.rowVersion,
            randomUUID(),
            createHash('sha256').update('direct D04 clearance bypass').digest(),
          ],
        ),
      ).rejects.toMatchObject({ code: '42501' });
    } finally {
      await directClearanceClient.query('ROLLBACK').catch(() => undefined);
      directClearanceClient.release();
    }

    const closeOriginalTermination = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections/${termination.claimId}/close`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-race-close-original-${randomUUID()}`,
        },
      },
    );
    expect(closeOriginalTermination.status).toBe(200);
    const directPortRetirement = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${connectedPortId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${currentPort.rowVersion}"`,
          'idempotency-key': `p02-direct-port-retire-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect(directPortRetirement.status).toBe(404);
    const retirementKey = `p02-coordinated-port-retire-${randomUUID()}`;
    const retirementRequest = () =>
      fetch(`${api}/api/v1/tenants/${tenantId}/fiber/ports/${connectedPortId}/retire`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${currentPort.rowVersion}"`,
          'idempotency-key': retirementKey,
        },
      });
    const racingConnectionKey = `p02-connect-versus-retire-${randomUUID()}`;
    const racingAttributeKey = `p02-attribute-versus-retire-${randomUUID()}`;
    const affectedSetRaceKey = `p02-affected-set-expansion-${randomUUID()}`;
    const readRaceIntegrity = async () => {
      const client = await requiredMigrationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const result = await client.query(
          `SELECT
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
             (SELECT count(DISTINCT c.id)::integer FROM fiber.connection_claim c
               JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
               JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
              WHERE c.tenant_id=$1::uuid AND pr.physical_port_id=$2::uuid
                AND c.status='ACTIVE' AND ce.valid_to IS NULL) AS active_claims,
             (SELECT count(*)::integer FROM fiber.splitter_port_assignment
               WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid AND valid_to IS NULL) AS active_assignments,
             (SELECT count(*)::integer FROM fiber.d04_reference_snapshot
               WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid AND valid_to IS NULL) AS current_snapshots,
             (SELECT COALESCE(bool_and(snapshot_hash=extensions.digest(
                 convert_to(snapshot_payload::text,'UTF8'),'sha256')),true)
                FROM fiber.d04_reference_snapshot
               WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid) AS snapshots_valid,
              (SELECT count(*)::integer FROM infra.idempotency_record
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid
                  AND idempotency_key=ANY($3::text[])) AS race_idempotency_count`,
          [
            tenantId,
            connectedPortId,
            [racingConnectionKey, racingAttributeKey, retirementKey, affectedSetRaceKey],
          ],
        );
        await client.query('COMMIT');
        return result.rows[0];
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    };

    const affectedSetConnection = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-affected-set-claim-${randomUUID()}` },
        body: JSON.stringify(terminationBody),
      },
    );
    expect(affectedSetConnection.status).toBe(201);
    const affectedSetClaim = (await affectedSetConnection.json()) as { claimId: string };
    const affectedSetEndpoint = await requiredDiagnosticPool().query<{ endpoint_id: string }>(
      `SELECT endpoint_id FROM fiber.endpoint_port_ref
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid`,
      [tenantId, connectedPortId],
    );
    expect(affectedSetEndpoint.rows).toHaveLength(1);
    const affectedSetGate = await requiredDiagnosticPool().connect();
    let affectedSetRetirement:
      | Promise<{ status: number; body: Record<string, unknown> }>
      | undefined;
    try {
      await affectedSetGate.query('BEGIN');
      await affectedSetGate.query(
        'SELECT id FROM fiber.connection_endpoint WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE',
        [tenantId, affectedSetEndpoint.rows[0]?.endpoint_id],
      );
      affectedSetRetirement = fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/ports/${connectedPortId}/retire`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${currentPort.rowVersion}"`,
            'idempotency-key': affectedSetRaceKey,
          },
        },
      ).then(async (response) => ({
        status: response.status,
        body: (await response.json()) as Record<string, unknown>,
      }));
      let preflightBlocked = false;
      for (let attempt = 0; attempt < 250; attempt += 1) {
        const wait = await requiredDiagnosticPool().query<{ pid: number }>(
          `SELECT pid FROM pg_catalog.pg_stat_activity
            WHERE datname=current_database() AND wait_event_type='Lock'
              AND query LIKE '%fiber.retire_port_with_connectivity%'`,
        );
        if (wait.rows.length > 0) {
          preflightBlocked = true;
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      expect(preflightBlocked).toBe(true);

      const injectionClient = await requiredDiagnosticPool().connect();
      try {
        await injectionClient.query('BEGIN');
        const closeTime = await injectionClient.query<{ close_at: string }>(
          `SELECT greatest(clock_timestamp(),valid_from+interval '1 microsecond')::text AS close_at
             FROM fiber.connection_claim
            WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE`,
          [tenantId, affectedSetClaim.claimId],
        );
        expect(closeTime.rows).toHaveLength(1);
        await injectionClient.query(
          `UPDATE fiber.connection_claim SET status='CLOSED',version=version+1,
              valid_to=$3::timestamptz,closed_at=$3::timestamptz
            WHERE tenant_id=$1::uuid AND id=$2::uuid`,
          [tenantId, affectedSetClaim.claimId, closeTime.rows[0]?.close_at],
        );
        await injectionClient.query(
          `UPDATE fiber.connection_claim_endpoint SET claim_valid_to=$3::timestamptz,
              valid_to=$3::timestamptz
            WHERE tenant_id=$1::uuid AND claim_id=$2::uuid AND valid_to IS NULL`,
          [tenantId, affectedSetClaim.claimId, closeTime.rows[0]?.close_at],
        );
        await injectionClient.query('COMMIT');
      } catch (error) {
        await injectionClient.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        injectionClient.release();
      }
      const stateAfterExpansion = await readRaceIntegrity();
      await affectedSetGate.query('COMMIT');
      const affectedSetResult = await affectedSetRetirement;
      expect(affectedSetResult).toMatchObject({
        status: 412,
        body: { code: 'AFFECTED_SET_CHANGED' },
      });
      expect(await readRaceIntegrity()).toEqual(stateAfterExpansion);
      expect(stateAfterExpansion?.race_idempotency_count).toBe(0);
      console.info(
        '[P02 T44 affected-set expansion]',
        JSON.stringify({
          status: affectedSetResult.status,
          code: affectedSetResult.body.code,
          stateRolledBack: true,
          idempotencyRows: stateAfterExpansion?.race_idempotency_count,
        }),
      );
    } finally {
      await affectedSetGate.query('ROLLBACK').catch(() => undefined);
      affectedSetGate.release();
      if (affectedSetRetirement) await affectedSetRetirement.catch(() => undefined);
    }

    const raceIntegrityBefore = await readRaceIntegrity();
    const raceGate = await requiredMigrationPool().connect();
    await raceGate.query('BEGIN');
    await raceGate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    const equipmentLock = await raceGate.query<{ equipment_id: string }>(
      'SELECT equipment_id FROM physical.physical_port WHERE tenant_id=$1::uuid AND id=$2::uuid',
      [tenantId, connectedPortId],
    );
    expect(equipmentLock.rows[0]?.equipment_id).toBeDefined();
    const heldEquipmentLock = await raceGate.query<{ id: string }>(
      'SELECT id FROM physical.equipment WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE',
      [tenantId, equipmentLock.rows[0]?.equipment_id],
    );
    expect(heldEquipmentLock.rows).toHaveLength(1);
    const raceRequests = [
      fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': racingConnectionKey },
        body: JSON.stringify(terminationBody),
      }),
      fetch(`${api}/api/v1/tenants/${tenantId}/fiber/ports/${connectedPortId}/attributes`, {
        method: 'PATCH',
        headers: {
          ...ownerHeaders,
          'if-match': `"${currentPort.rowVersion}"`,
          'idempotency-key': racingAttributeKey,
        },
        body: JSON.stringify({ label: 'Concurrent D05 attribute update' }),
      }),
      retirementRequest(),
    ];
    let blockedLocks = 0;
    let lockGraph: Array<{
      locktype: string;
      mode: string;
      relation: string | null;
      transactionid: string | null;
      pid: number;
      blocking_pids: number[];
      query: string;
    }> = [];
    try {
      for (let attempt = 0; attempt < 250 && blockedLocks === 0; attempt += 1) {
        const waiting = await raceGate.query<{
          locktype: string;
          mode: string;
          relation: string | null;
          transactionid: string | null;
          pid: number;
          blocking_pids: number[];
          query: string;
        }>(
          `SELECT locktype,mode,
                  CASE WHEN relation IS NULL THEN NULL ELSE relation::regclass::text END AS relation,
                  transactionid::text,pid,pg_catalog.pg_blocking_pids(pid) AS blocking_pids
            FROM pg_catalog.pg_locks
            WHERE NOT granted AND database=(SELECT oid FROM pg_catalog.pg_database
              WHERE datname=current_database()) AND relation='physical.equipment'::regclass
              AND pid<>pg_backend_pid()
            ORDER BY locktype,mode,pid`,
        );
        lockGraph = waiting.rows;
        blockedLocks = lockGraph.length;
        if (blockedLocks === 0) await new Promise((resolve) => setTimeout(resolve, 20));
      }
    } finally {
      await raceGate.query('COMMIT').catch(() => undefined);
      raceGate.release();
    }
    const [racingConnectionResponse, racingAttributeResponse, firstRetirementResponse] =
      await Promise.all(raceRequests);
    expect(blockedLocks).toBeGreaterThan(0);
    console.info(`[P02 D04/D05 lock graph] ${JSON.stringify(lockGraph)}`);
    expect([201, 404, 409, 412]).toContain(racingConnectionResponse.status);
    expect([200, 404, 409, 412]).toContain(racingAttributeResponse.status);
    let coordinatedPortRetirement = firstRetirementResponse;
    // A concurrent mutation may expand the preflight set; retry only that safe 412.
    if (coordinatedPortRetirement.status === 412) {
      coordinatedPortRetirement = await retirementRequest();
    }
    if (coordinatedPortRetirement.status !== 200) {
      throw new Error(
        `Coordinated port retirement failed (${coordinatedPortRetirement.status}): ${await coordinatedPortRetirement.text()}`,
      );
    }
    const retiredConnectivity = (await coordinatedPortRetirement.json()) as {
      port: { lifecycle: string; rowVersion: number };
      closedClaimIds: string[];
      closedSplitterGroupIds: string[];
    };
    expect(retiredConnectivity.port).toMatchObject({
      lifecycle: 'RETIRED',
      rowVersion: currentPort.rowVersion + 1 + (racingAttributeResponse.status === 200 ? 1 : 0),
    });
    const raceIntegrityAfter = await readRaceIntegrity();
    expect(raceIntegrityAfter).toMatchObject({
      active_claims: 0,
      active_assignments: 0,
      current_snapshots: 1,
      snapshots_valid: true,
      race_idempotency_count:
        1 +
        (racingConnectionResponse.status === 201 ? 1 : 0) +
        (racingAttributeResponse.status === 200 ? 1 : 0),
    });
    expect(raceIntegrityAfter.audit_count).toBeGreaterThan(raceIntegrityBefore.audit_count);
    expect(raceIntegrityAfter.outbox_count).toBeGreaterThan(raceIntegrityBefore.outbox_count);
    const reversePatchKeys = [
      `p02-reverse-order-patch-a-${randomUUID()}`,
      `p02-reverse-order-patch-b-${randomUUID()}`,
    ] as const;
    const reverseLockRacePortIds = [splitterPorts[2]?.portId, lockRaceActivePort.portId] as const;
    if (!reverseLockRacePortIds[0])
      throw new Error('Splitter output for lock-order race is missing');
    const reverseLockRacePortResponses = await Promise.all(
      reverseLockRacePortIds.map((portId) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/ports/${portId}`, {
          headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` },
        }),
      ),
    );
    for (const response of reverseLockRacePortResponses) expect(response.status).toBe(200);
    const reverseLockRacePorts = await Promise.all(
      reverseLockRacePortResponses.map(
        async (response) => (await response.json()) as { portId: string; rowVersion: number },
      ),
    );
    const lockRaceMapPortResponses = await Promise.all(
      [lockRaceActivePort.portId, lockRaceOutputPort.portId].map((portId) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/ports/${portId}`, {
          headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` },
        }),
      ),
    );
    for (const response of lockRaceMapPortResponses) expect(response.status).toBe(200);
    const lockRaceMapPorts = await Promise.all(
      lockRaceMapPortResponses.map(
        async (response) => (await response.json()) as { portId: string; rowVersion: number },
      ),
    );
    const reversePatchForwardBody = {
      claimKind: 'PATCH',
      endpointA: {
        kind: 'D04_PORT',
        id: reverseLockRacePorts[0]?.portId,
        version: reverseLockRacePorts[0]?.rowVersion,
      },
      endpointB: {
        kind: 'D04_PORT',
        id: reverseLockRacePorts[1]?.portId,
        version: reverseLockRacePorts[1]?.rowVersion,
      },
      metadata: { patchIdentifier: `reverse-order-${randomUUID()}` },
    };
    const reversePatchReverseBody = {
      claimKind: 'PATCH',
      endpointA: reversePatchForwardBody.endpointB,
      endpointB: reversePatchForwardBody.endpointA,
      metadata: reversePatchForwardBody.metadata,
    };
    const reverseSplitterVersionKey = `p02-reverse-lock-splitter-version-${randomUUID()}`;
    const reverseSplitterVersionRequest = () =>
      fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps/${lockRaceSplitterMap.groupId}/versions`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${lockRaceMapRowVersion}"`,
            'idempotency-key': reverseSplitterVersionKey,
          },
          body: JSON.stringify({
            inputPort: {
              portId: lockRaceMapPorts[0]?.portId,
              portVersion: lockRaceMapPorts[0]?.rowVersion,
            },
            outputs: [
              {
                portId: lockRaceMapPorts[1]?.portId,
                portVersion: lockRaceMapPorts[1]?.rowVersion,
                position: 1,
              },
            ],
            declaredRatio: '1:1',
            declaredCapacity: 1,
          }),
        },
      );
    const readReversePatchState = async () => {
      const client = await requiredMigrationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const result = await client.query(
          `SELECT
             (SELECT count(DISTINCT c.id)::integer FROM fiber.connection_claim c
               JOIN fiber.connection_claim_endpoint a ON a.tenant_id=c.tenant_id AND a.claim_id=c.id AND a.role='A'
               JOIN fiber.connection_claim_endpoint b ON b.tenant_id=c.tenant_id AND b.claim_id=c.id AND b.role='B'
               JOIN fiber.endpoint_port_ref pa ON pa.tenant_id=a.tenant_id AND pa.endpoint_id=a.endpoint_id
               JOIN fiber.endpoint_port_ref pb ON pb.tenant_id=b.tenant_id AND pb.endpoint_id=b.endpoint_id
              WHERE c.tenant_id=$1::uuid AND c.claim_kind='PATCH' AND c.status='ACTIVE'
                AND a.valid_to IS NULL AND b.valid_to IS NULL
                AND ((pa.physical_port_id=$2::uuid AND pb.physical_port_id=$3::uuid) OR
                     (pa.physical_port_id=$3::uuid AND pb.physical_port_id=$2::uuid))) AS active_patch_claims,
             (SELECT count(*)::integer FROM infra.idempotency_record
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid
                 AND idempotency_key=ANY($4::text[])) AS idempotency_count,
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count`,
          [
            tenantId,
            reverseLockRacePortIds[0],
            reverseLockRacePortIds[1],
            [...reversePatchKeys, reverseSplitterVersionKey],
          ],
        );
        await client.query('COMMIT');
        return result.rows[0];
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    };
    const reversePatchStateBefore = await readReversePatchState();
    expect(new Set(reverseLockRacePortIds).size).toBe(2);
    expect(reversePatchStateBefore.active_patch_claims).toBe(0);
    const reverseLockGate = await requiredMigrationPool().connect();
    await reverseLockGate.query('BEGIN');
    await reverseLockGate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    const reverseGatePidResult = await reverseLockGate.query<{ pid: number }>(
      'SELECT pg_backend_pid() AS pid',
    );
    const reverseGatePid = reverseGatePidResult.rows[0]?.pid ?? -1;
    const reverseBarrierPortIds = [
      ...reverseLockRacePortIds,
      ...lockRaceMapPorts.map((port) => port.portId),
    ];
    const reverseEquipmentIds = await reverseLockGate.query<{ equipment_id: string }>(
      `SELECT DISTINCT equipment_id FROM physical.physical_port
        WHERE tenant_id=$1::uuid AND id=ANY($2::uuid[])
        ORDER BY equipment_id`,
      [tenantId, reverseBarrierPortIds],
    );
    expect(reverseEquipmentIds.rows.length).toBeGreaterThanOrEqual(2);
    const reverseEquipmentLocks = await reverseLockGate.query<{ id: string }>(
      `SELECT id FROM physical.equipment
        WHERE tenant_id=$1::uuid AND id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`,
      [tenantId, reverseEquipmentIds.rows.map((row) => row.equipment_id)],
    );
    expect(reverseEquipmentLocks.rows).toHaveLength(reverseEquipmentIds.rows.length);
    let reverseLockGraph: Array<{
      pid: number;
      blocking_pids: number[];
      query: string;
    }> = [];
    const reversePatchRequests: Array<Promise<Response>> = [];
    const observeReverseWaiters = async () => {
      const waiting = await requiredDiagnosticPool().query<{
        pid: number;
        blocking_pids: number[];
        query: string;
      }>(
        `WITH RECURSIVE roots AS (
           SELECT a.pid,a.query FROM pg_catalog.pg_stat_activity a
            WHERE a.state='active' AND a.query LIKE '%fiber.%'
              AND (a.query LIKE '%fiber.create_connection%' OR
                   a.query LIKE '%fiber.replace_splitter_map_version%')
         ), wait_chain(root_pid,query,blocker_pid,depth,path) AS (
           SELECT r.pid,r.query,b.pid,1,ARRAY[r.pid,b.pid]
             FROM roots r CROSS JOIN LATERAL unnest(pg_catalog.pg_blocking_pids(r.pid)) b(pid)
           UNION ALL
           SELECT w.root_pid,w.query,b.pid,w.depth+1,w.path||b.pid
             FROM wait_chain w
             CROSS JOIN LATERAL unnest(pg_catalog.pg_blocking_pids(w.blocker_pid)) b(pid)
            WHERE w.depth<8 AND NOT b.pid=ANY(w.path)
         )
         SELECT root_pid AS pid,query,
                array_agg(DISTINCT blocker_pid ORDER BY blocker_pid) AS blocking_pids
           FROM wait_chain GROUP BY root_pid,query ORDER BY root_pid`,
      );
      reverseLockGraph = [
        ...new Map(
          [...reverseLockGraph, ...waiting.rows].map((entry) => [entry.pid, entry]),
        ).values(),
      ];
    };
    const reverseSplitterVersionPromise = reverseSplitterVersionRequest();
    try {
      for (
        let attempt = 0;
        attempt < 250 &&
        !reverseLockGraph.some((entry) =>
          entry.query.includes('fiber.replace_splitter_map_version'),
        );
        attempt += 1
      ) {
        await observeReverseWaiters();
        if (
          !reverseLockGraph.some((entry) =>
            entry.query.includes('fiber.replace_splitter_map_version'),
          )
        ) {
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
      }
      reversePatchRequests.push(
        fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': reversePatchKeys[0] },
          body: JSON.stringify(reversePatchForwardBody),
        }),
        fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': reversePatchKeys[1] },
          body: JSON.stringify(reversePatchReverseBody),
        }),
      );
      for (let attempt = 0; attempt < 250; attempt += 1) {
        await observeReverseWaiters();
        if (reverseLockGraph.some((entry) => entry.query.includes('fiber.create_connection')))
          break;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      reversePatchRequests.push(reverseSplitterVersionPromise);
    } finally {
      const release = await reverseLockGate.query('COMMIT').catch(() => undefined);
      console.info(
        `[P02 T51 reverse API gate release] ${JSON.stringify(release?.command ?? 'not-started')}`,
      );
      reverseLockGate.release();
    }
    const [
      reversePatchResponseForward,
      reversePatchResponseReverse,
      reverseSplitterVersionResponse,
    ] = await Promise.all(reversePatchRequests);
    console.info('[P02 T51 progress] reverse patch requests resolved');
    expect(reverseLockGraph.length).toBeGreaterThan(0);
    console.info(`[P02 reverse-order D04 lock graph] ${JSON.stringify(reverseLockGraph)}`);
    expect(
      reverseLockGraph.some((entry) => entry.query.includes('fiber.replace_splitter_map_version')),
    ).toBe(true);
    expect(reverseLockGraph.every((entry) => entry.blocking_pids.includes(reverseGatePid))).toBe(
      true,
    );
    expect(reverseLockGraph.some((entry) => entry.query.includes('fiber.create_connection'))).toBe(
      true,
    );
    expect(
      reverseLockGraph.some((entry) => entry.query.includes('fiber.replace_splitter_map_version')),
    ).toBe(true);
    const reversePatchStatuses = [
      reversePatchResponseForward.status,
      reversePatchResponseReverse.status,
    ].sort();
    expect([
      [201, 409],
      [201, 412],
    ]).toContainEqual(reversePatchStatuses);
    expect(reverseSplitterVersionResponse.status).toBe(200);
    const reversePatchStateAfter = await readReversePatchState();
    expect(reversePatchStateAfter).toMatchObject({
      active_patch_claims: 1,
      idempotency_count: 2,
    });
    expect(reversePatchStateAfter.audit_count).toBeGreaterThan(reversePatchStateBefore.audit_count);
    expect(reversePatchStateAfter.outbox_count).toBeGreaterThan(
      reversePatchStateBefore.outbox_count,
    );
    console.info('[P02 T51 progress] reverse patch state validated');
    if (racingConnectionResponse.status === 201) {
      const racingConnection = (await racingConnectionResponse.json()) as { claimId: string };
      expect(retiredConnectivity.closedClaimIds).toContain(racingConnection.claimId);
    }
    expect(retiredConnectivity.closedSplitterGroupIds).toContain(splitterMap.groupId);
    const historicalAfterRetirementResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${historicalTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(historicalAfterRetirementResponse.status).toBe(200);
    const historicalAfterRetirement = (await historicalAfterRetirementResponse.json()) as {
      status: string;
      segments: Array<{
        toD04Snapshot?: { portRowVersion: number; payload: { port: { lifecycle: string } } };
      }>;
    };
    expect(historicalAfterRetirement.status).toBe('COMPLETE');
    expect(historicalAfterRetirement.segments).toContainEqual(
      expect.objectContaining({
        toD04Snapshot: expect.objectContaining({
          payload: expect.objectContaining({
            port: expect.objectContaining({ lifecycle: 'ACTIVE' }),
          }),
        }),
      }),
    );
    console.info('[P02 T51 progress] historical trace after earlier retirement validated');

    const directPortAttributeUpdate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${splitterPorts[0]?.portId}`,
      {
        method: 'PATCH',
        headers: {
          ...ownerHeaders,
          'if-match': `"${currentSplitterPorts[0]?.rowVersion}"`,
        },
        body: JSON.stringify({ label: 'Uncoordinated D04 edit' }),
      },
    );
    expect(directPortAttributeUpdate.status).toBe(404);
    const splitterEquipmentCurrentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${splitterEquipment.equipmentId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(splitterEquipmentCurrentResponse.status).toBe(200);
    const splitterEquipmentCurrent = (await splitterEquipmentCurrentResponse.json()) as {
      rowVersion: number;
    };
    const directEquipmentAttributeUpdate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${splitterEquipment.equipmentId}`,
      {
        method: 'PATCH',
        headers: {
          ...ownerHeaders,
          'if-match': `"${splitterEquipmentCurrent.rowVersion}"`,
        },
        body: JSON.stringify({ displayName: 'Uncoordinated equipment edit' }),
      },
    );
    expect(directEquipmentAttributeUpdate.status).toBe(404);
    const t21EquipmentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(t21EquipmentResponse.status).toBe(200);
    const t21Equipment = (await t21EquipmentResponse.json()) as { rowVersion: number };
    const t21PortResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${lockRaceActivePort.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(t21PortResponse.status).toBe(200);
    const t21Port = (await t21PortResponse.json()) as { rowVersion: number };
    const directEquipmentLifecycle = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t21Equipment.rowVersion}"`,
          'idempotency-key': `p02-t21-direct-equipment-lifecycle-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect([404, 409]).toContain(directEquipmentLifecycle.status);
    const directEquipmentRemoval = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/removal`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t21Equipment.rowVersion}"`,
          'idempotency-key': `p02-t21-direct-equipment-remove-${randomUUID()}`,
        },
        body: JSON.stringify({ reason: 'P02-T21 bypass test' }),
      },
    );
    expect([404, 409]).toContain(directEquipmentRemoval.status);
    const t21RelocationLocationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-t21-location-${randomUUID()}` },
        body: JSON.stringify({
          locationCode: `t21-${randomUUID().slice(0, 8)}`,
          name: 'T21 relocation location',
          kind: 'ROOM',
        }),
      },
    );
    expect(t21RelocationLocationResponse.status).toBe(201);
    const t21RelocationLocation = (await t21RelocationLocationResponse.json()) as {
      locationId: string;
    };
    const directEquipmentMove = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/installations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t21Equipment.rowVersion}"`,
          'idempotency-key': `p02-t21-direct-equipment-move-${randomUUID()}`,
        },
        body: JSON.stringify({
          locationId: t21RelocationLocation.locationId,
          reason: 'P02-T21 uncoordinated relocation attempt',
        }),
      },
    );
    expect([404, 409]).toContain(directEquipmentMove.status);
    const directEquipmentReplacement = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${lockRaceEquipment.equipmentId}/replacement`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t21Equipment.rowVersion}"`,
          'idempotency-key': `p02-t21-direct-equipment-replace-${randomUUID()}`,
        },
        body: JSON.stringify({
          typeKey: 'SPLITTER',
          displayName: 'Uncoordinated replacement attempt',
          reason: 'P02-T21 bypass test',
        }),
      },
    );
    expect([404, 409]).toContain(directEquipmentReplacement.status);
    const directPortLifecycle = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${lockRaceActivePort.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t21Port.rowVersion}"`,
          'idempotency-key': `p02-t21-direct-port-lifecycle-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect([404, 409]).toContain(directPortLifecycle.status);
    const directPortReplacement = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${lockRaceActivePort.portId}/replacement`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${t21Port.rowVersion}"`,
          'idempotency-key': `p02-t21-direct-port-replace-${randomUUID()}`,
        },
        body: JSON.stringify({
          equipmentId: lockRaceEquipment.equipmentId,
          portKey: `t21-${randomUUID().slice(0, 8)}`,
          label: 'Uncoordinated port replacement attempt',
          portType: 'OPTICAL',
          reason: 'P02-T21 bypass test',
        }),
      },
    );
    expect([404, 409]).toContain(directPortReplacement.status);
    const directOwnerClient = await requiredDiagnosticPool().connect();
    try {
      await directOwnerClient.query('BEGIN');
      await directOwnerClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await directOwnerClient.query("SELECT set_config('app.principal_id',$1,true)", [
        principals.owner,
      ]);
      await directOwnerClient.query('SET LOCAL ROLE fm_d04_command_owner');
      await expect(
        directOwnerClient.query(
          `SELECT physical.coordinated_equipment_installation(
             $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,NULL,'REMOVE',$6::uuid,$7::bytea,
             $8,$9::bytea,NULL,NULL,'P02-T21 direct owner bypass')`,
          [
            tenantId,
            principals.owner,
            `p02-t21-direct-owner-${randomUUID()}`,
            lockRaceEquipment.equipmentId,
            t21Equipment.rowVersion,
            randomUUID(),
            createHash('sha256').update('P02-T21 clearance hash').digest(),
            `p02-t21-direct-owner-key-${randomUUID()}`,
            createHash('sha256').update('P02-T21 direct removal').digest(),
          ],
        ),
      ).rejects.toMatchObject({ code: '42501' });
    } finally {
      await directOwnerClient.query('ROLLBACK').catch(() => undefined);
      directOwnerClient.release();
    }
    const readT23PortState = async (portId: string, key: string) =>
      (
        await requiredDiagnosticPool().query(
          `SELECT
             (SELECT to_jsonb(p) FROM physical.physical_port p
               WHERE p.tenant_id=$1::uuid AND p.id=$2::uuid) AS port,
             (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.valid_from,s.id),'[]'::jsonb)
                FROM fiber.d04_reference_snapshot s
               WHERE s.tenant_id=$1::uuid AND s.physical_port_id=$2::uuid) AS snapshots,
             (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]'::jsonb)
                FROM fiber.splitter_port_assignment a
               WHERE a.tenant_id=$1::uuid AND a.physical_port_id=$2::uuid) AS assignments,
             (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.id),'[]'::jsonb)
                FROM fiber.connection_claim c
                JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
                JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
               WHERE c.tenant_id=$1::uuid AND pr.physical_port_id=$2::uuid) AS claims,
             (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.clearance_id),'[]'::jsonb)
                FROM physical.connectivity_clearance c
               WHERE c.tenant_id=$1::uuid AND c.target_kind='PORT' AND c.target_id=$2::uuid) AS clearances,
             (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.shard_id),'[]'::jsonb)
                FROM fiber.topology_revision_shard r
               WHERE r.tenant_id=$1::uuid) AS revisions,
             (SELECT count(*)::integer FROM audit.audit_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
             (SELECT count(*)::integer FROM infra.idempotency_record
               WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND idempotency_key=$3) AS idempotency_rows`,
          [tenantId, portId, key],
        )
      ).rows[0];
    let t23PortCurrentVersion = t21Port.rowVersion;
    const t23PortFailureCases = [
      {
        name: 'outbox',
        owner: 'fm_infra_api_owner' as const,
        revoke:
          'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
        grant:
          'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
      },
      {
        name: 'audit',
        owner: 'fm_d11_append_owner' as const,
        revoke:
          'REVOKE EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) FROM fm_d05_command_owner',
        grant:
          'GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) TO fm_d05_command_owner',
      },
    ];
    for (const failureCase of t23PortFailureCases) {
      const key = `p02-t23-coordinated-port-${failureCase.name}-${randomUUID()}`;
      const attributeBody = { label: `T23 ${failureCase.name} retry` };
      const stateBefore = await readT23PortState(lockRaceOutputPort.portId, key);
      await executeAsP02Owner(failureCase.owner, failureCase.revoke);
      try {
        const failed = await fetch(
          `${api}/api/v1/tenants/${tenantId}/fiber/ports/${lockRaceOutputPort.portId}/attributes`,
          {
            method: 'PATCH',
            headers: {
              ...ownerHeaders,
              'if-match': `"${t23PortCurrentVersion}"`,
              'idempotency-key': key,
            },
            body: JSON.stringify(attributeBody),
          },
        );
        expect(failed.status).toBe(404);
        expect(await readT23PortState(lockRaceOutputPort.portId, key)).toEqual(stateBefore);
      } finally {
        await executeAsP02Owner(failureCase.owner, failureCase.grant);
      }
      const retry = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/ports/${lockRaceOutputPort.portId}/attributes`,
        {
          method: 'PATCH',
          headers: {
            ...ownerHeaders,
            'if-match': `"${t23PortCurrentVersion}"`,
            'idempotency-key': key,
          },
          body: JSON.stringify(attributeBody),
        },
      );
      expect(retry.status).toBe(200);
      t23PortCurrentVersion = ((await retry.json()) as { rowVersion: number }).rowVersion;
    }
    console.info(
      '[P02 T23 coordinated D04 audit/outbox rollback/retry]',
      JSON.stringify({
        auditFailureRolledBack: true,
        outboxFailureRolledBack: true,
        sameKeyRetries: 2,
      }),
    );
    const noAlternateChannels = await requiredDiagnosticPool().query<{
      d05_runtime_d04_dml: boolean;
      api_direct_coordinator: boolean;
    }>(
      `SELECT
         has_table_privilege('fm_d05_runtime','physical.physical_port','UPDATE') OR
         has_table_privilege('fm_d05_runtime','physical.equipment','UPDATE') AS d05_runtime_d04_dml,
         has_function_privilege('fm_api_login',
           'physical.coordinated_equipment_lifecycle(uuid,uuid,text,uuid,bigint,text,uuid,text,uuid,bytea)','EXECUTE')
           AS api_direct_coordinator`,
    );
    expect(noAlternateChannels.rows[0]).toEqual({
      d05_runtime_d04_dml: false,
      api_direct_coordinator: false,
    });
    console.info(
      '[P02 T21 D04 bypass matrix]',
      JSON.stringify({
        publicEquipmentChannels: [
          directEquipmentLifecycle.status,
          directEquipmentRemoval.status,
          directEquipmentMove.status,
          directEquipmentReplacement.status,
        ],
        publicPortChannels: [directPortLifecycle.status, directPortReplacement.status],
        directOwnerClearanceDenied: true,
        runtimeD04Dml: false,
        adminImportScheduledBulk: 'no Phase 02 channels implemented; D09 import/export excluded',
      }),
    );
    console.info('[P02 T51 progress] direct D04 lifecycle bypasses denied');
    const directAttributeClient = await requiredMigrationPool().connect();
    try {
      await directAttributeClient.query('BEGIN');
      await directAttributeClient.query('SET LOCAL ROLE fm_d04_command_owner');
      await directAttributeClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await expect(
        directAttributeClient.query(
          `UPDATE physical.physical_port SET label='Uncoordinated D04 SQL edit'
            WHERE tenant_id=$1::uuid AND id=$2::uuid`,
          [tenantId, splitterPorts[0]?.portId],
        ),
      ).rejects.toMatchObject({ code: '42501' });
    } finally {
      await directAttributeClient.query('ROLLBACK').catch(() => undefined);
      directAttributeClient.release();
    }
    const mismatchedAssignmentFixture = await requiredDiagnosticPool().query<{
      current_version_id: string;
      foreign_wrapper_endpoint_id: string;
      port_row_version: number;
    }>(
      `SELECT g.current_version_id,
              (SELECT endpoint_id FROM fiber.endpoint_port_ref
                WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid) AS foreign_wrapper_endpoint_id,
              (SELECT row_version FROM physical.physical_port
                WHERE tenant_id=$1::uuid AND id=$3::uuid) AS port_row_version
         FROM fiber.splitter_map_group g
        WHERE g.tenant_id=$1::uuid AND g.id=$4::uuid`,
      [tenantId, lockRaceActivePort.portId, connectedPortId, lockRaceSplitterMap.groupId],
    );
    const mismatchFixture = mismatchedAssignmentFixture.rows[0];
    if (
      !mismatchFixture?.current_version_id ||
      !mismatchFixture.foreign_wrapper_endpoint_id ||
      !mismatchFixture.port_row_version
    ) {
      throw new Error('T58 mismatched-wrapper database fixture is incomplete');
    }
    const mismatchedWrapperClient = await requiredDiagnosticPool().connect();
    try {
      await mismatchedWrapperClient.query('BEGIN');
      await mismatchedWrapperClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const mismatch = await mismatchedWrapperClient
        .query(
          `INSERT INTO fiber.splitter_port_assignment(
             tenant_id,group_id,version_id,endpoint_id,physical_port_id,assignment_role,
             output_position,d04_port_row_version,valid_from)
           VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid,'OUTPUT',2,$6::bigint,clock_timestamp())`,
          [
            tenantId,
            lockRaceSplitterMap.groupId,
            mismatchFixture.current_version_id,
            mismatchFixture.foreign_wrapper_endpoint_id,
            connectedPortId,
            mismatchFixture.port_row_version,
          ],
        )
        .then(() => undefined)
        .catch((error: unknown) => error);
      expect(mismatch).toMatchObject({
        code: '23503',
        constraint: 'splitter_port_assignment_tenant_id_endpoint_id_physical_po_fkey',
      });
    } finally {
      await mismatchedWrapperClient.query('ROLLBACK').catch(() => undefined);
      mismatchedWrapperClient.release();
    }
    console.info(
      '[P02 T58 mismatched splitter wrapper]',
      'composite typed endpoint FK rejected mismatch',
    );

    const firstEnd = inventory.tubes[0]?.strands[0]?.ends[0];
    const secondEnd = inventory.tubes[0]?.strands[1]?.ends[0];
    if (!firstEnd || !secondEnd) throw new Error('Inventory response omitted strand ends');
    const patchBody = {
      claimKind: 'PATCH',
      endpointA: { kind: 'STRAND_END', id: firstEnd.strandEndId },
      endpointB: { kind: 'STRAND_END', id: secondEnd.strandEndId },
      metadata: { patchIdentifier: 'P02-test-jumper', provenance: { source: 'integration' } },
    };
    const patchKey = `p02-connection-${randomUUID()}`;
    const patchResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': patchKey },
      body: JSON.stringify(patchBody),
    });
    if (patchResponse.status !== 201) {
      throw new Error(
        `Patch creation failed (${patchResponse.status}): ${await patchResponse.text()}`,
      );
    }
    const patch = (await patchResponse.json()) as {
      claimId: string;
      version: number;
      status: string;
    };
    expect(patch).toMatchObject({ version: 1, status: 'ACTIVE' });
    const patchTopologyRows = await requiredDiagnosticPool().query<{
      patch_edges: number;
      claim_endpoints: number;
      strand_end_references: number;
      d04_port_references: number;
    }>(
      `SELECT
         (SELECT count(*)::integer FROM fiber.patch
           WHERE tenant_id=$1::uuid AND claim_id=$2::uuid) AS patch_edges,
         (SELECT count(*)::integer FROM fiber.connection_claim_endpoint
           WHERE tenant_id=$1::uuid AND claim_id=$2::uuid AND valid_to IS NULL) AS claim_endpoints,
         (SELECT count(*)::integer FROM fiber.endpoint_strand_end_ref
           WHERE tenant_id=$1::uuid AND strand_end_id=ANY($3::uuid[])) AS strand_end_references,
         (SELECT count(*)::integer FROM fiber.endpoint_port_ref pr
           JOIN fiber.patch p ON p.tenant_id=pr.tenant_id
             AND pr.endpoint_id IN (p.endpoint_a_id,p.endpoint_b_id)
          WHERE p.tenant_id=$1::uuid AND p.claim_id=$2::uuid) AS d04_port_references`,
      [tenantId, patch.claimId, [firstEnd.strandEndId, secondEnd.strandEndId]],
    );
    expect(patchTopologyRows.rows[0]).toEqual({
      patch_edges: 1,
      claim_endpoints: 2,
      strand_end_references: 2,
      d04_port_references: 0,
    });
    const patchReplay = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': patchKey },
      body: JSON.stringify(patchBody),
    });
    expect(patchReplay.status).toBe(201);
    expect(((await patchReplay.json()) as { claimId: string }).claimId).toBe(patch.claimId);
    const duplicatePatch = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-duplicate-connection-${randomUUID()}` },
      body: JSON.stringify(patchBody),
    });
    expect(duplicatePatch.status).toBe(409);
    const invalidPatch = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-invalid-patch-${randomUUID()}` },
      body: JSON.stringify({ ...patchBody, claimKind: 'INVALID' }),
    });
    expect(invalidPatch.status).toBe(400);
    const closeKey = `p02-connection-close-${randomUUID()}`;
    const closePatch = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections/${patch.claimId}/close`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'if-match': '"1"', 'idempotency-key': closeKey },
      },
    );
    expect(closePatch.status).toBe(200);
    expect((await closePatch.json()) as { status: string; version: number }).toMatchObject({
      status: 'CLOSED',
      version: 2,
    });
    const closeReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections/${patch.claimId}/close`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'if-match': '"1"', 'idempotency-key': closeKey },
      },
    );
    expect(closeReplay.status).toBe(200);
    expect(((await closeReplay.json()) as { claimId: string }).claimId).toBe(patch.claimId);

    const predecessorStrand = inventory.tubes[0]?.strands[0];
    const tubeId = inventory.tubes[0]?.tubeId;
    if (!predecessorStrand || !tubeId)
      throw new Error('Inventory response omitted strand identities');
    const activeStrandPatchResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-active-strand-replacement-patch-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'PATCH',
          endpointA: { kind: 'STRAND_END', id: firstEnd.strandEndId },
          endpointB: { kind: 'STRAND_END', id: secondEnd.strandEndId },
          metadata: { patchIdentifier: 'active-strand-replacement-patch' },
        }),
      },
    );
    if (activeStrandPatchResponse.status !== 201) {
      throw new Error(
        `Active strand replacement patch failed (${activeStrandPatchResponse.status}): ${await activeStrandPatchResponse.text()}`,
      );
    }
    const activeStrandPatch = (await activeStrandPatchResponse.json()) as {
      claimId: string;
      validFrom: string;
    };
    const strandReplacementKey = `p02-strand-replace-${randomUUID()}`;
    const strandReplacementBody = {
      tubeId,
      strandNumber: '03',
      color: 'GREEN',
      fiberType: 'SINGLE_MODE',
      reason: 'Damaged strand replacement',
    };
    const editorImpactPreview = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/lifecycle-impact`,
      {
        method: 'POST',
        headers: {
          ...headers('editor'),
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'idempotency-key': `p02-editor-impact-preview-${randomUUID()}`,
        },
        body: JSON.stringify({}),
      },
    );
    expect(editorImpactPreview.status).toBe(404);
    const otherTenantImpactPreview = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/fiber/strands/${predecessorStrand.strandId}/lifecycle-impact`,
      {
        method: 'POST',
        headers: {
          ...headers('otherOwner'),
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'idempotency-key': `p02-cross-tenant-impact-preview-${randomUUID()}`,
        },
        body: JSON.stringify({}),
      },
    );
    expect(otherTenantImpactPreview.status).toBe(404);
    const ownerPreviewDeniedByTenant = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/fiber/strands/${predecessorStrand.strandId}/lifecycle-impact`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'idempotency-key': `p02-wrong-tenant-impact-preview-${randomUUID()}`,
        },
        body: JSON.stringify({}),
      },
    );
    expect(ownerPreviewDeniedByTenant.status).toBe(404);
    let strandImpact = await previewAndConfirmLifecycle(
      {
        operation: 'REPLACE_STRAND',
        targetKind: 'strand',
        targetId: predecessorStrand.strandId,
        targetVersion: predecessorStrand.rowVersion,
      },
      true,
    );
    expect(strandImpact.claimIds).toContain(activeStrandPatch.claimId);
    const editorMembership = await requiredDiagnosticPool().query<{
      id: string;
      row_version: string;
    }>(
      `SELECT id,row_version::text FROM access.membership
        WHERE tenant_id=$1::uuid AND principal_id=$2::uuid`,
      [tenantId, principals.editor],
    );
    const editorMembershipId = editorMembership.rows[0]?.id;
    const editorMembershipVersion = editorMembership.rows[0]?.row_version;
    if (!editorMembershipId || !editorMembershipVersion) {
      throw new Error('P02 lifecycle revocation fixture lacks the editor membership');
    }
    const elevateEditor = await fetch(
      `${api}/api/v1/tenants/${tenantId}/memberships/${editorMembershipId}/roles`,
      {
        method: 'PUT',
        headers: {
          ...ownerHeaders,
          'if-match': `"${editorMembershipVersion}"`,
        },
        body: JSON.stringify({ roleKeys: ['tenant_owner'] }),
      },
    );
    expect(elevateEditor.status).toBe(200);
    const elevatedMembership = (await elevateEditor.json()) as { rowVersion: number };
    const editorPreviewStart = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/lifecycle-impact`,
      {
        method: 'POST',
        headers: {
          ...headers('editor'),
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'idempotency-key': `p02-revocation-preview-${randomUUID()}`,
        },
        body: JSON.stringify({}),
      },
    );
    expect(editorPreviewStart.status).toBe(201);
    const editorPreviewSummary = (await editorPreviewStart.json()) as { previewId: string };
    const editorPreviewPath = `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${editorPreviewSummary.previewId}`;
    const editorPageResponse = await fetch(`${api}${editorPreviewPath}/claims`, {
      headers: headers('editor'),
    });
    expect(editorPageResponse.status).toBe(200);
    const editorPage = (await editorPageResponse.json()) as {
      pageNumber: number;
      pageDigest: string;
      pageReceipt: string;
    };
    const editorPageAck = await fetch(
      `${api}${editorPreviewPath}/pages/${editorPage.pageNumber}/acknowledge`,
      {
        method: 'POST',
        headers: {
          ...headers('editor'),
          'idempotency-key': `p02-revocation-ack-${randomUUID()}`,
        },
        body: JSON.stringify({
          pageDigest: editorPage.pageDigest,
          pageReceipt: editorPage.pageReceipt,
        }),
      },
    );
    expect(editorPageAck.status).toBe(200);
    const editorConfirmation = await fetch(`${api}${editorPreviewPath}/confirm`, {
      method: 'POST',
      headers: {
        ...headers('editor'),
        'idempotency-key': `p02-revocation-confirm-${randomUUID()}`,
      },
      body: JSON.stringify({ acknowledgeCompleteImpact: true }),
    });
    expect(editorConfirmation.status).toBe(200);
    const editorImpactToken = ((await editorConfirmation.json()) as { impactToken: string })
      .impactToken;
    const demoteEditor = await fetch(
      `${api}/api/v1/tenants/${tenantId}/memberships/${editorMembershipId}/roles`,
      {
        method: 'PUT',
        headers: { ...ownerHeaders, 'if-match': `"${elevatedMembership.rowVersion}"` },
        body: JSON.stringify({ roleKeys: ['tenant_editor'] }),
      },
    );
    expect(demoteEditor.status).toBe(200);
    const revokedPermissionExecution = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...headers('editor'),
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': editorImpactToken,
          'idempotency-key': `p02-revoked-lifecycle-permission-${randomUUID()}`,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    expect(revokedPermissionExecution.status).toBe(404);
    const revokedTokenState = await requiredDiagnosticPool().query<{
      status: string;
      consumed_at: Date | null;
    }>(
      `SELECT status,consumed_at FROM fiber.lifecycle_impact_preview
        WHERE tenant_id=$1::uuid AND preview_id=$2::uuid`,
      [tenantId, editorPreviewSummary.previewId],
    );
    expect(revokedTokenState.rows[0]).toEqual({ status: 'CONFIRMED', consumed_at: null });
    const staleClaimEndpoints = await requiredDiagnosticPool().query<{
      target_end_id: string;
      peer_end_id: string;
    }>(
      `SELECT
         (SELECT se.id::text FROM fiber.strand_end se
            JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
           WHERE se.tenant_id=$1::uuid AND s.id=$2::uuid AND s.status='ACTIVE'
             AND NOT EXISTS(SELECT 1 FROM fiber.connection_claim_endpoint ce
               JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id
                 AND sr.endpoint_id=ce.endpoint_id AND sr.strand_end_id=se.id
              WHERE ce.tenant_id=se.tenant_id AND ce.valid_to IS NULL)
           ORDER BY se.end_code LIMIT 1) AS target_end_id,
         (SELECT se.id::text FROM fiber.strand_end se
            JOIN fiber.strand s ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
           WHERE se.tenant_id=$1::uuid AND s.id<>$2::uuid AND s.status='ACTIVE'
             AND NOT EXISTS(SELECT 1 FROM fiber.connection_claim_endpoint ce
               JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id
                 AND sr.endpoint_id=ce.endpoint_id AND sr.strand_end_id=se.id
              WHERE ce.tenant_id=se.tenant_id AND ce.valid_to IS NULL)
           ORDER BY se.id LIMIT 1) AS peer_end_id`,
      [tenantId, predecessorStrand.strandId],
    );
    const staleTargetEndId = staleClaimEndpoints.rows[0]?.target_end_id;
    const stalePeerEndId = staleClaimEndpoints.rows[0]?.peer_end_id;
    if (!staleTargetEndId || !stalePeerEndId) {
      throw new Error('Stale-impact race fixture lacks free target and peer endpoints');
    }
    const tamperedImpactToken = `${strandImpact.token.slice(0, -1)}${strandImpact.token.endsWith('0') ? '1' : '0'}`;
    const tamperedStrandLifecycle = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': tamperedImpactToken,
          'idempotency-key': `p02-tampered-strand-token-${randomUUID()}`,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    expect(tamperedStrandLifecycle.status).toBe(404);
    const readStrandLifecycleState = async (
      idempotencyKey: string,
      claimId = activeStrandPatch.claimId,
    ) =>
      (
        await requiredDiagnosticPool().query(
          `SELECT
             (SELECT to_jsonb(s) FROM fiber.strand s
               WHERE s.tenant_id=$1::uuid AND s.id=$2::uuid) AS predecessor,
             (SELECT to_jsonb(c) FROM fiber.cable c
               WHERE c.tenant_id=$1::uuid AND c.id=$5::uuid) AS parent_cable,
             (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb)
                FROM fiber.strand s
               WHERE s.tenant_id=$1::uuid AND s.cable_id=$5::uuid) AS cable_strands,
             (SELECT to_jsonb(c) FROM fiber.connection_claim c
               WHERE c.tenant_id=$1::uuid AND c.id=$3::uuid) AS claim,
             (SELECT COALESCE(jsonb_agg(to_jsonb(ce) ORDER BY ce.endpoint_id),'[]'::jsonb)
                FROM fiber.connection_claim_endpoint ce
               WHERE ce.tenant_id=$1::uuid AND ce.claim_id=$3::uuid) AS claim_endpoints,
             (SELECT COALESCE(jsonb_agg(jsonb_build_object('id',e.id,'rowVersion',e.row_version)
                   ORDER BY e.id),'[]'::jsonb)
                FROM fiber.connection_endpoint e
                JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=e.tenant_id
                  AND ce.endpoint_id=e.id
               WHERE ce.tenant_id=$1::uuid AND ce.claim_id=$3::uuid) AS endpoint_versions,
             (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.shard_id),'[]'::jsonb)
                FROM fiber.topology_revision_shard r
               WHERE r.tenant_id=$1::uuid AND r.shard_id IN (
                 SELECT DISTINCT fiber.endpoint_revision_shard(ce.endpoint_id)
                   FROM fiber.connection_claim_endpoint ce
                  WHERE ce.tenant_id=$1::uuid AND ce.claim_id=$3::uuid)) AS revisions,
             (SELECT count(*)::integer FROM fiber.strand_replacement sr
               WHERE sr.tenant_id=$1::uuid AND sr.predecessor_strand_id=$2::uuid)
               AS replacement_count,
             (SELECT count(*)::integer FROM infra.idempotency_record i
               WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid
                 AND i.idempotency_key=$4) AS idempotency_count,
             (SELECT count(*)::integer FROM audit.audit_event a
               WHERE a.scope_kind='TENANT' AND a.scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event o
               WHERE o.scope_kind='TENANT' AND o.scope_id=$1::uuid
                 AND o.producer_domain='D05') AS outbox_count`,
          [tenantId, predecessorStrand.strandId, claimId, idempotencyKey, cable.cableId],
        )
      ).rows[0];
    const claimWriter = await requiredApplicationPool().connect();
    const claimRequestBody = {
      claimKind: 'PATCH',
      endpointA: { kind: 'STRAND_END', id: staleTargetEndId },
      endpointB: { kind: 'STRAND_END', id: stalePeerEndId },
      metadata: { patchIdentifier: 'inserted-during-lifecycle-review' },
    };
    const claimRequestKey = `p02-concurrent-post-preview-claim-${randomUUID()}`;
    await claimWriter.query('BEGIN');
    await claimWriter.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    await claimWriter.query("SELECT set_config('app.principal_id',$1,true)", [principals.owner]);
    await claimWriter.query('SET LOCAL ROLE fm_d05_runtime');
    const claimWriterPid =
      (await claimWriter.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]?.pid ??
      -1;
    const claimInsert = await claimWriter.query<{ claim_id: string }>(
      `SELECT (fiber.create_connection(
         $1::uuid,$2::uuid,$3,$4,$5::bytea,'PATCH','STRAND_END',$6::uuid,NULL,
         'STRAND_END',$7::uuid,NULL,$8::jsonb,NULL,NULL,ARRAY[]::uuid[]))->>'claimId' AS claim_id`,
      [
        tenantId,
        principals.owner,
        randomUUID(),
        claimRequestKey,
        createHash('sha256')
          .update(canonicalize(claimRequestBody) ?? '')
          .digest(),
        staleTargetEndId,
        stalePeerEndId,
        JSON.stringify(claimRequestBody.metadata),
      ],
    );
    const expandedClaimId = claimInsert.rows[0]?.claim_id;
    if (!expandedClaimId) throw new Error('Concurrent claim writer did not return its claim ID');
    const staleExecutionKey = `p02-stale-impact-execution-${randomUUID()}`;
    const staleImpactPromise = fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': strandImpact.token,
          'idempotency-key': staleExecutionKey,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    let lifecycleWaitedOnClaimWriter = false;
    for (let attempt = 0; attempt < 200; attempt += 1) {
      const wait = await requiredDiagnosticPool().query<{ pid: number }>(
        `SELECT a.pid FROM pg_catalog.pg_stat_activity a
          WHERE a.datname=current_database() AND a.wait_event_type='Lock'
            AND position('fiber.replace_strand' IN a.query)>0
            AND $1::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))
          LIMIT 1`,
        [claimWriterPid],
      );
      if (wait.rows.length > 0) {
        lifecycleWaitedOnClaimWriter = true;
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    try {
      expect(lifecycleWaitedOnClaimWriter).toBe(true);
    } finally {
      await claimWriter.query('COMMIT');
      claimWriter.release();
    }
    const staleImpactExecution = await staleImpactPromise;
    expect(staleImpactExecution.status).toBe(412);
    expect(await staleImpactExecution.json()).toMatchObject({ code: 'SERVICE_IMPACT_CHANGED' });
    const stateAfterStaleExecution = await readStrandLifecycleState(
      staleExecutionKey,
      expandedClaimId,
    );
    expect(stateAfterStaleExecution?.claim).toMatchObject({ status: 'ACTIVE', valid_to: null });
    expect(stateAfterStaleExecution?.replacement_count).toBe(0);
    expect(stateAfterStaleExecution?.idempotency_count).toBe(0);
    strandImpact = await previewAndConfirmLifecycle({
      operation: 'REPLACE_STRAND',
      targetKind: 'strand',
      targetId: predecessorStrand.strandId,
      targetVersion: predecessorStrand.rowVersion,
    });
    expect(strandImpact.claimIds).toContain(expandedClaimId);
    const strandLifecycleBefore = await readStrandLifecycleState(
      strandReplacementKey,
      expandedClaimId,
    );
    const editorStrandReplacement = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...headers('editor'),
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': strandImpact.token,
          'idempotency-key': `p02-editor-strand-replace-${randomUUID()}`,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    expect(editorStrandReplacement.status).toBe(404);
    expect(await readStrandLifecycleState(strandReplacementKey, expandedClaimId)).toEqual(
      strandLifecycleBefore,
    );
    const crossTenantStrandReplacement = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...headers('otherOwner'),
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': strandImpact.token,
          'idempotency-key': `p02-cross-tenant-strand-replace-${randomUUID()}`,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    expect(crossTenantStrandReplacement.status).toBe(404);
    expect(await readStrandLifecycleState(strandReplacementKey, expandedClaimId)).toEqual(
      strandLifecycleBefore,
    );
    await executeAsP02Owner(
      'fm_infra_api_owner',
      'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
    );
    let failedStrandLifecycleStatus = 0;
    try {
      const failedStrandReplacement = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${predecessorStrand.rowVersion}"`,
            'if-service-impact-match': strandImpact.token,
            'idempotency-key': strandReplacementKey,
          },
          body: JSON.stringify(strandReplacementBody),
        },
      );
      failedStrandLifecycleStatus = failedStrandReplacement.status;
      expect(failedStrandLifecycleStatus).toBe(404);
      expect(await readStrandLifecycleState(strandReplacementKey, expandedClaimId)).toEqual(
        strandLifecycleBefore,
      );
    } finally {
      await executeAsP02Owner(
        'fm_infra_api_owner',
        'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
      );
    }
    const strandReplacement = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': strandImpact.token,
          'idempotency-key': strandReplacementKey,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    if (strandReplacement.status !== 201) {
      throw new Error(
        `Strand replacement failed (${strandReplacement.status}): ${await strandReplacement.text()}`,
      );
    }
    console.info(
      '[P02 ADR-27 lifecycle rollback and permission]',
      JSON.stringify({
        editorStatus: editorStrandReplacement.status,
        injectedOutboxFailureStatus: failedStrandLifecycleStatus,
        sameKeyRetryStatus: strandReplacement.status,
      }),
    );
    const strandReplacementResult = (await strandReplacement.json()) as {
      predecessorStrandId: string;
      strand: {
        strandId: string;
        rowVersion: number;
        status: string;
        predecessorStrandId?: string;
        ends: unknown[];
      };
      closedClaimIds: string[];
    };
    expect(strandReplacementResult.predecessorStrandId).toBe(predecessorStrand.strandId);
    expect(strandReplacementResult.strand.strandId).not.toBe(predecessorStrand.strandId);
    expect(strandReplacementResult.strand.predecessorStrandId).toBe(predecessorStrand.strandId);
    expect(strandReplacementResult.strand.ends).toHaveLength(2);
    expect(strandReplacementResult.closedClaimIds).toContain(activeStrandPatch.claimId);
    expect(strandReplacementResult.closedClaimIds).toContain(expandedClaimId);
    const strandClaimHistory = await requiredDiagnosticPool().query<{
      status: string;
      version: number;
      valid_from: Date;
      valid_to: Date | null;
      endpoint_count: number;
      closed_endpoint_count: number;
    }>(
      `SELECT c.status,c.version,c.valid_from,c.valid_to,
              count(ce.endpoint_id)::integer AS endpoint_count,
              count(ce.endpoint_id) FILTER (WHERE ce.valid_to=c.valid_to)::integer AS closed_endpoint_count
         FROM fiber.connection_claim c JOIN fiber.connection_claim_endpoint ce
           ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
        WHERE c.tenant_id=$1::uuid AND c.id=$2::uuid
        GROUP BY c.tenant_id,c.id,c.status,c.version,c.valid_to`,
      [tenantId, activeStrandPatch.claimId],
    );
    expect(strandClaimHistory.rows[0]).toMatchObject({
      status: 'CLOSED',
      version: '2',
      endpoint_count: 2,
      closed_endpoint_count: 2,
    });
    expect(strandClaimHistory.rows[0]?.valid_to).not.toBeNull();
    expect(strandClaimHistory.rows[0]?.valid_to?.getTime()).toBeGreaterThan(
      strandClaimHistory.rows[0]?.valid_from.getTime() ?? 0,
    );
    const newStrandEndIds = (
      strandReplacementResult.strand.ends as Array<{
        strandEndId: string;
      }>
    ).map((end) => end.strandEndId);
    const newStrandEndpointRefs = await requiredDiagnosticPool().query<{ count: number }>(
      `SELECT count(*)::integer AS count FROM fiber.endpoint_strand_end_ref
        WHERE tenant_id=$1::uuid AND strand_end_id=ANY($2::uuid[])`,
      [tenantId, newStrandEndIds],
    );
    expect(newStrandEndpointRefs.rows[0]?.count).toBe(0);
    const historicalStrandTraceQuery = new URLSearchParams({
      startKind: 'STRAND_END',
      startId: firstEnd.strandEndId,
      direction: 'FORWARD',
      destinationKind: 'STRAND_END',
      destinationId: secondEnd.strandEndId,
      asOf: new Date(Date.parse(activeStrandPatch.validFrom) + 5).toISOString(),
    });
    const historicalStrandTrace = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${historicalStrandTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(historicalStrandTrace.status).toBe(200);
    const historicalStrandTraceBody = (await historicalStrandTrace.json()) as {
      status: string;
      segments: Array<{ edgeId: string }>;
    };
    expect(historicalStrandTraceBody.status).toBe('COMPLETE');
    expect(
      historicalStrandTraceBody.segments.some(
        (segment) => segment.edgeId === activeStrandPatch.claimId,
      ),
    ).toBe(true);
    const strandReplacementReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${predecessorStrand.rowVersion}"`,
          'if-service-impact-match': strandImpact.token,
          'idempotency-key': strandReplacementKey,
        },
        body: JSON.stringify(strandReplacementBody),
      },
    );
    expect(strandReplacementReplay.status).toBe(201);
    expect(
      ((await strandReplacementReplay.json()) as { strand: { strandId: string } }).strand.strandId,
    ).toBe(strandReplacementResult.strand.strandId);
    const retiredStrand = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${predecessorStrand.strandId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(
      (await retiredStrand.json()) as { status: string; successorStrandId: string },
    ).toMatchObject({
      status: 'RETIRED',
      successorStrandId: strandReplacementResult.strand.strandId,
    });

    const tubes = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/tubes`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(tubes.status).toBe(200);
    expect(((await tubes.json()) as { items: unknown[] }).items).toHaveLength(1);
    const strands = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/strands?limit=10`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(strands.status).toBe(200);
    expect(((await strands.json()) as { items: Array<{ ends: unknown[] }> }).items).toHaveLength(3);

    const staleUpdate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}`,
      {
        method: 'PATCH',
        headers: { ...ownerHeaders, 'if-match': '"1"' },
        body: JSON.stringify({ name: 'Stale update' }),
      },
    );
    expect(staleUpdate.status).toBe(412);

    const concurrentUpdates = await Promise.all(
      ['Concurrent edit A', 'Concurrent edit B'].map((name) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}`, {
          method: 'PATCH',
          headers: { ...ownerHeaders, 'if-match': '"3"' },
          body: JSON.stringify({ name }),
        }),
      ),
    );
    expect(concurrentUpdates.map((response) => response.status).sort()).toEqual([200, 412]);
    const duplicateInventory = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/inventory`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"4"',
          'idempotency-key': `p02-duplicate-${randomUUID()}`,
        },
        body: JSON.stringify({
          expectedCableVersion: 4,
          tubes: [{ tubeNumber: 'T01', strands: [{ strandNumber: '01' }] }],
        }),
      },
    );
    expect(duplicateInventory.status).toBe(409);
    const unchangedCable = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(((await unchangedCable.json()) as { rowVersion: number }).rowVersion).toBe(4);

    const bboxList = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables?bbox=-123,47,-122,48`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(bboxList.status).toBe(200);
    expect(
      ((await bboxList.json()) as { items: Array<{ cableId: string }> }).items.map(
        (item) => item.cableId,
      ),
    ).toContain(cable.cableId);

    const editorCable = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...headers('editor'), 'idempotency-key': `p02-editor-${randomUUID()}` },
      body: JSON.stringify({
        cableCode: `ED-${randomUUID().slice(0, 8)}`,
        name: 'Editor cable',
        cableType: 'DROP',
      }),
    });
    expect(editorCable.status).toBe(201);
    const editorResource = (await editorCable.json()) as { cableId: string; rowVersion: number };
    const editorRetire = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${editorResource.cableId}/retire`,
      {
        method: 'POST',
        headers: {
          ...headers('editor'),
          'if-match': `"${editorResource.rowVersion}"`,
          'idempotency-key': `p02-editor-retire-${randomUUID()}`,
        },
        body: JSON.stringify({ reason: 'Should be denied' }),
      },
    );
    expect(editorRetire.status).toBe(404);

    const freeCablePatchEnds = await requiredDiagnosticPool().query<{
      successor_end_id: string | null;
      peer_end_id: string | null;
    }>(
      `SELECT
         (SELECT se.id::text FROM fiber.strand_end se JOIN fiber.strand s
            ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
           WHERE se.tenant_id=$1::uuid AND s.id=$3::uuid AND s.status='ACTIVE'
             AND NOT EXISTS (SELECT 1 FROM fiber.connection_claim_endpoint ce
               JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id
                 AND sr.endpoint_id=ce.endpoint_id AND sr.strand_end_id=se.id
              WHERE ce.tenant_id=se.tenant_id AND ce.valid_to IS NULL)
           ORDER BY se.end_code LIMIT 1) AS successor_end_id,
         (SELECT se.id::text FROM fiber.strand_end se JOIN fiber.strand s
            ON s.tenant_id=se.tenant_id AND s.id=se.strand_id
           WHERE se.tenant_id=$1::uuid AND s.cable_id=$2::uuid AND s.id<>$3::uuid
             AND s.status='ACTIVE'
             AND NOT EXISTS (SELECT 1 FROM fiber.connection_claim_endpoint ce
               JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id
                 AND sr.endpoint_id=ce.endpoint_id AND sr.strand_end_id=se.id
              WHERE ce.tenant_id=se.tenant_id AND ce.valid_to IS NULL)
           ORDER BY s.id,se.end_code LIMIT 1) AS peer_end_id`,
      [tenantId, cable.cableId, strandReplacementResult.strand.strandId],
    );
    const successorCablePatchEnd = freeCablePatchEnds.rows[0]?.successor_end_id;
    const peerCablePatchEnd = freeCablePatchEnds.rows[0]?.peer_end_id;
    if (!successorCablePatchEnd || !peerCablePatchEnd) {
      throw new Error('Cable replacement fixture lacks two free strand-end endpoints');
    }
    const activeCablePatchResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-active-cable-replacement-patch-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'PATCH',
          endpointA: { kind: 'STRAND_END', id: successorCablePatchEnd },
          endpointB: { kind: 'STRAND_END', id: peerCablePatchEnd },
          metadata: { patchIdentifier: 'active-cable-replacement-patch' },
        }),
      },
    );
    if (activeCablePatchResponse.status !== 201) {
      throw new Error(
        `Active cable replacement patch failed (${activeCablePatchResponse.status}): ${await activeCablePatchResponse.text()}; ends=${JSON.stringify(freeCablePatchEnds.rows[0])}`,
      );
    }
    const activeCablePatch = (await activeCablePatchResponse.json()) as { claimId: string };

    const cableReplacementBody = {
      reason: 'M2 replacement workflow',
      successor: {
        cableCode: `FDR-R-${randomUUID().slice(0, 8)}`,
        name: 'North feeder successor',
        cableType: 'OUTSIDE_PLANT',
        route: cableBody.route,
        placeId: place.placeId,
        supportAssetId: support.supportAssetId,
        inventory: [
          { tubeNumber: 'T01', strands: [{ strandNumber: '01' }, { strandNumber: '02' }] },
        ],
      },
    };
    const readCableLifecycleState = async (
      predecessorCableId: string,
      claimId: string,
      idempotencyKey: string,
      previewId: string,
    ) =>
      (
        await requiredDiagnosticPool().query(
          `SELECT
             (SELECT to_jsonb(c) FROM fiber.cable c
               WHERE c.tenant_id=$1::uuid AND c.id=$2::uuid) AS predecessor,
             (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb)
                FROM fiber.strand s WHERE s.tenant_id=$1::uuid AND s.cable_id=$2::uuid) AS strands,
             (SELECT count(*)::integer FROM fiber.cable_replacement r
               WHERE r.tenant_id=$1::uuid AND r.predecessor_cable_id=$2::uuid) AS replacement_count,
             (SELECT to_jsonb(c) FROM fiber.connection_claim c
               WHERE c.tenant_id=$1::uuid AND c.id=$3::uuid) AS claim,
             (SELECT COALESCE(jsonb_agg(to_jsonb(ce) ORDER BY ce.role),'[]'::jsonb)
                FROM fiber.connection_claim_endpoint ce
               WHERE ce.tenant_id=$1::uuid AND ce.claim_id=$3::uuid) AS endpoints,
             (SELECT to_jsonb(p) FROM fiber.lifecycle_impact_preview p
               WHERE p.tenant_id=$1::uuid AND p.preview_id=$5::uuid) AS preview,
             (SELECT count(*)::integer FROM audit.audit_event a
               WHERE a.scope_kind='TENANT' AND a.scope_id=$1::uuid) AS audit_count,
             (SELECT count(*)::integer FROM infra.outbox_event o
               WHERE o.scope_kind='TENANT' AND o.scope_id=$1::uuid AND o.producer_domain='D05') AS outbox_count,
             (SELECT count(*)::integer FROM infra.idempotency_record i
               WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid
                 AND i.idempotency_key=$4) AS idempotency_count`,
          [tenantId, predecessorCableId, claimId, idempotencyKey, previewId],
        )
      ).rows[0];
    const cableImpact = await previewAndConfirmLifecycle({
      operation: 'REPLACE_CABLE',
      targetKind: 'cable',
      targetId: cable.cableId,
      targetVersion: 4,
    });
    expect(cableImpact.claimIds).toContain(activeCablePatch.claimId);
    const cableReplacementKey = `p02-replace-${randomUUID()}`;

    const cableReplacementBeforeFailure = await readCableLifecycleState(
      cable.cableId,
      activeCablePatch.claimId,
      cableReplacementKey,
      cableImpact.previewId,
    );
    await executeAsP02Owner(
      'fm_infra_api_owner',
      'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
    );
    try {
      const failedCableReplacement = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/replace`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': '"4"',
            'if-service-impact-match': cableImpact.token,
            'idempotency-key': cableReplacementKey,
          },
          body: JSON.stringify(cableReplacementBody),
        },
      );
      expect(failedCableReplacement.status).toBe(404);
      expect(
        await readCableLifecycleState(
          cable.cableId,
          activeCablePatch.claimId,
          cableReplacementKey,
          cableImpact.previewId,
        ),
      ).toEqual(cableReplacementBeforeFailure);
    } finally {
      await executeAsP02Owner(
        'fm_infra_api_owner',
        'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
      );
    }

    const replacement = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"4"',
          'if-service-impact-match': cableImpact.token,
          'idempotency-key': cableReplacementKey,
        },
        body: JSON.stringify(cableReplacementBody),
      },
    );
    expect(replacement.status).toBe(201);
    const replacementBody = (await replacement.json()) as {
      cable: { cableId: string; rowVersion: number; strandCount: number };
      predecessorCableId: string;
      closedClaimIds: string[];
      inventory: Array<{
        strands: Array<{ strandId: string; ends: Array<{ strandEndId: string }> }>;
      }>;
    };
    expect(replacementBody.predecessorCableId).toBe(cable.cableId);
    expect(replacementBody.cable.cableId).not.toBe(cable.cableId);
    expect(replacementBody.cable.strandCount).toBe(2);
    expect(replacementBody.closedClaimIds).toContain(activeCablePatch.claimId);
    const closedCablePatchState = await requiredDiagnosticPool().query<{
      status: string;
      valid_to: Date | null;
      claim_endpoints: number;
      closed_endpoints: number;
    }>(
      `SELECT c.status,c.valid_to,
              count(ce.endpoint_id)::integer AS claim_endpoints,
              count(ce.endpoint_id) FILTER (WHERE ce.valid_to=c.valid_to)::integer AS closed_endpoints
         FROM fiber.connection_claim c JOIN fiber.connection_claim_endpoint ce
           ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
        WHERE c.tenant_id=$1::uuid AND c.id=$2::uuid
        GROUP BY c.tenant_id,c.id,c.status,c.valid_to`,
      [tenantId, activeCablePatch.claimId],
    );
    expect(closedCablePatchState.rows[0]).toMatchObject({
      status: 'CLOSED',
      claim_endpoints: 2,
      closed_endpoints: 2,
    });
    expect(closedCablePatchState.rows[0]?.valid_to).not.toBeNull();
    const successorCableStrandEndIds = replacementBody.inventory.flatMap((tube) =>
      tube.strands.flatMap((strand) => strand.ends.map((end) => end.strandEndId)),
    );
    const successorCableClaimRefs = await requiredDiagnosticPool().query<{ count: number }>(
      `SELECT count(*)::integer AS count
         FROM fiber.connection_claim_endpoint ce
         JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id
           AND sr.endpoint_id=ce.endpoint_id
        WHERE ce.tenant_id=$1::uuid AND ce.valid_to IS NULL
          AND sr.strand_end_id=ANY($2::uuid[])`,
      [tenantId, successorCableStrandEndIds],
    );
    expect(successorCableClaimRefs.rows[0]?.count).toBe(0);
    const replacementReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"4"',
          'if-service-impact-match': cableImpact.token,
          'idempotency-key': cableReplacementKey,
        },
        body: JSON.stringify(cableReplacementBody),
      },
    );
    expect(replacementReplay.status).toBe(201);
    expect(await replacementReplay.json()).toEqual(replacementBody);
    await requiredDiagnosticPool().query(
      `UPDATE fiber.lifecycle_impact_preview SET token_expires_at=clock_timestamp()-interval '1 second'
        WHERE tenant_id=$1::uuid AND preview_id=$2::uuid`,
      [tenantId, cableImpact.previewId],
    );
    const expiredTokenReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"4"',
          'if-service-impact-match': cableImpact.token,
          'idempotency-key': cableReplacementKey,
        },
        body: JSON.stringify(cableReplacementBody),
      },
    );
    expect(expiredTokenReplay.status).toBe(201);
    expect(await expiredTokenReplay.json()).toEqual(replacementBody);
    const consumedTokenReuse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"4"',
          'if-service-impact-match': cableImpact.token,
          'idempotency-key': `p02-consumed-impact-reuse-${randomUUID()}`,
        },
        body: JSON.stringify(cableReplacementBody),
      },
    );
    expect(consumedTokenReuse.status).toBe(404);
    const predecessor = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(
      (await predecessor.json()) as { status: string; successorCableId: string },
    ).toMatchObject({
      status: 'RETIRED',
      successorCableId: replacementBody.cable.cableId,
    });
    const successorStrands = replacementBody.inventory[0]?.strands;
    const successorRetireEndA = successorStrands?.[0]?.ends[0];
    const successorRetireEndB = successorStrands?.[1]?.ends[0];
    if (!successorRetireEndA || !successorRetireEndB) {
      throw new Error('Cable replacement response omitted successor strand ends');
    }
    const activeRetireCablePatch = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-active-cable-retirement-patch-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'PATCH',
          endpointA: { kind: 'STRAND_END', id: successorRetireEndA.strandEndId },
          endpointB: { kind: 'STRAND_END', id: successorRetireEndB.strandEndId },
          metadata: { patchIdentifier: 'active-cable-retirement-patch' },
        }),
      },
    );
    expect(activeRetireCablePatch.status).toBe(201);
    const retireCablePatch = (await activeRetireCablePatch.json()) as { claimId: string };
    const successorCableCurrentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${replacementBody.cable.cableId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(successorCableCurrentResponse.status).toBe(200);
    const successorCableCurrent = (await successorCableCurrentResponse.json()) as {
      rowVersion: number;
    };
    const retirementImpact = await previewAndConfirmLifecycle({
      operation: 'RETIRE_CABLE',
      targetKind: 'cable',
      targetId: replacementBody.cable.cableId,
      targetVersion: successorCableCurrent.rowVersion,
    });
    expect(retirementImpact.claimIds).toContain(retireCablePatch.claimId);
    const cableRetirementKey = `p02-cable-retire-with-live-claim-${randomUUID()}`;
    const cableRetirementBeforeFailure = await readCableLifecycleState(
      replacementBody.cable.cableId,
      retireCablePatch.claimId,
      cableRetirementKey,
      retirementImpact.previewId,
    );
    await executeAsP02Owner(
      'fm_infra_api_owner',
      'REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d05_command_owner',
    );
    try {
      const failedCableRetirement = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/cables/${replacementBody.cable.cableId}/retire`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${successorCableCurrent.rowVersion}"`,
            'if-service-impact-match': retirementImpact.token,
            'idempotency-key': cableRetirementKey,
          },
          body: JSON.stringify({ reason: 'P02 retire cable with active claim' }),
        },
      );
      expect(failedCableRetirement.status).toBe(404);
      expect(
        await readCableLifecycleState(
          replacementBody.cable.cableId,
          retireCablePatch.claimId,
          cableRetirementKey,
          retirementImpact.previewId,
        ),
      ).toEqual(cableRetirementBeforeFailure);
    } finally {
      await executeAsP02Owner(
        'fm_infra_api_owner',
        'GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d05_command_owner',
      );
    }
    const retireSuccessorCable = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${replacementBody.cable.cableId}/retire`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${successorCableCurrent.rowVersion}"`,
          'if-service-impact-match': retirementImpact.token,
          'idempotency-key': cableRetirementKey,
        },
        body: JSON.stringify({ reason: 'P02 retire cable with active claim' }),
      },
    );
    expect(retireSuccessorCable.status).toBe(200);
    const retiredSuccessorCable = (await retireSuccessorCable.json()) as {
      status: string;
      closedClaimIds: string[];
    };
    expect(retiredSuccessorCable.status).toBe('RETIRED');
    expect(retiredSuccessorCable.closedClaimIds).toContain(retireCablePatch.claimId);
    const cableRetirementHistory = await requiredDiagnosticPool().query<{
      status: string;
      version: string;
      valid_to: Date | null;
      claim_endpoints: number;
      closed_endpoints: number;
    }>(
      `SELECT c.status,c.version::text,c.valid_to,
              count(ce.endpoint_id)::integer AS claim_endpoints,
              count(ce.endpoint_id) FILTER (WHERE ce.valid_to=c.valid_to)::integer AS closed_endpoints
         FROM fiber.connection_claim c JOIN fiber.connection_claim_endpoint ce
           ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
        WHERE c.tenant_id=$1::uuid AND c.id=$2::uuid
        GROUP BY c.tenant_id,c.id,c.status,c.version,c.valid_to`,
      [tenantId, retireCablePatch.claimId],
    );
    expect(cableRetirementHistory.rows[0]).toMatchObject({
      status: 'CLOSED',
      version: '2',
      claim_endpoints: 2,
      closed_endpoints: 2,
    });
    await requiredDiagnosticPool().query(
      `UPDATE fiber.lifecycle_impact_preview SET token_expires_at=clock_timestamp()-interval '1 second'
        WHERE tenant_id=$1::uuid AND preview_id=$2::uuid`,
      [tenantId, retirementImpact.previewId],
    );
    const retireReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${replacementBody.cable.cableId}/retire`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${successorCableCurrent.rowVersion}"`,
          'if-service-impact-match': retirementImpact.token,
          'idempotency-key': cableRetirementKey,
        },
        body: JSON.stringify({ reason: 'P02 retire cable with active claim' }),
      },
    );
    expect(retireReplay.status).toBe(200);
    expect(await retireReplay.json()).toEqual(retiredSuccessorCable);
    const retiredTokenReuse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${replacementBody.cable.cableId}/retire`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${successorCableCurrent.rowVersion}"`,
          'if-service-impact-match': retirementImpact.token,
          'idempotency-key': `p02-retired-impact-reuse-${randomUUID()}`,
        },
        body: JSON.stringify({ reason: 'P02 retire cable with active claim' }),
      },
    );
    expect(retiredTokenReuse.status).toBe(404);

    const evidence = await requiredMigrationPool().query<{
      d05_audit: number;
      d05_outbox: number;
      active_port_events: number;
      malformed_d05_events: number;
    }>(
      `SELECT
         (SELECT count(*)::integer FROM audit.audit_event
           WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND event_type LIKE 'fiber.%') AS d05_audit,
         (SELECT count(*)::integer FROM infra.outbox_event
           WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain='D05'
             AND event_type='plant.changed.v1') AS d05_outbox,
         (SELECT count(*)::integer FROM infra.outbox_event
           WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain='D05'
             AND event_type='active_port.connection.changed.v1') AS active_port_events,
         (SELECT count(*)::integer FROM infra.outbox_event
           WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain='D05'
             AND event_type IN ('plant.changed.v1','connectivity.claim.changed.v1',
               'splitter.mapping.changed.v1','active_port.connection.changed.v1')
              AND (schema_version<>1 OR
                convert_from(canonical_payload,'UTF8')::jsonb->>'eventId' IS NULL OR
                convert_from(canonical_payload,'UTF8')::jsonb->>'eventType'<>event_type OR
                convert_from(canonical_payload,'UTF8')::jsonb->>'tenantId'<>scope_id::text OR
                convert_from(canonical_payload,'UTF8')::jsonb->>'aggregateId'<>aggregate_ref::text OR
                (convert_from(canonical_payload,'UTF8')::jsonb->>'aggregateVersion')::bigint<>aggregate_version OR
                 convert_from(canonical_payload,'UTF8')::jsonb->>'operationId' IS NULL OR
                 convert_from(canonical_payload,'UTF8')::jsonb->>'requestId'<>
                   convert_from(canonical_payload,'UTF8')::jsonb->>'correlationId' OR
                 convert_from(canonical_payload,'UTF8')::jsonb->>'correlationId' IS NULL OR
                 convert_from(canonical_payload,'UTF8')::jsonb->>'operationId'=
                   convert_from(canonical_payload,'UTF8')::jsonb->>'correlationId' OR
                 convert_from(canonical_payload,'UTF8')::jsonb->>'causationId' IS NULL OR
                 convert_from(canonical_payload,'UTF8')::jsonb->>'causationId'<>
                   convert_from(canonical_payload,'UTF8')::jsonb->>'operationId' OR
                convert_from(canonical_payload,'UTF8')::jsonb->>'actorRef' IS NULL OR
                convert_from(canonical_payload,'UTF8')::jsonb->'payload' IS NULL))
           AS malformed_d05_events`,
      [tenantId],
    );
    expect(evidence.rows[0]?.d05_audit).toBeGreaterThanOrEqual(4);
    expect(evidence.rows[0]?.d05_outbox).toBeGreaterThanOrEqual(4);
    expect(evidence.rows[0]?.active_port_events).toBeGreaterThan(0);
    expect(evidence.rows[0]?.malformed_d05_events).toBe(0);

    const concurrentTenantCables = await Promise.all(
      [tenantId, otherTenantId].map(async (tenant, index) => {
        const response = await fetch(`${api}/api/v1/tenants/${tenant}/fiber/cables`, {
          method: 'POST',
          headers: {
            ...headers(index === 0 ? 'owner' : 'otherOwner'),
            'idempotency-key': `p02-cross-tenant-concurrency-${randomUUID()}`,
          },
          body: JSON.stringify({
            cableCode: `parallel-${randomUUID().slice(0, 12)}`,
            name: 'Concurrent tenant-isolated cable',
            cableType: 'OUTSIDE_PLANT',
          }),
        });
        expect(response.status).toBe(201);
        return (await response.json()) as { cableId: string; tenantId: string };
      }),
    );
    expect(concurrentTenantCables.map((item) => item.tenantId)).toEqual([tenantId, otherTenantId]);
    expect(concurrentTenantCables[0]?.cableId).not.toBe(concurrentTenantCables[1]?.cableId);
    const concurrentTenantEvents = await requiredMigrationPool().query<{
      scope_id: string;
      aggregate_ref: string;
    }>(
      `SELECT scope_id,aggregate_ref FROM infra.outbox_event
        WHERE event_type='plant.changed.v1' AND aggregate_ref=ANY($1::uuid[])
        ORDER BY scope_id`,
      [concurrentTenantCables.map((item) => item.cableId)],
    );
    expect(concurrentTenantEvents.rows).toEqual(
      expect.arrayContaining([
        { scope_id: otherTenantId, aggregate_ref: concurrentTenantCables[1]?.cableId },
        { scope_id: tenantId, aggregate_ref: concurrentTenantCables[0]?.cableId },
      ]),
    );

    const viewerRead = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.viewer.sessionId}` } },
    );
    expect(viewerRead.status).toBe(200);
    const viewerCreate = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...headers('viewer'), 'idempotency-key': `p02-viewer-${randomUUID()}` },
      body: JSON.stringify({
        cableCode: `viewer-${randomUUID()}`,
        name: 'Denied',
        cableType: 'DROP',
      }),
    });
    expect(viewerCreate.status).toBe(404);
    const auditReaderRead = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      headers: { cookie: `__Host-fm_session=${sessionsByRole.auditReader.sessionId}` },
    });
    expect(auditReaderRead.status).toBe(404);
    const crossTenantRead = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/fiber/cables/${cable.cableId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.otherOwner.sessionId}` } },
    );
    expect(crossTenantRead.status).toBe(404);

    const supportAfter = await fetch(
      `${api}/api/v1/tenants/${tenantId}/support-assets/${support.supportAssetId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(((await supportAfter.json()) as { connectivityState: string }).connectivityState).toBe(
      'REFERENCEABLE',
    );

    const databaseSecurity = await requiredMigrationPool().query<{
      rls_forced: boolean;
      runtime_has_no_table_access: boolean;
      runtime_can_execute_replace: boolean;
      runtime_cannot_execute_insert_helper: boolean;
      command_owner_can_execute_postgis: boolean;
      runtime_can_issue_trace_observation: boolean;
      runtime_cannot_validate_trace_observation: boolean;
      runtime_can_execute_create_connection: boolean;
    }>(`
      SELECT
        NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname='fiber'
            AND c.relname=ANY(ARRAY['plant_location_reference','cable','tube','strand','strand_end',
              'cable_replacement','strand_replacement','connection_endpoint','endpoint_port_ref',
              'endpoint_strand_end_ref','connection_claim','connection_claim_endpoint',
              'splice_assembly','splice_joint','termination','patch','splitter_map_group',
              'splitter_map_version','splitter_port_assignment','trace_observation',
              'trace_observation_endpoint','trace_observation_shard','d04_reference_snapshot'])
            AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)
        ) AS rls_forced,
        NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname='fiber'
            AND c.relname=ANY(ARRAY['plant_location_reference','cable','tube','strand','strand_end',
              'cable_replacement','strand_replacement','connection_endpoint','endpoint_port_ref',
              'endpoint_strand_end_ref','connection_claim','connection_claim_endpoint',
              'splice_assembly','splice_joint','termination','patch','splitter_map_group',
              'splitter_map_version','splitter_port_assignment','trace_observation',
              'trace_observation_endpoint','trace_observation_shard','d04_reference_snapshot'])
            AND (has_table_privilege('fm_d05_runtime',c.oid,'SELECT') OR
                 has_table_privilege('fm_d05_runtime',c.oid,'INSERT') OR
                 has_table_privilege('fm_d05_runtime',c.oid,'UPDATE') OR
                 has_table_privilege('fm_d05_runtime',c.oid,'DELETE'))
        ) AS runtime_has_no_table_access,
        has_function_privilege('fm_d05_runtime',
          'fiber.replace_strand(uuid,uuid,text,uuid,bigint,text,bytea,uuid,text,text,text,jsonb,text,text)',
          'EXECUTE') AS runtime_can_execute_replace,
        NOT has_function_privilege('fm_d05_runtime',
          'fiber._insert_cable_inventory_rows(uuid,uuid,jsonb)','EXECUTE')
          AS runtime_cannot_execute_insert_helper,
        has_function_privilege('fm_d05_command_owner','public.st_geomfromgeojson(text)','EXECUTE')
          AS command_owner_can_execute_postgis,
        has_function_privilege('fm_d05_runtime',
          'fiber.issue_trace_observation(uuid,uuid,jsonb,integer,timestamptz)','EXECUTE')
          AS runtime_can_issue_trace_observation,
        NOT has_function_privilege('fm_d05_runtime',
          'fiber.validate_trace_observation(uuid,uuid,uuid,text,uuid[],uuid[])','EXECUTE')
          AS runtime_cannot_validate_trace_observation,
        has_function_privilege('fm_d05_runtime',
          'fiber.create_connection(uuid,uuid,text,text,bytea,text,text,uuid,bigint,text,uuid,bigint,jsonb,uuid,text,uuid[])',
          'EXECUTE') AS runtime_can_execute_create_connection
    `);
    expect(databaseSecurity.rows[0]).toEqual({
      rls_forced: true,
      runtime_has_no_table_access: true,
      runtime_can_execute_replace: true,
      runtime_cannot_execute_insert_helper: true,
      command_owner_can_execute_postgis: true,
      runtime_can_issue_trace_observation: true,
      runtime_cannot_validate_trace_observation: true,
      runtime_can_execute_create_connection: true,
    });
    console.info('[P02 T51 progress] database security assertions validated');

    const client = await requiredMigrationPool().connect();
    try {
      await client.query('BEGIN');
      await client.query('SET LOCAL ROLE fm_d05_command_owner');
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [otherTenantId]);
      const crossTenant = await client.query<{ visible: number }>(
        'SELECT count(*)::integer AS visible FROM fiber.cable WHERE id=$1::uuid',
        [cable.cableId],
      );
      expect(crossTenant.rows[0]?.visible).toBe(0);
    } finally {
      await client.query('ROLLBACK').catch(() => undefined);
      client.release();
    }

    const snapshotCorruptionClient = await requiredMigrationPool().connect();
    try {
      await snapshotCorruptionClient.query('BEGIN');
      await snapshotCorruptionClient.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      await snapshotCorruptionClient.query(
        `UPDATE fiber.d04_reference_snapshot SET snapshot_hash=extensions.digest(
           convert_to('tampered snapshot','UTF8'),'sha256')
         WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid
           AND valid_from<=$3::timestamptz AND (valid_to IS NULL OR $3::timestamptz<valid_to)`,
        [tenantId, connectedPortId, new Date(Date.parse(termination.validFrom) + 5).toISOString()],
      );
      await snapshotCorruptionClient.query('COMMIT');
    } catch (error) {
      await snapshotCorruptionClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      snapshotCorruptionClient.release();
    }
    const corruptedSnapshotTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${historicalTraceQuery.toString()}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(corruptedSnapshotTraceResponse.status).toBe(200);
    expect(await corruptedSnapshotTraceResponse.json()).toMatchObject({
      status: 'CONFLICT',
      findings: ['D04_SNAPSHOT_INTEGRITY_CONFLICT'],
    });
    console.info('[P02 T51 progress] snapshot integrity scenario validated');

    console.info('[P02 T51 progress] reaching dedicated equipment-retirement fixture');
    // T51: two multi-port equipment retirements share a D05 patch edge. Hold
    // both endpoint rows and do not release them until PostgreSQL reports the
    // actual API waiters blocked by this gate backend.
    const peerEquipmentResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-t51-peer-equipment-${randomUUID()}` },
      body: JSON.stringify({ typeKey: 'SPLITTER', displayName: 'T51 reverse-order peer splitter' }),
    });
    expect(peerEquipmentResponse.status).toBe(201);
    console.info('[P02 T51 progress] peer equipment created');
    const peerEquipment = (await peerEquipmentResponse.json()) as {
      equipmentId: string;
      rowVersion: number;
    };
    const peerInstallResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${peerEquipment.equipmentId}/installations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${peerEquipment.rowVersion}"`,
          'idempotency-key': `p02-t51-peer-install-${randomUUID()}`,
        },
        body: JSON.stringify({ locationId: splitterLocation.locationId }),
      },
    );
    expect(peerInstallResponse.status).toBe(200);
    console.info('[P02 T51 progress] peer equipment installed');
    const peerInstalled = (await peerInstallResponse.json()) as { rowVersion: number };
    const peerPorts: Array<{ portId: string; rowVersion: number }> = [];
    for (const portKey of ['t51-peer-input', 't51-peer-output']) {
      const proposedResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${peerEquipment.equipmentId}/ports`,
        {
          method: 'POST',
          headers: { ...ownerHeaders, 'idempotency-key': `p02-t51-port-${randomUUID()}` },
          body: JSON.stringify({
            portKey,
            label: portKey,
            portType: 'OPTICAL',
            connector: 'SC/APC',
            direction: 'BIDIRECTIONAL',
            fiberMode: 'SINGLE_MODE',
            wavelengthNm: 1550,
            reachM: 10000,
          }),
        },
      );
      expect(proposedResponse.status).toBe(201);
      const proposed = (await proposedResponse.json()) as { portId: string; rowVersion: number };
      const activeResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/ports/${proposed.portId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${proposed.rowVersion}"`,
            'idempotency-key': `p02-t51-active-${randomUUID()}`,
          },
          body: JSON.stringify({ status: 'ACTIVE' }),
        },
      );
      expect(activeResponse.status).toBe(200);
      peerPorts.push((await activeResponse.json()) as { portId: string; rowVersion: number });
      console.info(`[P02 T51 progress] peer port ${portKey} activated`);
    }
    const peerMapResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-t51-peer-map-${randomUUID()}` },
      body: JSON.stringify({
        code: `t51-peer-${randomUUID().slice(0, 8)}`,
        splitterEquipmentId: peerEquipment.equipmentId,
        splitterEquipmentVersion: peerInstalled.rowVersion,
        inputPort: { portId: peerPorts[0]?.portId, portVersion: peerPorts[0]?.rowVersion },
        outputs: [
          { portId: peerPorts[1]?.portId, portVersion: peerPorts[1]?.rowVersion, position: 1 },
        ],
        declaredRatio: '1:1',
        declaredCapacity: 1,
      }),
    });
    expect(peerMapResponse.status).toBe(201);
    console.info('[P02 T51 progress] peer splitter map created');
    const peerMap = (await peerMapResponse.json()) as { groupId: string };
    const patchPortIds = [lockRaceOutputPort.portId, peerPorts[1]?.portId];
    if (!patchPortIds[0] || !patchPortIds[1]) throw new Error('T51 patch endpoints missing');
    const patchPortResponses = await Promise.all(
      patchPortIds.map((portId) =>
        fetch(`${api}/api/v1/tenants/${tenantId}/ports/${portId}`, {
          headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` },
        }),
      ),
    );
    for (const response of patchPortResponses) expect(response.status).toBe(200);
    const patchPortVersions = await Promise.all(
      patchPortResponses.map(
        async (response) => (await response.json()) as { portId: string; rowVersion: number },
      ),
    );
    const t51PatchResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-t51-cross-equipment-patch-${randomUUID()}`,
      },
      body: JSON.stringify({
        claimKind: 'PATCH',
        endpointA: {
          kind: 'D04_PORT',
          id: patchPortVersions[0]?.portId,
          version: patchPortVersions[0]?.rowVersion,
        },
        endpointB: {
          kind: 'D04_PORT',
          id: patchPortVersions[1]?.portId,
          version: patchPortVersions[1]?.rowVersion,
        },
        metadata: { patchIdentifier: `t51-${randomUUID()}` },
      }),
    });
    expect(t51PatchResponse.status).toBe(201);
    console.info('[P02 T51 progress] cross-equipment patch created');
    const t51Patch = (await t51PatchResponse.json()) as { claimId: string };
    const t51RetirementEquipmentIds = [lockRaceEquipment.equipmentId, peerEquipment.equipmentId]
      .sort()
      .reverse();
    const t51RetirementVersions = await Promise.all(
      t51RetirementEquipmentIds.map(async (equipmentId) => {
        const response = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment/${equipmentId}`, {
          headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` },
        });
        expect(response.status).toBe(200);
        return (await response.json()) as { equipmentId: string; rowVersion: number };
      }),
    );
    const t51TargetRead = await requiredMigrationPool().connect();
    let t51TargetEndpointIds: Array<{ id: string }> = [];
    try {
      await t51TargetRead.query('BEGIN');
      await t51TargetRead.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const endpoints = await t51TargetRead.query<{ id: string }>(
        `SELECT endpoint_id AS id FROM fiber.endpoint_port_ref
          WHERE tenant_id=$1::uuid AND physical_port_id=ANY($2::uuid[])
          ORDER BY endpoint_id`,
        [tenantId, patchPortIds],
      );
      t51TargetEndpointIds = endpoints.rows;
      await t51TargetRead.query('COMMIT');
    } catch (error) {
      await t51TargetRead.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      t51TargetRead.release();
    }
    expect(t51TargetEndpointIds).toHaveLength(2);
    let t51LockGate = await requiredMigrationPool().connect();
    await t51LockGate.query('BEGIN');
    await t51LockGate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    let t51GatePid = await t51LockGate.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    const heldEndpoints = await t51LockGate.query(
      `SELECT id FROM fiber.connection_endpoint
        WHERE tenant_id=$1::uuid AND id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`,
      [tenantId, t51TargetEndpointIds.map((row) => row.id)],
    );
    expect(heldEndpoints.rows).toHaveLength(2);
    const t51RetirementKeys = t51RetirementEquipmentIds.map(
      (id) => `p02-t51-equipment-retire-${id}`,
    );
    // The direct-session scenarios exercise their own equipment barriers and
    // must not inherit this API fixture's endpoint locks after releasing those
    // barriers. Reacquire the endpoint gate for the separate API assertions.
    await t51LockGate.query('COMMIT');
    t51LockGate.release();
    console.info('[P02 T51 direct database harness] starting forward/reverse scenarios');
    const t51DirectSessionOutcomes: Array<{
      order: string[];
      waitGraph: Array<{
        waiter_pid: number;
        blocker_pid: number;
        locktype: string;
        mode: string;
        relation: string | null;
        transactionid: string | null;
      }>;
      settled: boolean;
      results: string[];
      details: Array<{ pid: number; arguments: { equipmentId: string }; outcome: unknown }>;
      before: unknown;
      after: unknown;
    }> = [];
    const captureDirectT51State = async (idempotencyKeys: string[]) => {
      const snapshot = await requiredDiagnosticPool().query<{ state: unknown }>(
        `SELECT jsonb_build_object(
          'equipment',(SELECT COALESCE(jsonb_agg(jsonb_build_object('id',e.id,'lifecycle',e.lifecycle,
            'connectivityState',e.connectivity_state,'rowVersion',e.row_version) ORDER BY e.id),'[]'::jsonb)
            FROM physical.equipment e WHERE e.tenant_id=$1::uuid AND e.id=ANY($2::uuid[])),
          'ports',(SELECT COALESCE(jsonb_agg(jsonb_build_object('id',p.id,'equipmentId',p.equipment_id,
            'lifecycle',p.lifecycle,'connectivityState',p.connectivity_state,'rowVersion',p.row_version) ORDER BY p.id),'[]'::jsonb)
            FROM physical.physical_port p WHERE p.tenant_id=$1::uuid AND p.id=ANY($3::uuid[])),
          'claim',(SELECT to_jsonb(c) FROM fiber.connection_claim c WHERE c.tenant_id=$1::uuid AND c.id=$4::uuid),
          'claimEndpoints',(SELECT COALESCE(jsonb_agg(to_jsonb(ce) ORDER BY ce.endpoint_id),'[]'::jsonb)
            FROM fiber.connection_claim_endpoint ce WHERE ce.tenant_id=$1::uuid AND ce.claim_id=$4::uuid),
          'occupancy',(SELECT COALESCE(jsonb_agg(jsonb_build_object('portId',p.id,
            'activeClaimCount',(SELECT count(*) FROM fiber.connection_claim c
              JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
              JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
              WHERE c.tenant_id=$1::uuid AND pr.physical_port_id=p.id AND c.status='ACTIVE'
                AND c.valid_from<=clock_timestamp() AND (c.valid_to IS NULL OR clock_timestamp()<c.valid_to)
                AND ce.valid_from<=clock_timestamp() AND (ce.valid_to IS NULL OR clock_timestamp()<ce.valid_to)),
            'activeAssignmentCount',(SELECT count(*) FROM fiber.splitter_port_assignment a
              WHERE a.tenant_id=$1::uuid AND a.physical_port_id=p.id AND a.valid_from<=clock_timestamp()
                AND (a.valid_to IS NULL OR clock_timestamp()<a.valid_to))) ORDER BY p.id),'[]'::jsonb)
            FROM physical.physical_port p WHERE p.tenant_id=$1::uuid AND p.id=ANY($3::uuid[])),
          'assignments',(SELECT COALESCE(jsonb_agg(jsonb_build_object('id',a.id,'groupId',a.group_id,
            'versionId',a.version_id,'portId',a.physical_port_id,'role',a.assignment_role,
            'validFrom',a.valid_from,'validTo',a.valid_to) ORDER BY a.group_id,a.valid_from,a.id),'[]'::jsonb)
            FROM fiber.splitter_port_assignment a WHERE a.tenant_id=$1::uuid AND a.group_id=ANY($5::uuid[])),
          'snapshots',(SELECT COALESCE(jsonb_agg(jsonb_build_object('id',s.id,'portId',s.physical_port_id,
            'portVersion',s.d04_port_row_version,'equipmentId',s.d04_equipment_id,
            'equipmentVersion',s.d04_equipment_row_version,'validFrom',s.valid_from,'validTo',s.valid_to,
            'hashValid',s.snapshot_hash=extensions.digest(convert_to(s.snapshot_payload::text,'UTF8'),'sha256'),
            'halfOpenIntervalValid',s.valid_to IS NULL OR s.valid_to>s.valid_from)
            ORDER BY s.physical_port_id,s.valid_from),'[]'::jsonb)
            FROM fiber.d04_reference_snapshot s WHERE s.tenant_id=$1::uuid AND s.physical_port_id=ANY($3::uuid[])),
          'clearances',(SELECT COALESCE(jsonb_agg(jsonb_build_object('targetKind',c.target_kind,
            'targetId',c.target_id,'operation',c.operation,'consumedAt',c.consumed_at) ORDER BY c.target_kind,c.target_id,c.operation),'[]'::jsonb)
            FROM physical.connectivity_clearance c WHERE c.tenant_id=$1::uuid AND c.target_id=ANY($7::uuid[])),
          'auditCount',(SELECT count(*) FROM audit.audit_event a WHERE a.scope_kind='TENANT' AND a.scope_id=$1::uuid),
          'deadlockCount',(SELECT deadlocks FROM pg_catalog.pg_stat_database
            WHERE datname=current_database()),
          'outbox',(SELECT COALESCE(jsonb_agg(jsonb_build_object('eventId',o.event_id,'producer',o.producer_domain,
            'aggregate',o.aggregate_ref,'type',o.event_type,'status',o.status,'attempts',o.attempts)
            ORDER BY o.created_at,o.event_id),'[]'::jsonb) FROM infra.outbox_event o
            WHERE o.scope_kind='TENANT' AND o.scope_id=$1::uuid AND o.producer_domain='D05'),
          'idempotency',(SELECT COALESCE(jsonb_agg(jsonb_build_object('key',i.idempotency_key,
            'status',i.response_status,'resource',i.resource_ref) ORDER BY i.idempotency_key),'[]'::jsonb)
            FROM infra.idempotency_record i WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid
              AND i.idempotency_key=ANY($6::text[]))) AS state`,
        [
          tenantId,
          t51RetirementEquipmentIds,
          patchPortIds,
          t51Patch.claimId,
          [lockRaceSplitterMap.groupId, peerMap.groupId],
          idempotencyKeys,
          [...t51RetirementEquipmentIds, ...patchPortIds],
        ],
      );
      return snapshot.rows[0]?.state;
    };
    for (const order of [t51RetirementEquipmentIds, [...t51RetirementEquipmentIds].reverse()]) {
      // Keep the fixture's endpoint-lock transaction checked out from the
      // single-connection migration pool. The per-scenario barrier must use
      // the separate isolated diagnostic pool or it will queue forever behind
      // t51LockGate before either operation can start.
      const gate = await requiredDiagnosticPool().connect();
      const operationClients = await Promise.all(
        order.map(() => requiredApplicationPool().connect()),
      );
      let gatePid = -1;
      let clientsDestroyed = false;
      let waitGraph: Array<{
        waiter_pid: number;
        blocker_pid: number;
        locktype: string;
        mode: string;
        relation: string | null;
        transactionid: string | null;
      }> = [];
      const operationArguments: Array<{
        tenantId: string;
        principalId: string;
        equipmentId: string;
        version: number;
        requestId: string;
        idempotencyKey: string;
      }> = order.map((equipmentId) => {
        const equipment = t51RetirementVersions.find((row) => row.equipmentId === equipmentId);
        if (!equipment) throw new Error('T51 direct database equipment version is missing');
        return {
          tenantId,
          principalId: principals.owner,
          equipmentId,
          version: equipment.rowVersion,
          requestId: randomUUID(),
          idempotencyKey: `p02-t51-db-${randomUUID()}`,
        };
      });
      const operations: Array<{
        pid: number;
        arguments: (typeof operationArguments)[number];
        result: Promise<import('pg').QueryResult<{ resource: unknown }>>;
      }> = [];
      const operationKeys = operationArguments.map((args) => args.idempotencyKey);
      const before = await captureDirectT51State(operationKeys);
      try {
        await gate.query('BEGIN');
        await gate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const pid = await gate.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
        gatePid = pid.rows[0]?.pid ?? -1;
        await gate.query(
          `SELECT id FROM physical.equipment WHERE tenant_id=$1::uuid AND id=ANY($2::uuid[])
            ORDER BY id FOR UPDATE`,
          [tenantId, order],
        );
        for (let index = 0; index < order.length; index += 1) {
          const client = operationClients[index];
          const args = operationArguments[index];
          if (!client || !args) throw new Error('T51 direct database fixture is incomplete');
          operations.push(await startDatabaseSplitterRetirement(client, args));
        }
        for (let attempt = 0; attempt < 500 && waitGraph.length < operations.length; attempt += 1) {
          const waiting = await gate.query<{
            waiter_pid: number;
            blocker_pid: number;
            locktype: string;
            mode: string;
            relation: string | null;
            transactionid: string | null;
          }>(
            `SELECT l.pid AS waiter_pid,b.pid AS blocker_pid,l.locktype,l.mode,
                    CASE WHEN l.relation IS NULL THEN NULL ELSE l.relation::regclass::text END AS relation,
                    l.transactionid::text
               FROM pg_catalog.pg_locks l
               CROSS JOIN LATERAL unnest(pg_catalog.pg_blocking_pids(l.pid)) b(pid)
              WHERE NOT l.granted AND (l.database IS NULL OR l.database=(
                SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))
                AND l.pid=ANY($1::integer[]) AND b.pid=$2::integer
              ORDER BY l.pid,l.locktype,l.mode`,
            [operations.map((operation) => operation.pid), gatePid],
          );
          waitGraph = waiting.rows;
          if (waitGraph.length < operations.length)
            await new Promise((resolve) => setTimeout(resolve, 10));
        }
        const beforeRelease = await captureDatabaseLockState([
          gatePid,
          ...operations.map((operation) => operation.pid),
        ]);
        console.info(
          `[P02 T51 sessions before release order=${order.join(',')}] ${JSON.stringify(beforeRelease.activity)}`,
        );
        console.info(
          `[P02 T51 locks before release order=${order.join(',')}] ${JSON.stringify({
            waiting: beforeRelease.waiting,
            heldRows: beforeRelease.heldRows,
            heldRelations: beforeRelease.heldRelations,
          })}`,
        );
      } finally {
        const release =
          gatePid === -1 ? undefined : await gate.query('ROLLBACK').catch(() => undefined);
        console.info(
          `[P02 T51 gate release order=${order.join(',')}] ${JSON.stringify(release?.command ?? 'not-started')}`,
        );
        gate.release();
      }
      const operationResults = Promise.allSettled(operations.map((operation) => operation.result));
      let resultStatuses: string[] = [];
      let settledResults:
        | PromiseSettledResult<import('pg').QueryResult<{ resource: unknown }>>[]
        | undefined;
      void operationResults.then((results) => {
        settledResults = results;
      });
      const operationPids = operations.map((operation) => operation.pid);
      const diagnosticsStartedAt = Date.now();
      let lastDiagnostic = '';
      while (!settledResults && Date.now() - diagnosticsStartedAt < 15000) {
        const state = await captureDatabaseLockState(operationPids);
        const signature = JSON.stringify(state);
        if (signature !== lastDiagnostic) {
          console.info(`[P02 T51 post-release state order=${order.join(',')}] ${signature}`);
          lastDiagnostic = signature;
        }
        if (!settledResults) await new Promise((resolve) => setTimeout(resolve, 250));
      }
      if (!settledResults) {
        const finalState = await captureDatabaseLockState(operationPids);
        console.info(
          `[P02 T51 terminal post-release state order=${order.join(',')}] ${JSON.stringify(finalState)}`,
        );
        clientsDestroyed = true;
        await Promise.all(
          operationClients.map(async (client) => {
            client.release(
              new Error('P02 T51 isolated operation did not settle after barrier release'),
            );
          }),
        );
        settledResults = await operationResults;
      } else {
        resultStatuses = settledResults.map((item) => item.status);
        console.info(
          `[P02 T51 direct database outcomes order=${order.join(',')}] ${JSON.stringify(resultStatuses)}`,
        );
      }
      if (clientsDestroyed) resultStatuses = settledResults.map((item) => item.status);
      const after = await captureDirectT51State(operationKeys);
      const details = operations.map((operation, index) => ({
        pid: operation.pid,
        arguments: operation.arguments,
        outcome:
          settledResults?.[index]?.status === 'fulfilled'
            ? settledResults[index].value.rows[0]?.resource
            : { error: String(settledResults?.[index]?.reason) },
      }));
      console.info(
        `[P02 T51 direct operation reconciliation order=${order.join(',')}] ${JSON.stringify({
          before,
          waitGraph,
          barrierReleased: true,
          details,
          after,
        })}`,
      );
      expect(after).toEqual(before);
      expect(details).toHaveLength(2);
      for (const detail of details) {
        expect(detail.outcome).toMatchObject({
          equipment: { equipmentId: detail.arguments.equipmentId, lifecycle: 'RETIRED' },
        });
      }
      if (!clientsDestroyed) {
        for (const client of operationClients) client.release();
      }
      t51DirectSessionOutcomes.push({
        order,
        waitGraph,
        settled: !clientsDestroyed,
        results: resultStatuses,
        details,
        before,
        after,
      });
      expect(waitGraph.length).toBeGreaterThan(0);
      expect(waitGraph.every((entry) => entry.blocker_pid === gatePid)).toBe(true);
      expect(
        waitGraph.every(
          (entry) => entry.locktype === 'transactionid' && entry.mode === 'ShareLock',
        ),
      ).toBe(true);
    }
    t51LockGate = await requiredMigrationPool().connect();
    await t51LockGate.query('BEGIN');
    await t51LockGate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
    t51GatePid = await t51LockGate.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    await t51LockGate.query(
      `SELECT id FROM fiber.connection_endpoint
        WHERE tenant_id=$1::uuid AND id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`,
      [tenantId, t51TargetEndpointIds.map((row) => row.id)],
    );
    const t51RetirementRequests = t51RetirementVersions.map((equipment) =>
      fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${equipment.equipmentId}/retire`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${equipment.rowVersion}"`,
            'idempotency-key': `p02-t51-equipment-retire-${equipment.equipmentId}`,
          },
        },
      ),
    );
    let t51WaitGraph: Array<{
      locktype: string;
      mode: string;
      relation: string | null;
      waiter_pid: number;
      blocker_pids: number[];
    }> = [];
    try {
      for (let attempt = 0; attempt < 300 && t51WaitGraph.length === 0; attempt += 1) {
        const waiting = await t51LockGate.query<{
          locktype: string;
          mode: string;
          relation: string | null;
          waiter_pid: number;
          blocker_pids: number[];
        }>(
          `SELECT l.locktype,l.mode,
                  CASE WHEN l.relation IS NULL THEN NULL ELSE l.relation::regclass::text END AS relation,
                  l.pid AS waiter_pid,pg_catalog.pg_blocking_pids(l.pid) AS blocker_pids
             FROM pg_catalog.pg_locks l
             JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid
            WHERE NOT l.granted AND (l.database IS NULL OR l.database=(
              SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))
              AND l.pid<>pg_catalog.pg_backend_pid()
              AND $1::integer=ANY(pg_catalog.pg_blocking_pids(l.pid))
            ORDER BY l.pid,l.locktype,l.mode`,
          [t51GatePid.rows[0]?.pid],
        );
        t51WaitGraph = waiting.rows;
        if (t51WaitGraph.length === 0) await new Promise((resolve) => setTimeout(resolve, 20));
      }
    } finally {
      await t51LockGate.query('COMMIT').catch(() => undefined);
      t51LockGate.release();
    }
    const t51RetirementResponses = await Promise.all(t51RetirementRequests);
    const t51RetirementStatuses = await Promise.all(
      t51RetirementResponses.map((response) => response.status),
    );
    console.info(
      `[P02 T51 equipment retirement outcomes] ${JSON.stringify(t51RetirementStatuses)}`,
    );
    console.info(`[P02 T51 deterministic waiter/blocker graph] ${JSON.stringify(t51WaitGraph)}`);
    expect(t51WaitGraph.length).toBeGreaterThan(0);
    expect(
      t51WaitGraph.every((entry) => entry.blocker_pids.includes(t51GatePid.rows[0]?.pid ?? -1)),
    ).toBe(true);
    expect([...t51RetirementStatuses].sort()).toEqual([200, 412]);
    const t51WinnerIndex = t51RetirementStatuses.indexOf(200);
    const t51WinnerEquipmentId = t51RetirementEquipmentIds[t51WinnerIndex];
    const t51WinnerGroupId =
      t51WinnerEquipmentId === lockRaceEquipment.equipmentId
        ? lockRaceSplitterMap.groupId
        : peerMap.groupId;
    const t51FinalClient = await requiredMigrationPool().connect();
    let t51FinalRows: Array<{
      lifecycle: string;
      row_version: number;
      retired_port_count: number;
      total_port_count: number;
      active_assignments: number;
      claim_status: string;
      claim_interval_valid: boolean;
      current_snapshot_count: number;
      invalid_snapshot_count: number;
      invalid_snapshot_interval_count: number;
      consumed_clearance_count: number;
      open_clearance_count: number;
      audit_count: number;
      d05_outbox_count: number;
      retirement_idempotency_count: number;
    }> = [];
    try {
      await t51FinalClient.query('BEGIN');
      await t51FinalClient.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const t51Final = await t51FinalClient.query<{
        lifecycle: string;
        row_version: number;
        retired_port_count: number;
        total_port_count: number;
        active_assignments: number;
        claim_status: string;
        claim_interval_valid: boolean;
        current_snapshot_count: number;
        invalid_snapshot_count: number;
        invalid_snapshot_interval_count: number;
        consumed_clearance_count: number;
        open_clearance_count: number;
        audit_count: number;
        d05_outbox_count: number;
        retirement_idempotency_count: number;
      }>(
        `SELECT e.lifecycle,e.row_version,
         (SELECT count(*)::integer FROM physical.physical_port p
           WHERE p.tenant_id=$1::uuid AND p.equipment_id=e.id AND p.lifecycle='RETIRED') AS retired_port_count,
         (SELECT count(*)::integer FROM physical.physical_port p
           WHERE p.tenant_id=$1::uuid AND p.equipment_id=e.id) AS total_port_count,
         (SELECT count(*)::integer FROM fiber.splitter_port_assignment a
           WHERE a.tenant_id=$1::uuid AND a.group_id=ANY($2::uuid[]) AND a.valid_to IS NULL)
           AS active_assignments,
         (SELECT c.status FROM fiber.connection_claim c
           WHERE c.tenant_id=$1::uuid AND c.id=$3::uuid) AS claim_status,
         (SELECT c.valid_to IS NOT NULL AND c.valid_to>c.valid_from FROM fiber.connection_claim c
           WHERE c.tenant_id=$1::uuid AND c.id=$3::uuid) AS claim_interval_valid,
         (SELECT count(*)::integer FROM fiber.d04_reference_snapshot s
           WHERE s.tenant_id=$1::uuid AND s.physical_port_id=ANY($4::uuid[]) AND s.valid_to IS NULL)
           AS current_snapshot_count,
         (SELECT count(*)::integer FROM fiber.d04_reference_snapshot s
           WHERE s.tenant_id=$1::uuid AND s.physical_port_id=ANY($4::uuid[])
             AND s.snapshot_hash IS DISTINCT FROM extensions.digest(convert_to(s.snapshot_payload::text,'UTF8'),'sha256'))
           AS invalid_snapshot_count,
         (SELECT count(*)::integer FROM fiber.d04_reference_snapshot s
           WHERE s.tenant_id=$1::uuid AND s.physical_port_id=ANY($4::uuid[])
             AND s.valid_to IS NOT NULL AND s.valid_to<=s.valid_from) AS invalid_snapshot_interval_count,
         (SELECT count(*)::integer FROM physical.connectivity_clearance c
           WHERE c.tenant_id=$1::uuid AND c.target_id=ANY($7::uuid[]) AND c.consumed_at IS NOT NULL)
           AS consumed_clearance_count,
         (SELECT count(*)::integer FROM physical.connectivity_clearance c
           WHERE c.tenant_id=$1::uuid AND c.target_id=ANY($7::uuid[]) AND c.consumed_at IS NULL)
           AS open_clearance_count,
         (SELECT count(*)::integer FROM audit.audit_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid)
           AS audit_count,
         (SELECT count(*)::integer FROM infra.outbox_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid
           AND producer_domain='D05') AS d05_outbox_count,
         (SELECT count(*)::integer FROM infra.idempotency_record WHERE scope_kind='TENANT' AND scope_id=$1::uuid
           AND idempotency_key=ANY($5::text[])) AS retirement_idempotency_count
       FROM physical.equipment e WHERE e.tenant_id=$1::uuid AND e.id=$6::uuid`,
        [
          tenantId,
          [t51WinnerGroupId],
          t51Patch.claimId,
          patchPortIds,
          t51RetirementKeys,
          t51WinnerEquipmentId,
          [...t51RetirementEquipmentIds, ...patchPortIds],
        ],
      );
      t51FinalRows = t51Final.rows;
      await t51FinalClient.query('COMMIT');
    } catch (error) {
      await t51FinalClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      t51FinalClient.release();
    }
    expect(t51FinalRows[0]).toMatchObject({
      lifecycle: 'RETIRED',
      row_version: String((t51RetirementVersions[t51WinnerIndex]?.rowVersion ?? 0) + 2),
      total_port_count: expect.any(Number),
      active_assignments: 0,
      claim_status: 'CLOSED',
      claim_interval_valid: true,
      current_snapshot_count: 2,
      invalid_snapshot_count: 0,
      invalid_snapshot_interval_count: 0,
      open_clearance_count: 0,
      retirement_idempotency_count: 1,
    });
    expect(t51FinalRows[0]?.retired_port_count).toBeGreaterThan(0);
    expect(t51FinalRows[0]?.retired_port_count).toBe(t51FinalRows[0]?.total_port_count);
    expect(t51FinalRows[0]?.consumed_clearance_count).toBeGreaterThan(0);
    expect(t51FinalRows[0]?.audit_count).toBeGreaterThan(0);
    expect(t51FinalRows[0]?.d05_outbox_count).toBeGreaterThan(0);
    expect(t51DirectSessionOutcomes).toHaveLength(2);
    expect(t51DirectSessionOutcomes.every((result) => result.settled)).toBe(true);

    const replacementEquipmentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-port-replacement-eq-${randomUUID()}`,
        },
        body: JSON.stringify({ typeKey: 'SPLITTER', displayName: 'Port replacement fixture' }),
      },
    );
    expect(replacementEquipmentResponse.status).toBe(201);
    const replacementEquipment = (await replacementEquipmentResponse.json()) as {
      equipmentId: string;
      rowVersion: number;
    };
    const replacementEquipmentInstall = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}/installations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${replacementEquipment.rowVersion}"`,
          'idempotency-key': `p02-port-replacement-install-${randomUUID()}`,
        },
        body: JSON.stringify({ locationId: splitterLocation.locationId }),
      },
    );
    expect(replacementEquipmentInstall.status).toBe(200);
    const replacementPortCreate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}/ports`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-port-replacement-port-${randomUUID()}`,
        },
        body: JSON.stringify({
          portKey: 'replacement-predecessor',
          label: 'Replacement predecessor',
          portType: 'OPTICAL',
          connector: 'SC/APC',
          direction: 'BIDIRECTIONAL',
          fiberMode: 'SINGLE_MODE',
          wavelengthNm: 1550,
          reachM: 10000,
        }),
      },
    );
    expect(replacementPortCreate.status).toBe(201);
    const replacementPredecessor = (await replacementPortCreate.json()) as {
      portId: string;
      rowVersion: number;
    };
    const replacementPortActivate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementPredecessor.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${replacementPredecessor.rowVersion}"`,
          'idempotency-key': `p02-port-replacement-activate-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(replacementPortActivate.status).toBe(200);
    const activeReplacementPort = (await replacementPortActivate.json()) as {
      portId: string;
      rowVersion: number;
    };
    const replacementStrandEnd = inventory.tubes[0]?.strands[1]?.ends[0];
    if (!replacementStrandEnd) throw new Error('Replacement fixture strand end is missing');
    const replacementConnectionResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-port-replacement-claim-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: { kind: 'STRAND_END', id: replacementStrandEnd.strandEndId },
          endpointB: {
            kind: 'D04_PORT',
            id: activeReplacementPort.portId,
            version: activeReplacementPort.rowVersion,
          },
          metadata: { provenance: 'P02 coordinated port replacement test' },
        }),
      },
    );
    if (replacementConnectionResponse.status !== 201) {
      throw new Error(
        `Replacement fixture connection failed (${replacementConnectionResponse.status}): ${await replacementConnectionResponse.text()}`,
      );
    }
    const replacementConnection = (await replacementConnectionResponse.json()) as {
      claimId: string;
      validFrom: string;
    };
    const predecessorBeforeReplacementResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${activeReplacementPort.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(predecessorBeforeReplacementResponse.status).toBe(200);
    const predecessorBeforeReplacement = (await predecessorBeforeReplacementResponse.json()) as {
      rowVersion: number;
    };
    const replacementRequest = {
      portKey: 'replacement-successor',
      label: 'Replacement successor',
      portType: 'OPTICAL',
      connector: 'LC/APC',
      direction: 'BIDIRECTIONAL',
      fiberMode: 'SINGLE_MODE',
      wavelengthNm: 1550,
      reachM: 10000,
      opticalProvenance: 'P02 replacement fixture',
      reason: 'P02 coordinated replacement integration test',
    };
    const replacementIdempotencyKey = `p02-port-coordinated-replace-${randomUUID()}`;
    const replacePortRequest = () =>
      fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/ports/${activeReplacementPort.portId}/replace`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${predecessorBeforeReplacement.rowVersion}"`,
            'idempotency-key': replacementIdempotencyKey,
          },
          body: JSON.stringify(replacementRequest),
        },
      );
    const portReplacementGate = await requiredDiagnosticPool().connect();
    let replacementResultResponse: Response;
    let replacementConnectionContenderResponse: Response;
    let portReplacementGatePid = -1;
    try {
      await portReplacementGate.query('BEGIN');
      await portReplacementGate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await portReplacementGate.query(
        `SELECT id FROM physical.equipment
          WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE`,
        [tenantId, replacementEquipment.equipmentId],
      );
      portReplacementGatePid =
        (await portReplacementGate.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]
          ?.pid ?? -1;
      if (portReplacementGatePid < 0) throw new Error('Port-replacement D04 gate PID is missing');
      const replacementPromise = replacePortRequest();
      const awaitPortReplacementWaiter = async (queryFragment: string, blockers: number[]) => {
        for (let attempt = 0; attempt < 200; attempt += 1) {
          const result = await requiredDiagnosticPool().query<{
            pid: number;
            blocker_pids: number[];
          }>(
            `SELECT a.pid,pg_catalog.pg_blocking_pids(a.pid) AS blocker_pids
               FROM pg_catalog.pg_stat_activity a
              WHERE a.datname=current_database() AND a.wait_event_type='Lock'
                AND position($2 IN a.query)>0
                AND pg_catalog.pg_blocking_pids(a.pid) && $1::integer[]
              LIMIT 1`,
            [blockers, queryFragment],
          );
          if (result.rows[0]) return result.rows[0];
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        return undefined;
      };
      const replacementWait = await awaitPortReplacementWaiter(
        'fiber.replace_port_with_connectivity',
        [portReplacementGatePid],
      );
      expect(replacementWait?.blocker_pids).toContain(portReplacementGatePid);
      const contenderPromise = fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-port-replacement-versus-connection-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: { kind: 'STRAND_END', id: replacementStrandEnd.strandEndId },
          endpointB: {
            kind: 'D04_PORT',
            id: activeReplacementPort.portId,
            version: activeReplacementPort.rowVersion,
          },
          metadata: { provenance: 'P02 port replacement lock pairing' },
        }),
      });
      const contenderWait = await awaitPortReplacementWaiter('fiber.create_connection', [
        portReplacementGatePid,
        replacementWait?.pid ?? -1,
      ]);
      expect(
        contenderWait?.blocker_pids.some((pid) =>
          [portReplacementGatePid, replacementWait?.pid].includes(pid),
        ),
      ).toBe(true);
      await portReplacementGate.query('COMMIT');
      replacementResultResponse = await replacementPromise;
      replacementConnectionContenderResponse = await contenderPromise;
      console.info(
        '[P02 ADR-0020/0024 port replacement versus connection lock pairing]',
        JSON.stringify({
          gatePid: portReplacementGatePid,
          replacementWait,
          contenderWait,
          replacementStatus: replacementResultResponse.status,
          contenderStatus: replacementConnectionContenderResponse.status,
        }),
      );
    } finally {
      await portReplacementGate.query('ROLLBACK').catch(() => undefined);
      portReplacementGate.release();
    }
    expect([409, 412]).toContain(replacementConnectionContenderResponse.status);
    if (replacementResultResponse.status !== 201) {
      throw new Error(
        `Coordinated port replacement failed (${replacementResultResponse.status}): ${await replacementResultResponse.text()}`,
      );
    }
    const replacementResult = (await replacementResultResponse.json()) as {
      predecessorPortId: string;
      successor: { portId: string; rowVersion: number; lifecycle: string };
      closedClaimIds: string[];
      replacedAt: string;
    };
    expect(replacementResult.predecessorPortId).toBe(activeReplacementPort.portId);
    expect(replacementResult.successor.portId).not.toBe(activeReplacementPort.portId);
    expect(replacementResult.closedClaimIds).toContain(replacementConnection.claimId);
    const successorPortActivation = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementResult.successor.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${replacementResult.successor.rowVersion}"`,
          'idempotency-key': `p02-port-replacement-successor-activate-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(successorPortActivation.status).toBe(200);
    replacementResult.successor = (await successorPortActivation.json()) as {
      portId: string;
      rowVersion: number;
      lifecycle: string;
    };
    const replacementHistory = await requiredDiagnosticPool().query<{
      lifecycle: string;
      valid_from: Date;
      valid_from_exact: string;
      valid_to: Date | null;
      hash_valid: boolean;
    }>(
      `SELECT snapshot_payload->'port'->>'lifecycle' AS lifecycle,valid_from,
              valid_from::text AS valid_from_exact,valid_to,
              snapshot_hash=extensions.digest(convert_to(snapshot_payload::text,'UTF8'),'sha256') AS hash_valid
         FROM fiber.d04_reference_snapshot
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid ORDER BY valid_from`,
      [tenantId, activeReplacementPort.portId],
    );
    const replacementStateChanges = replacementHistory.rows.filter(
      (row, index) =>
        index === 0 || row.lifecycle !== replacementHistory.rows[index - 1]?.lifecycle,
    );
    expect(replacementStateChanges.map((row) => row.lifecycle)).toEqual([
      'ACTIVE',
      'RETIRED',
      'REPLACED',
    ]);
    expect(replacementHistory.rows.every((row) => row.hash_valid)).toBe(true);
    expect(
      replacementHistory.rows.every(
        (row, index) =>
          index === 0 ||
          row.valid_from.getTime() >
            (replacementHistory.rows[index - 1]?.valid_from.getTime() ?? 0),
      ),
    ).toBe(true);
    expect(
      replacementHistory.rows.every(
        (row, index) =>
          index === replacementHistory.rows.length - 1 ||
          row.valid_to?.getTime() === replacementHistory.rows[index + 1]?.valid_from.getTime(),
      ),
    ).toBe(true);
    const replacementBoundaries = replacementStateChanges.slice(1);
    expect(replacementBoundaries).toHaveLength(2);
    for (const [index, transition] of replacementBoundaries.entries()) {
      const boundary = transition.valid_from_exact;
      const previousState = replacementStateChanges[index]?.lifecycle;
      const before = await requiredDiagnosticPool().query<{ lifecycle: string }>(
        `SELECT snapshot_payload->'port'->>'lifecycle' AS lifecycle
           FROM fiber.d04_reference_snapshot
          WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid
            AND valid_from <= $3::timestamptz - interval '1 microsecond'
            AND (valid_to IS NULL OR $3::timestamptz - interval '1 microsecond' < valid_to)`,
        [tenantId, activeReplacementPort.portId, boundary],
      );
      const at = await requiredDiagnosticPool().query<{ lifecycle: string }>(
        `SELECT snapshot_payload->'port'->>'lifecycle' AS lifecycle
           FROM fiber.d04_reference_snapshot
          WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid
            AND valid_from <= $3::timestamptz AND (valid_to IS NULL OR $3::timestamptz < valid_to)`,
        [tenantId, activeReplacementPort.portId, boundary],
      );
      expect(before.rows).toHaveLength(1);
      expect(at.rows).toHaveLength(1);
      expect(before.rows[0]?.lifecycle).toBe(previousState);
      expect(at.rows[0]?.lifecycle).toBe(transition.lifecycle);
    }
    expect(replacementHistory.rows[0]?.valid_to?.getTime()).toBe(
      replacementHistory.rows[1]?.valid_from.getTime(),
    );
    expect(replacementHistory.rows[1]?.valid_to?.getTime()).toBe(
      replacementHistory.rows[2]?.valid_from.getTime(),
    );
    const historicalReplacementTrace = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${new URLSearchParams({
        startKind: 'STRAND_END',
        startId: replacementStrandEnd.strandEndId,
        direction: 'FORWARD',
        destinationKind: 'D04_PORT',
        destinationId: activeReplacementPort.portId,
        asOf: new Date(Date.parse(replacementConnection.validFrom) + 5).toISOString(),
      })}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(historicalReplacementTrace.status).toBe(200);
    const historicalReplacementBody = (await historicalReplacementTrace.json()) as {
      status: string;
      segments: Array<{
        toD04Snapshot?: {
          portId: string;
          payload: { port: { lifecycle: string } };
        };
      }>;
    };
    expect(historicalReplacementBody.status).toBe('COMPLETE');
    expect(historicalReplacementBody.segments).toContainEqual(
      expect.objectContaining({
        toD04Snapshot: expect.objectContaining({
          portId: activeReplacementPort.portId,
          payload: expect.objectContaining({
            port: expect.objectContaining({ lifecycle: 'ACTIVE' }),
          }),
        }),
      }),
    );
    const replacedAsOfTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${new URLSearchParams({
        startKind: 'STRAND_END',
        startId: replacementStrandEnd.strandEndId,
        direction: 'FORWARD',
        destinationKind: 'D04_PORT',
        destinationId: activeReplacementPort.portId,
        asOf: new Date(Date.parse(replacementResult.replacedAt) + 5).toISOString(),
      })}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(replacedAsOfTraceResponse.status).toBe(200);
    const replacedAsOfTrace = (await replacedAsOfTraceResponse.json()) as {
      status: string;
      segments: Array<{
        toD04Snapshot?: { portId: string; payload: { port: { lifecycle: string } } };
      }>;
    };
    expect(replacedAsOfTrace.status).not.toBe('COMPLETE');
    expect(
      replacedAsOfTrace.segments.some(
        (segment) => segment.toD04Snapshot?.portId === replacementResult.successor.portId,
      ),
    ).toBe(false);
    const snapshotCountBeforeReplay = replacementHistory.rows.length;
    const replacementSideEffectsBeforeReplay = await requiredDiagnosticPool().query<{
      audit_count: number;
      outbox_count: number;
      idempotency_count: number;
    }>(
      `SELECT (SELECT count(*)::integer FROM audit.audit_event
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
              (SELECT count(*)::integer FROM infra.outbox_event
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
              (SELECT count(*)::integer FROM infra.idempotency_record
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS idempotency_count`,
      [tenantId],
    );
    const portReplacementReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/ports/${activeReplacementPort.portId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${predecessorBeforeReplacement.rowVersion}"`,
          'idempotency-key': replacementIdempotencyKey,
        },
        body: JSON.stringify(replacementRequest),
      },
    );
    expect(portReplacementReplay.status).toBe(201);
    const portReplacementReplayBody = (await portReplacementReplay.json()) as {
      successor: { portId: string };
      replayed: boolean;
    };
    expect(portReplacementReplayBody).toMatchObject({
      successor: { portId: replacementResult.successor.portId },
      replayed: true,
    });
    const snapshotCountAfterReplay = await requiredDiagnosticPool().query<{ count: number }>(
      `SELECT count(*)::integer AS count FROM fiber.d04_reference_snapshot
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid`,
      [tenantId, activeReplacementPort.portId],
    );
    expect(snapshotCountAfterReplay.rows[0]?.count).toBe(snapshotCountBeforeReplay);
    const replacementSideEffectsAfterReplay = await requiredDiagnosticPool().query(
      `SELECT (SELECT count(*)::integer FROM audit.audit_event
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
              (SELECT count(*)::integer FROM infra.outbox_event
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
              (SELECT count(*)::integer FROM infra.idempotency_record
                WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS idempotency_count`,
      [tenantId],
    );
    expect(replacementSideEffectsAfterReplay.rows[0]).toEqual(
      replacementSideEffectsBeforeReplay.rows[0],
    );
    const successorReference = await requiredDiagnosticPool().query<{ count: number }>(
      `SELECT count(*)::integer AS count FROM fiber.endpoint_port_ref
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid`,
      [tenantId, replacementResult.successor.portId],
    );
    expect(successorReference.rows[0]?.count).toBe(0);

    const successorPortCurrentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementResult.successor.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(successorPortCurrentResponse.status).toBe(200);
    const successorPortCurrent = (await successorPortCurrentResponse.json()) as {
      rowVersion: number;
    };
    let equipmentReplacementConnectionResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-equipment-replacement-claim-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: { kind: 'STRAND_END', id: replacementStrandEnd.strandEndId },
          endpointB: {
            kind: 'D04_PORT',
            id: replacementResult.successor.portId,
            version: successorPortCurrent.rowVersion,
          },
          metadata: { provenance: 'P02 coordinated equipment replacement test' },
        }),
      },
    );
    expect(equipmentReplacementConnectionResponse.status).toBe(201);
    let equipmentReplacementConnection = (await equipmentReplacementConnectionResponse.json()) as {
      claimId: string;
      validFrom: string;
    };
    const replacementOutputCreate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}/ports`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-equipment-replacement-output-${randomUUID()}`,
        },
        body: JSON.stringify({
          portKey: 'equipment-replacement-output',
          label: 'Equipment replacement output',
          portType: 'OPTICAL',
          connector: 'SC/APC',
          direction: 'BIDIRECTIONAL',
          fiberMode: 'SINGLE_MODE',
          wavelengthNm: 1550,
          reachM: 10000,
        }),
      },
    );
    expect(replacementOutputCreate.status).toBe(201);
    const replacementOutput = (await replacementOutputCreate.json()) as {
      portId: string;
      rowVersion: number;
    };
    const replacementOutputActivation = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementOutput.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${replacementOutput.rowVersion}"`,
          'idempotency-key': `p02-equipment-replacement-output-activate-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(replacementOutputActivation.status).toBe(200);
    const activeReplacementOutput = (await replacementOutputActivation.json()) as {
      portId: string;
      rowVersion: number;
    };
    const currentReplacementInputResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementResult.successor.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(currentReplacementInputResponse.status).toBe(200);
    const currentReplacementInput = (await currentReplacementInputResponse.json()) as {
      rowVersion: number;
    };
    const equipmentCurrentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(equipmentCurrentResponse.status).toBe(200);
    const equipmentCurrent = (await equipmentCurrentResponse.json()) as {
      equipmentId: string;
      rowVersion: number;
      equipmentTypeKey: string;
      lifecycle: string;
      connectivityState: string;
    };
    const replacementMappingResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-equipment-replacement-map-${randomUUID()}`,
        },
        body: JSON.stringify({
          code: `replacement-${randomUUID().slice(0, 8)}`,
          splitterEquipmentId: replacementEquipment.equipmentId,
          splitterEquipmentVersion: equipmentCurrent.rowVersion,
          inputPort: {
            portId: replacementResult.successor.portId,
            portVersion: currentReplacementInput.rowVersion,
          },
          outputs: [
            {
              portId: activeReplacementOutput.portId,
              portVersion: activeReplacementOutput.rowVersion,
              position: 1,
            },
          ],
          declaredRatio: '1:2',
          declaredCapacity: 2,
        }),
      },
    );
    if (replacementMappingResponse.status !== 201) {
      throw new Error(
        `Equipment replacement splitter map failed (${replacementMappingResponse.status}): ${await replacementMappingResponse.text()}`,
      );
    }
    const replacementMap = (await replacementMappingResponse.json()) as { groupId: string };
    const moveLocationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-splitter-move-location-${randomUUID()}`,
        },
        body: JSON.stringify({
          locationCode: `splitter-move-${randomUUID().slice(0, 8)}`,
          name: 'Moved splitter rack',
          kind: 'RACK',
        }),
      },
    );
    expect(moveLocationResponse.status).toBe(201);
    const moveLocation = (await moveLocationResponse.json()) as { locationId: string };
    const equipmentVersionBeforeMoveResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(equipmentVersionBeforeMoveResponse.status).toBe(200);
    const equipmentVersionBeforeMove = (await equipmentVersionBeforeMoveResponse.json()) as {
      rowVersion: number;
    };
    const coordinatedMoveKey = `p02-equipment-coordinated-move-${randomUUID()}`;
    const readMoveState = async () => {
      const state = await requiredDiagnosticPool().query(
        `SELECT
           (SELECT to_jsonb(e) FROM physical.equipment e
             WHERE e.tenant_id=$1::uuid AND e.id=$2::uuid) AS equipment,
           (SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.installation_id),'[]'::jsonb)
              FROM physical.equipment_installation i
             WHERE i.tenant_id=$1::uuid AND i.equipment_id=$2::uuid) AS installations,
           (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.id),'[]'::jsonb)
              FROM fiber.connection_claim c
              JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
              JOIN fiber.endpoint_port_ref pr ON pr.tenant_id=ce.tenant_id AND pr.endpoint_id=ce.endpoint_id
             WHERE c.tenant_id=$1::uuid AND pr.physical_port_id IN
               (SELECT p.id FROM physical.physical_port p WHERE p.tenant_id=$1::uuid AND p.equipment_id=$2::uuid)) AS claims,
           (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]'::jsonb)
              FROM fiber.splitter_port_assignment a
             WHERE a.tenant_id=$1::uuid AND a.physical_port_id IN
               (SELECT p.id FROM physical.physical_port p WHERE p.tenant_id=$1::uuid AND p.equipment_id=$2::uuid)) AS assignments,
           (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.physical_port_id,s.valid_from),'[]'::jsonb)
              FROM fiber.d04_reference_snapshot s
             WHERE s.tenant_id=$1::uuid AND s.physical_port_id IN
               (SELECT p.id FROM physical.physical_port p WHERE p.tenant_id=$1::uuid AND p.equipment_id=$2::uuid)) AS snapshots,
           (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.clearance_id),'[]'::jsonb)
              FROM physical.connectivity_clearance c
             WHERE c.tenant_id=$1::uuid AND c.target_kind='EQUIPMENT' AND c.target_id=$2::uuid) AS clearances,
           (SELECT COALESCE(jsonb_agg(to_jsonb(g) ORDER BY g.id),'[]'::jsonb)
              FROM fiber.splitter_map_group g
             WHERE g.tenant_id=$1::uuid AND g.splitter_equipment_id=$2::uuid) AS groups,
           (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.shard_id),'[]'::jsonb)
              FROM fiber.topology_revision_shard r
             WHERE r.tenant_id=$1::uuid AND r.shard_id IN
               (SELECT DISTINCT fiber.endpoint_revision_shard(pr.endpoint_id)
                  FROM fiber.endpoint_port_ref pr
                  JOIN physical.physical_port p ON p.tenant_id=pr.tenant_id AND p.id=pr.physical_port_id
                 WHERE pr.tenant_id=$1::uuid AND p.equipment_id=$2::uuid)) AS revisions,
           (SELECT count(*)::integer FROM audit.audit_event
             WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
           (SELECT count(*)::integer FROM infra.outbox_event
             WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
           (SELECT count(*)::integer FROM infra.idempotency_record
             WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND idempotency_key=$3) AS idempotency_count`,
        [tenantId, replacementEquipment.equipmentId, coordinatedMoveKey],
      );
      return state.rows[0];
    };
    const moveStateBeforeInjectedFailure = await readMoveState();
    const moveFailureConstraint = `it_move_fail_${randomUUID().replaceAll('-', '')}`;
    await requiredMigrationPool().query(
      `ALTER TABLE physical.equipment_installation ADD CONSTRAINT ${moveFailureConstraint} ` +
        `CHECK (location_id <> '${moveLocation.locationId}'::uuid) NOT VALID`,
    );
    const failedMoveResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${replacementEquipment.equipmentId}/move`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${equipmentVersionBeforeMove.rowVersion}"`,
          'idempotency-key': coordinatedMoveKey,
        },
        body: JSON.stringify({
          locationId: moveLocation.locationId,
          reason: 'P02 injected D04 move failure',
        }),
      },
    );
    expect(failedMoveResponse.status).toBe(409);
    expect(await readMoveState()).toEqual(moveStateBeforeInjectedFailure);
    await requiredMigrationPool().query(
      `ALTER TABLE physical.equipment_installation DROP CONSTRAINT ${moveFailureConstraint}`,
    );
    const coordinatedMoveResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${replacementEquipment.equipmentId}/move`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${equipmentVersionBeforeMove.rowVersion}"`,
          'idempotency-key': coordinatedMoveKey,
        },
        body: JSON.stringify({
          locationId: moveLocation.locationId,
          reason: 'P02 coordinated move verification',
        }),
      },
    );
    if (coordinatedMoveResponse.status !== 200) {
      throw new Error(
        `Coordinated splitter move failed (${coordinatedMoveResponse.status}): ${await coordinatedMoveResponse.text()}`,
      );
    }
    const coordinatedMove = (await coordinatedMoveResponse.json()) as {
      equipment: { equipmentId: string; rowVersion: number; lifecycle: string };
      closedClaimIds: string[];
      closedSplitterGroupIds: string[];
      retainedSplitterGroupIds: string[];
      movedAt: string;
      replayed: boolean;
    };
    expect(coordinatedMove).toMatchObject({
      equipment: { equipmentId: replacementEquipment.equipmentId, lifecycle: 'INSTALLED' },
      replayed: false,
    });
    expect(coordinatedMove.closedClaimIds).toContain(equipmentReplacementConnection.claimId);
    expect(coordinatedMove.closedSplitterGroupIds).toEqual([]);
    expect(coordinatedMove.retainedSplitterGroupIds).toContain(replacementMap.groupId);
    const moveCommittedState = await readMoveState();
    expect(moveCommittedState?.idempotency_count).toBe(1);
    expect(moveCommittedState?.audit_count).toBeGreaterThan(
      moveStateBeforeInjectedFailure?.audit_count,
    );
    expect(moveCommittedState?.outbox_count).toBeGreaterThan(
      moveStateBeforeInjectedFailure?.outbox_count,
    );
    const mappingMoveEvent = await requiredDiagnosticPool().query<{
      event_count: number;
      aggregate_version: number;
    }>(
      `SELECT count(*)::integer AS event_count,max(aggregate_version)::integer AS aggregate_version
         FROM infra.outbox_event
        WHERE scope_kind='TENANT' AND scope_id=$1::uuid AND producer_domain='D05'
          AND aggregate_ref=$2::uuid AND event_type='splitter.mapping.changed.v1'`,
      [tenantId, replacementMap.groupId],
    );
    expect(mappingMoveEvent.rows[0]?.event_count).toBe(2);
    expect(mappingMoveEvent.rows[0]?.aggregate_version).toBeGreaterThan(0);
    const moveClearanceState = await requiredDiagnosticPool().query<{ consumed_count: number }>(
      `SELECT count(*)::integer AS consumed_count FROM physical.connectivity_clearance
        WHERE tenant_id=$1::uuid AND target_kind='EQUIPMENT' AND target_id=$2::uuid
          AND operation='MOVE' AND consumed_at IS NOT NULL`,
      [tenantId, replacementEquipment.equipmentId],
    );
    expect(moveClearanceState.rows[0]?.consumed_count).toBe(1);
    const movedAsOfTraceResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${new URLSearchParams({
        startKind: 'STRAND_END',
        startId: replacementStrandEnd.strandEndId,
        direction: 'FORWARD',
        destinationKind: 'D04_PORT',
        destinationId: replacementResult.successor.portId,
        asOf: new Date(Date.parse(coordinatedMove.movedAt) + 5).toISOString(),
      })}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(movedAsOfTraceResponse.status).toBe(200);
    expect(((await movedAsOfTraceResponse.json()) as { status: string }).status).toBe(
      'DISCONNECTED',
    );
    const moveHistory = await requiredDiagnosticPool().query<{
      valid_from: Date;
      valid_to: Date | null;
      equipment_id: string;
      equipment_lifecycle: string;
      location_id: string | null;
      hash_valid: boolean;
    }>(
      `SELECT s.valid_from,s.valid_to,s.d04_equipment_id::text AS equipment_id,
              s.snapshot_payload->'equipment'->>'lifecycle' AS equipment_lifecycle,
              s.snapshot_payload->'equipment'->'currentInstallation'->>'locationId' AS location_id,
              s.snapshot_hash=extensions.digest(convert_to(s.snapshot_payload::text,'UTF8'),'sha256') AS hash_valid
         FROM fiber.d04_reference_snapshot s
        WHERE s.tenant_id=$1::uuid AND s.physical_port_id=$2::uuid ORDER BY s.valid_from`,
      [tenantId, replacementResult.successor.portId],
    );
    expect(moveHistory.rows.at(-1)).toMatchObject({
      equipment_id: replacementEquipment.equipmentId,
      equipment_lifecycle: 'INSTALLED',
      location_id: moveLocation.locationId,
      hash_valid: true,
    });
    expect(moveHistory.rows.at(-2)?.valid_to?.getTime()).toBe(
      moveHistory.rows.at(-1)?.valid_from.getTime(),
    );
    expect(
      moveHistory.rows.every(
        (row, index) =>
          index === 0 ||
          row.valid_from.getTime() > (moveHistory.rows[index - 1]?.valid_from.getTime() ?? 0),
      ),
    ).toBe(true);
    // Run a second move immediately after the first. The same physical port
    // identity/version pair must acquire a strictly later equipment version
    // snapshot, with the half-open boundary selecting the new location.
    const rapidMoveLocationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-splitter-rapid-move-location-${randomUUID()}`,
        },
        body: JSON.stringify({
          locationCode: `rapid-move-${randomUUID().slice(0, 8)}`,
          name: 'Rapid consecutive move verification',
          kind: 'RACK',
        }),
      },
    );
    expect(rapidMoveLocationResponse.status).toBe(201);
    const rapidMoveLocation = (await rapidMoveLocationResponse.json()) as { locationId: string };
    const equipmentBeforeRapidMoveResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}`,
      { headers: ownerHeaders },
    );
    expect(equipmentBeforeRapidMoveResponse.status).toBe(200);
    const equipmentBeforeRapidMove = (await equipmentBeforeRapidMoveResponse.json()) as {
      rowVersion: number;
    };
    const rapidMoveKey = `p02-equipment-rapid-consecutive-move-${randomUUID()}`;
    const rapidMoveRequest = () =>
      fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${replacementEquipment.equipmentId}/move`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${equipmentBeforeRapidMove.rowVersion}"`,
            'idempotency-key': rapidMoveKey,
          },
          body: JSON.stringify({
            locationId: rapidMoveLocation.locationId,
            reason: 'P02 rapid consecutive snapshot boundary verification',
          }),
        },
      );
    const portBeforeConcurrentMove = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementResult.successor.portId}`,
      { headers: ownerHeaders },
    );
    expect(portBeforeConcurrentMove.status).toBe(200);
    const concurrentMovePort = (await portBeforeConcurrentMove.json()) as { rowVersion: number };
    const rapidMoveGate = await requiredDiagnosticPool().connect();
    let rapidMoveGatePid = -1;
    let rapidMoveResponse: Response;
    let concurrentConnectionResponse: Response;
    try {
      await rapidMoveGate.query('BEGIN');
      await rapidMoveGate.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      await rapidMoveGate.query(
        `SELECT id FROM physical.equipment
          WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE`,
        [tenantId, replacementEquipment.equipmentId],
      );
      rapidMoveGatePid =
        (await rapidMoveGate.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]
          ?.pid ?? -1;
      if (rapidMoveGatePid < 0) throw new Error('Rapid-move D04 lock gate has no backend PID');
      const movePromise = rapidMoveRequest();
      const awaitPairWaiter = async (queryFragment: string, blockerPids: number[]) => {
        for (let attempt = 0; attempt < 200; attempt += 1) {
          const result = await requiredDiagnosticPool().query<{
            pid: number;
            blocker_pids: number[];
          }>(
            `SELECT a.pid,pg_catalog.pg_blocking_pids(a.pid) AS blocker_pids
               FROM pg_catalog.pg_stat_activity a
              WHERE a.datname=current_database() AND a.wait_event_type='Lock'
                AND position($2 IN a.query)>0
                AND pg_catalog.pg_blocking_pids(a.pid) && $1::integer[]
              LIMIT 1`,
            [blockerPids, queryFragment],
          );
          if (result.rows[0]) return result.rows[0];
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        return undefined;
      };
      const moveWait = await awaitPairWaiter('fiber.move_splitter_equipment_with_connectivity', [
        rapidMoveGatePid,
      ]);
      expect(moveWait?.blocker_pids).toContain(rapidMoveGatePid);
      const concurrentConnectionPromise = fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': `p02-move-versus-connect-${randomUUID()}`,
          },
          body: JSON.stringify({
            claimKind: 'TERMINATION',
            endpointA: { kind: 'STRAND_END', id: replacementStrandEnd.strandEndId },
            endpointB: {
              kind: 'D04_PORT',
              id: replacementResult.successor.portId,
              version: concurrentMovePort.rowVersion,
            },
            metadata: { provenance: 'P02 coordinated move lock pairing' },
          }),
        },
      );
      const connectionWait = await awaitPairWaiter('fiber.create_connection', [
        rapidMoveGatePid,
        moveWait?.pid ?? -1,
      ]);
      expect(
        connectionWait?.blocker_pids.some((pid) => [rapidMoveGatePid, moveWait?.pid].includes(pid)),
      ).toBe(true);
      await rapidMoveGate.query('COMMIT');
      rapidMoveResponse = await movePromise;
      concurrentConnectionResponse = await concurrentConnectionPromise;
      console.info(
        '[P02 ADR-0020/0026 D05 move versus connection D04-lock pairing]',
        JSON.stringify({
          blockerPid: rapidMoveGatePid,
          moveWait,
          connectionWait,
          moveStatus: rapidMoveResponse.status,
          connectionStatus: concurrentConnectionResponse.status,
        }),
      );
    } finally {
      await rapidMoveGate.query('ROLLBACK').catch(() => undefined);
      rapidMoveGate.release();
    }
    expect([200, 412]).toContain(rapidMoveResponse.status);
    expect(concurrentConnectionResponse.status).toBe(201);
    const concurrentConnection = (await concurrentConnectionResponse.json()) as { claimId: string };
    const closeConcurrentConnection = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections/${concurrentConnection.claimId}/close`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': '"1"',
          'idempotency-key': `p02-move-versus-connect-close-${randomUUID()}`,
        },
      },
    );
    expect(closeConcurrentConnection.status).toBe(200);
    if (rapidMoveResponse.status === 412) {
      const equipmentForMoveRetry = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}`,
        { headers: ownerHeaders },
      );
      expect(equipmentForMoveRetry.status).toBe(200);
      const retryVersion = (await equipmentForMoveRetry.json()) as { rowVersion: number };
      const retryMoveResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${replacementEquipment.equipmentId}/move`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${retryVersion.rowVersion}"`,
            'idempotency-key': `p02-equipment-rapid-consecutive-move-retry-${randomUUID()}`,
          },
          body: JSON.stringify({
            locationId: rapidMoveLocation.locationId,
            reason: 'P02 rapid consecutive snapshot boundary retry',
          }),
        },
      );
      expect(retryMoveResponse.status).toBe(200);
      rapidMoveResponse = retryMoveResponse;
    }
    if (rapidMoveResponse.status !== 200) {
      throw new Error(
        `Rapid consecutive splitter move failed (${rapidMoveResponse.status}): ${await rapidMoveResponse.text()}`,
      );
    }
    const rapidMove = (await rapidMoveResponse.json()) as {
      equipment: { rowVersion: number };
    };
    const rapidMoveHistory = await requiredDiagnosticPool().query<{
      physical_port_id: string;
      port_version: string;
      equipment_version: string;
      valid_from: Date;
      valid_from_exact: string;
      valid_to: Date | null;
      interval_contiguous: boolean;
      boundary_monotonic: boolean;
      location_id: string | null;
      hash_valid: boolean;
    }>(
      `SELECT s.physical_port_id::text,s.d04_port_row_version::text AS port_version,
              s.d04_equipment_row_version::text AS equipment_version,s.valid_from,
              s.valid_from::text AS valid_from_exact,s.valid_to,
              lag(s.valid_to) OVER (ORDER BY s.valid_from)=s.valid_from AS interval_contiguous,
              (lag(s.valid_from) OVER (ORDER BY s.valid_from) IS NULL OR
               s.valid_from>lag(s.valid_from) OVER (ORDER BY s.valid_from)) AS boundary_monotonic,
              s.snapshot_payload->'equipment'->'currentInstallation'->>'locationId' AS location_id,
              s.snapshot_hash=extensions.digest(convert_to(s.snapshot_payload::text,'UTF8'),'sha256') AS hash_valid
         FROM fiber.d04_reference_snapshot s
        WHERE s.tenant_id=$1::uuid AND s.physical_port_id=$2::uuid ORDER BY s.valid_from`,
      [tenantId, replacementResult.successor.portId],
    );
    const previousRapidSnapshot = rapidMoveHistory.rows.at(-2);
    const currentRapidSnapshot = rapidMoveHistory.rows.at(-1);
    expect(currentRapidSnapshot).toMatchObject({
      location_id: rapidMoveLocation.locationId,
      equipment_version: String(rapidMove.equipment.rowVersion),
      hash_valid: true,
    });
    expect(currentRapidSnapshot?.interval_contiguous).toBe(true);
    expect(currentRapidSnapshot?.boundary_monotonic).toBe(true);
    expect(currentRapidSnapshot?.physical_port_id).toBe(previousRapidSnapshot?.physical_port_id);
    expect(currentRapidSnapshot?.port_version).toBe(previousRapidSnapshot?.port_version);
    const beforeRapidBoundary = await requiredDiagnosticPool().query<{
      location_id: string | null;
    }>(
      `SELECT snapshot_payload->'equipment'->'currentInstallation'->>'locationId' AS location_id
         FROM fiber.d04_reference_snapshot
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid
          AND valid_from <= $3::timestamptz - interval '1 microsecond'
          AND (valid_to IS NULL OR $3::timestamptz - interval '1 microsecond' < valid_to)`,
      [tenantId, replacementResult.successor.portId, currentRapidSnapshot?.valid_from_exact],
    );
    const atRapidBoundary = await requiredDiagnosticPool().query<{ location_id: string | null }>(
      `SELECT snapshot_payload->'equipment'->'currentInstallation'->>'locationId' AS location_id
         FROM fiber.d04_reference_snapshot
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid
          AND valid_from <= $3::timestamptz AND (valid_to IS NULL OR $3::timestamptz < valid_to)`,
      [tenantId, replacementResult.successor.portId, currentRapidSnapshot?.valid_from_exact],
    );
    expect(beforeRapidBoundary.rows).toEqual([{ location_id: moveLocation.locationId }]);
    expect(atRapidBoundary.rows).toEqual([{ location_id: rapidMoveLocation.locationId }]);
    const moveCountsBeforeReplay = await requiredDiagnosticPool().query(
      `SELECT (SELECT count(*)::integer FROM audit.audit_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
              (SELECT count(*)::integer FROM infra.outbox_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
              (SELECT count(*)::integer FROM infra.idempotency_record WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS idempotency_count`,
      [tenantId],
    );
    const moveReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${replacementEquipment.equipmentId}/move`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${equipmentVersionBeforeMove.rowVersion}"`,
          'idempotency-key': coordinatedMoveKey,
        },
        body: JSON.stringify({
          locationId: moveLocation.locationId,
          reason: 'P02 coordinated move verification',
        }),
      },
    );
    expect(moveReplay.status).toBe(200);
    expect(((await moveReplay.json()) as { replayed: boolean }).replayed).toBe(true);
    const moveReplayCounts = await requiredDiagnosticPool().query(
      `SELECT (SELECT count(*)::integer FROM audit.audit_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS audit_count,
              (SELECT count(*)::integer FROM infra.outbox_event WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS outbox_count,
              (SELECT count(*)::integer FROM infra.idempotency_record WHERE scope_kind='TENANT' AND scope_id=$1::uuid) AS idempotency_count`,
      [tenantId],
    );
    expect(moveReplayCounts.rows[0]).toEqual(moveCountsBeforeReplay.rows[0]);
    // Re-establish the closed claim after the move; the splitter mapping stays
    // bound to stable D04 port identities and its equipment version is rebased.
    const equipmentAfterMovePort = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${replacementResult.successor.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    if (equipmentAfterMovePort.status !== 200) {
      throw new Error(`Moved splitter input is unavailable (${equipmentAfterMovePort.status})`);
    }
    const movedInput = (await equipmentAfterMovePort.json()) as {
      rowVersion: number;
      equipmentId: string;
      lifecycle: string;
    };
    const equipmentAfterMoveOutputResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${activeReplacementOutput.portId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    if (equipmentAfterMoveOutputResponse.status !== 200) {
      throw new Error(
        `Moved splitter output is unavailable (${equipmentAfterMoveOutputResponse.status})`,
      );
    }
    const movedOutput = (await equipmentAfterMoveOutputResponse.json()) as {
      rowVersion: number;
      equipmentId: string;
      lifecycle: string;
    };
    expect(movedInput.equipmentId).toBe(replacementEquipment.equipmentId);
    expect(movedOutput.equipmentId).toBe(replacementEquipment.equipmentId);
    equipmentReplacementConnectionResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/connections`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-equipment-replacement-claim-after-move-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: { kind: 'STRAND_END', id: replacementStrandEnd.strandEndId },
          endpointB: {
            kind: 'D04_PORT',
            id: replacementResult.successor.portId,
            version: movedInput.rowVersion,
          },
          metadata: { provenance: 'P02 post-move equipment replacement verification' },
        }),
      },
    );
    expect(equipmentReplacementConnectionResponse.status).toBe(201);
    equipmentReplacementConnection = (await equipmentReplacementConnectionResponse.json()) as {
      claimId: string;
      validFrom: string;
    };
    const equipmentCurrentAfterMapResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${replacementEquipment.equipmentId}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(equipmentCurrentAfterMapResponse.status).toBe(200);
    const equipmentCurrentAfterMap = (await equipmentCurrentAfterMapResponse.json()) as {
      rowVersion: number;
    };
    const equipmentReplacementKey = `p02-equipment-coordinated-replace-${randomUUID()}`;
    const equipmentReplacementRequest = () =>
      fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/splitter-equipment/${replacementEquipment.equipmentId}/replace`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${equipmentCurrentAfterMap.rowVersion}"`,
            'idempotency-key': equipmentReplacementKey,
          },
          body: JSON.stringify({
            successor: {
              typeKey: 'SPLITTER',
              displayName: 'Coordinated splitter successor',
              specifications: {},
              copyPorts: false,
            },
            reason: 'P02 coordinated equipment replacement integration test',
          }),
        },
      );
    const equipmentReplacementGate = await requiredDiagnosticPool().connect();
    let coordinatedEquipmentReplacementResponse: Response;
    let replacementContenderResponse: Response;
    let replacementGatePid = -1;
    try {
      await equipmentReplacementGate.query('BEGIN');
      await equipmentReplacementGate.query("SELECT set_config('app.tenant_id',$1,true)", [
        tenantId,
      ]);
      await equipmentReplacementGate.query(
        `SELECT id FROM physical.equipment
          WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE`,
        [tenantId, replacementEquipment.equipmentId],
      );
      replacementGatePid =
        (await equipmentReplacementGate.query<{ pid: number }>('SELECT pg_backend_pid() AS pid'))
          .rows[0]?.pid ?? -1;
      if (replacementGatePid < 0) throw new Error('Equipment-replacement D04 gate PID is missing');
      const replacementPromise = equipmentReplacementRequest();
      const awaitReplacementWaiter = async (queryFragment: string, blockers: number[]) => {
        for (let attempt = 0; attempt < 200; attempt += 1) {
          const result = await requiredDiagnosticPool().query<{
            pid: number;
            blocker_pids: number[];
          }>(
            `SELECT a.pid,pg_catalog.pg_blocking_pids(a.pid) AS blocker_pids
               FROM pg_catalog.pg_stat_activity a
              WHERE a.datname=current_database() AND a.wait_event_type='Lock'
                AND position($2 IN a.query)>0
                AND pg_catalog.pg_blocking_pids(a.pid) && $1::integer[]
              LIMIT 1`,
            [blockers, queryFragment],
          );
          if (result.rows[0]) return result.rows[0];
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        return undefined;
      };
      const replacementWait = await awaitReplacementWaiter(
        'fiber.replace_splitter_equipment_with_connectivity',
        [replacementGatePid],
      );
      expect(replacementWait?.blocker_pids).toContain(replacementGatePid);
      const contenderPromise = fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-equipment-replacement-versus-connection-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: { kind: 'STRAND_END', id: replacementStrandEnd.strandEndId },
          endpointB: {
            kind: 'D04_PORT',
            id: replacementResult.successor.portId,
            version: movedInput.rowVersion,
          },
          metadata: { provenance: 'P02 equipment replacement lock pairing' },
        }),
      });
      const contenderWait = await awaitReplacementWaiter('fiber.create_connection', [
        replacementGatePid,
        replacementWait?.pid ?? -1,
      ]);
      expect(
        contenderWait?.blocker_pids.some((pid) =>
          [replacementGatePid, replacementWait?.pid].includes(pid),
        ),
      ).toBe(true);
      await equipmentReplacementGate.query('COMMIT');
      coordinatedEquipmentReplacementResponse = await replacementPromise;
      replacementContenderResponse = await contenderPromise;
      console.info(
        '[P02 ADR-0020/0025 equipment replacement versus connection lock pairing]',
        JSON.stringify({
          gatePid: replacementGatePid,
          replacementWait,
          contenderWait,
          replacementStatus: coordinatedEquipmentReplacementResponse.status,
          contenderStatus: replacementContenderResponse.status,
        }),
      );
    } finally {
      await equipmentReplacementGate.query('ROLLBACK').catch(() => undefined);
      equipmentReplacementGate.release();
    }
    if (coordinatedEquipmentReplacementResponse.status !== 201) {
      throw new Error(
        `Coordinated equipment replacement failed (${coordinatedEquipmentReplacementResponse.status}): ${await coordinatedEquipmentReplacementResponse.text()}; current=${JSON.stringify(equipmentCurrent)}`,
      );
    }
    expect([409, 412]).toContain(replacementContenderResponse.status);
    const coordinatedEquipmentReplacement =
      (await coordinatedEquipmentReplacementResponse.json()) as {
        predecessorEquipmentId: string;
        successor: { equipmentId: string };
        retiredPortIds: string[];
        closedClaimIds: string[];
        closedSplitterGroupIds: string[];
      };
    expect(coordinatedEquipmentReplacement.predecessorEquipmentId).toBe(
      replacementEquipment.equipmentId,
    );
    expect(coordinatedEquipmentReplacement.successor.equipmentId).not.toBe(
      replacementEquipment.equipmentId,
    );
    expect(coordinatedEquipmentReplacement.retiredPortIds).toContain(
      replacementResult.successor.portId,
    );
    expect(coordinatedEquipmentReplacement.closedClaimIds).toContain(
      equipmentReplacementConnection.claimId,
    );
    expect(coordinatedEquipmentReplacement.closedSplitterGroupIds).toContain(
      replacementMap.groupId,
    );
    const equipmentReplacementHistory = await requiredDiagnosticPool().query<{
      port_lifecycle: string;
      equipment_lifecycle: string;
      equipment_id: string;
      hash_valid: boolean;
      valid_from: Date;
      valid_to: Date | null;
    }>(
      `SELECT snapshot_payload->'port'->>'lifecycle' AS port_lifecycle,
              snapshot_payload->'equipment'->>'lifecycle' AS equipment_lifecycle,
              d04_equipment_id::text AS equipment_id,
              snapshot_hash=extensions.digest(convert_to(snapshot_payload::text,'UTF8'),'sha256') AS hash_valid,
              valid_from,valid_to
         FROM fiber.d04_reference_snapshot
        WHERE tenant_id=$1::uuid AND physical_port_id=$2::uuid ORDER BY valid_from`,
      [tenantId, replacementResult.successor.portId],
    );
    const equipmentPortStateChanges = equipmentReplacementHistory.rows.filter(
      (row, index) =>
        index === 0 ||
        row.port_lifecycle !== equipmentReplacementHistory.rows[index - 1]?.port_lifecycle,
    );
    const equipmentStateChanges = equipmentReplacementHistory.rows.filter(
      (row, index) =>
        index === 0 ||
        row.equipment_lifecycle !==
          equipmentReplacementHistory.rows[index - 1]?.equipment_lifecycle,
    );
    expect(equipmentPortStateChanges.map((row) => row.port_lifecycle)).toEqual([
      'ACTIVE',
      'RETIRED',
    ]);
    expect(equipmentStateChanges.map((row) => row.equipment_lifecycle)).toEqual([
      'INSTALLED',
      'REPLACED',
    ]);
    expect(equipmentReplacementHistory.rows.every((row) => row.hash_valid)).toBe(true);
    expect(
      equipmentReplacementHistory.rows.every(
        (row) => row.equipment_id === replacementEquipment.equipmentId,
      ),
    ).toBe(true);
    expect(
      equipmentReplacementHistory.rows
        .slice(0, -1)
        .every(
          (row, index) =>
            row.valid_to?.getTime() ===
            equipmentReplacementHistory.rows[index + 1]?.valid_from.getTime(),
        ),
    ).toBe(true);
    const historicalEquipmentReplacementTrace = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/traces?${new URLSearchParams({
        startKind: 'STRAND_END',
        startId: replacementStrandEnd.strandEndId,
        direction: 'FORWARD',
        destinationKind: 'D04_PORT',
        destinationId: replacementResult.successor.portId,
        asOf: new Date(Date.parse(equipmentReplacementConnection.validFrom) + 5).toISOString(),
      })}`,
      { headers: { cookie: `__Host-fm_session=${sessionsByRole.owner.sessionId}` } },
    );
    expect(historicalEquipmentReplacementTrace.status).toBe(200);
    const historicalEquipmentTraceBody = (await historicalEquipmentReplacementTrace.json()) as {
      status: string;
      segments: Array<{
        toD04Snapshot?: {
          portId: string;
          equipmentId: string;
          payload: { equipment: { lifecycle: string } };
        };
      }>;
    };
    expect(historicalEquipmentTraceBody.status).toBe('COMPLETE');
    expect(historicalEquipmentTraceBody.segments).toContainEqual(
      expect.objectContaining({
        toD04Snapshot: expect.objectContaining({
          portId: replacementResult.successor.portId,
          equipmentId: replacementEquipment.equipmentId,
          payload: expect.objectContaining({
            equipment: expect.objectContaining({ lifecycle: 'INSTALLED' }),
          }),
        }),
      }),
    );
    console.info(
      '[P02 T54 coordinated port replacement history]',
      JSON.stringify({
        predecessor: activeReplacementPort.portId,
        successor: replacementResult.successor.portId,
        snapshots: replacementHistory.rows.map((row) => row.lifecycle),
        historicalTraces: [
          historicalReplacementBody.status,
          replacedAsOfTrace.status,
          historicalEquipmentTraceBody.status,
        ],
        idempotencyReplay: replacementReplay.status,
        successorAutoReferenced: false,
        equipmentSuccessor: coordinatedEquipmentReplacement.successor.equipmentId,
      }),
    );
  }, 180000);

  it('requires complete ordered pagination and per-page acknowledgement before confirmation', async () => {
    const createInventoryCable = async (label: string) => {
      const cableResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-page-cable-${label}-${randomUUID()}`,
        },
        body: JSON.stringify({
          cableCode: `PAGE-${label}-${randomUUID().slice(0, 8)}`,
          name: `Lifecycle pagination ${label}`,
          cableType: 'DISTRIBUTION',
        }),
      });
      expect(cableResponse.status).toBe(201);
      const cable = (await cableResponse.json()) as { cableId: string; rowVersion: number };
      const inventoryResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/inventory`,
        {
          method: 'POST',
          headers: {
            ...headers('owner'),
            'if-match': `"${cable.rowVersion}"`,
            'idempotency-key': `p02-page-inventory-${label}-${randomUUID()}`,
          },
          body: JSON.stringify({
            expectedCableVersion: cable.rowVersion,
            tubes: [
              {
                tubeNumber: 'T01',
                strands: Array.from({ length: 201 }, (_, index) => ({
                  strandNumber: String(index + 1).padStart(3, '0'),
                })),
              },
            ],
          }),
        },
      );
      expect(inventoryResponse.status).toBe(200);
      const inventory = (await inventoryResponse.json()) as {
        cable: { rowVersion: number };
        tubes: Array<{ strands: Array<{ ends: Array<{ strandEndId: string }> }> }>;
      };
      return { cableId: cable.cableId, ...inventory };
    };

    const targetInventory = await createInventoryCable('target');
    const peerInventory = await createInventoryCable('peer');
    const targetEnds = targetInventory.tubes[0]?.strands.map(
      (strand) => strand.ends[0]?.strandEndId,
    );
    const peerEnds = peerInventory.tubes[0]?.strands.map((strand) => strand.ends[0]?.strandEndId);
    if (
      targetEnds?.length !== 201 ||
      peerEnds?.length !== 201 ||
      targetEnds?.some((endId) => !endId) ||
      peerEnds?.some((endId) => !endId)
    ) {
      throw new Error('Lifecycle pagination fixture did not create 201 complete endpoint pairs');
    }
    for (let index = 0; index < 201; index += 1) {
      const connection = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-page-claim-${index}-${randomUUID()}`,
        },
        body: JSON.stringify({
          claimKind: 'PATCH',
          endpointA: { kind: 'STRAND_END', id: targetEnds[index] },
          endpointB: { kind: 'STRAND_END', id: peerEnds[index] },
          metadata: { patchIdentifier: `page-${index}` },
        }),
      });
      if (connection.status !== 201) {
        throw new Error(
          `Could not create lifecycle pagination claim ${index} (${connection.status})`,
        );
      }
    }

    const previewPath = `/api/v1/tenants/${tenantId}/fiber/cables/${targetInventory.cableId}/lifecycle-impact`;
    const start = await fetch(`${api}${previewPath}`, {
      method: 'POST',
      headers: {
        ...headers('owner'),
        'if-match': `"${targetInventory.cable.rowVersion}"`,
        'idempotency-key': `p02-pagination-preview-${randomUUID()}`,
      },
      body: JSON.stringify({ operation: 'RETIRE_CABLE' }),
    });
    expect(start.status).toBe(201);
    const summary = (await start.json()) as {
      previewId: string;
      claimCount: number;
      pageCount: number;
    };
    expect(summary).toMatchObject({ claimCount: 201, pageCount: 2 });
    const claimsPath = `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/claims`;
    const pageOneResponse = await fetch(`${api}${claimsPath}`, { headers: headers('owner') });
    expect(pageOneResponse.status).toBe(200);
    const pageOne = (await pageOneResponse.json()) as {
      pageNumber: number;
      pageCount: number;
      pageDigest: string;
      pageReceipt: string;
      items: Array<{ claimId: string }>;
      nextCursor: string;
    };
    expect(pageOne).toMatchObject({ pageNumber: 1, pageCount: 2 });
    expect(pageOne.items).toHaveLength(200);
    const prematurePageTwo = await fetch(
      `${api}${claimsPath}?cursor=${encodeURIComponent(pageOne.nextCursor)}`,
      { headers: headers('owner') },
    );
    expect(prematurePageTwo.status).toBe(412);
    const editorRead = await fetch(`${api}${claimsPath}`, { headers: headers('editor') });
    expect(editorRead.status).toBe(404);
    const crossTenantRead = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/fiber/lifecycle-impacts/${summary.previewId}/claims`,
      { headers: headers('otherOwner') },
    );
    expect(crossTenantRead.status).toBe(404);
    const partialConfirm = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
      {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-pagination-partial-confirm-${randomUUID()}`,
        },
        body: JSON.stringify({ acknowledgeCompleteImpact: true }),
      },
    );
    expect(partialConfirm.status).toBe(412);
    const outOfOrderAck = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/pages/2/acknowledge`,
      {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-pagination-out-of-order-${randomUUID()}`,
        },
        body: JSON.stringify({ pageDigest: pageOne.pageDigest, pageReceipt: pageOne.pageReceipt }),
      },
    );
    expect(outOfOrderAck.status).toBe(404);
    const ackOne = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/pages/1/acknowledge`,
      {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-pagination-ack-${summary.previewId}-1`,
        },
        body: JSON.stringify({ pageDigest: pageOne.pageDigest, pageReceipt: pageOne.pageReceipt }),
      },
    );
    expect(ackOne.status).toBe(200);
    const pageTwoResponse = await fetch(
      `${api}${claimsPath}?cursor=${encodeURIComponent(pageOne.nextCursor)}`,
      { headers: headers('owner') },
    );
    expect(pageTwoResponse.status).toBe(200);
    const pageTwo = (await pageTwoResponse.json()) as {
      pageNumber: number;
      items: Array<{ claimId: string }>;
      pageDigest: string;
      pageReceipt: string;
      nextCursor?: string | null;
    };
    expect(pageTwo.pageNumber).toBe(2);
    expect(pageTwo.items).toHaveLength(1);
    expect(pageTwo.nextCursor).toBeFalsy();
    const ackTwo = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/pages/2/acknowledge`,
      {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-pagination-ack-${summary.previewId}-2`,
        },
        body: JSON.stringify({ pageDigest: pageTwo.pageDigest, pageReceipt: pageTwo.pageReceipt }),
      },
    );
    expect(ackTwo.status).toBe(200);
    const confirmKey = `p02-pagination-confirm-${randomUUID()}`;
    const confirmation = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
      {
        method: 'POST',
        headers: { ...headers('owner'), 'idempotency-key': confirmKey },
        body: JSON.stringify({ acknowledgeCompleteImpact: true }),
      },
    );
    expect(confirmation.status).toBe(200);
    const confirmationBody = (await confirmation.json()) as { impactToken: string };
    expect(confirmationBody.impactToken).toContain(summary.previewId);
    const confirmationReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
      {
        method: 'POST',
        headers: { ...headers('owner'), 'idempotency-key': confirmKey },
        body: JSON.stringify({ acknowledgeCompleteImpact: true }),
      },
    );
    expect(confirmationReplay.status).toBe(200);
    expect(await confirmationReplay.json()).toEqual(confirmationBody);
  }, 180000);

  it('rehearses the remaining lifecycle guard and cross-domain writer races', async () => {
    const ownerHeaders = headers('owner');
    const createCableFixture = async (label: string) => {
      const created = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-race-cable-${label}-${randomUUID()}` },
        body: JSON.stringify({
          cableCode: `RACE-${label}-${randomUUID().slice(0, 8)}`,
          name: `Amendment 002 race ${label}`,
          cableType: 'DISTRIBUTION',
        }),
      });
      expect(created.status).toBe(201);
      const cable = (await created.json()) as { cableId: string; rowVersion: number };
      const inventoryResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/inventory`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'if-match': `"${cable.rowVersion}"`,
            'idempotency-key': `p02-race-inventory-${label}-${randomUUID()}`,
          },
          body: JSON.stringify({
            expectedCableVersion: cable.rowVersion,
            tubes: [
              {
                tubeNumber: 'T01',
                strands: [{ strandNumber: '01' }, { strandNumber: '02' }],
              },
            ],
          }),
        },
      );
      expect(inventoryResponse.status).toBe(200);
      const inventory = (await inventoryResponse.json()) as {
        cable: { rowVersion: number };
        tubes: Array<{
          tubeId: string;
          strands: Array<{
            strandId: string;
            rowVersion: number;
            ends: Array<{ strandEndId: string }>;
          }>;
        }>;
      };
      if (inventory.tubes[0]?.strands.length !== 2) {
        throw new Error('Race fixture did not create two inventory strands');
      }
      return { ...cable, ...inventory };
    };

    const confirmPreview = async (input: {
      operation: 'REPLACE_STRAND' | 'REPLACE_CABLE' | 'RETIRE_CABLE';
      targetKind: 'strands' | 'cables';
      targetId: string;
      targetVersion: number;
    }) => {
      const path = `/api/v1/tenants/${tenantId}/fiber/${input.targetKind}/${input.targetId}/lifecycle-impact`;
      const start = await fetch(`${api}${path}`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${input.targetVersion}"`,
          'idempotency-key': `p02-concurrency-preview-${randomUUID()}`,
        },
        body: JSON.stringify(input.targetKind === 'cables' ? { operation: input.operation } : {}),
      });
      expect(start.status).toBe(201);
      const summary = (await start.json()) as { previewId: string; claimCount: number };
      const pageResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/claims`,
        { headers: ownerHeaders },
      );
      expect(pageResponse.status).toBe(200);
      const page = (await pageResponse.json()) as {
        pageNumber: number;
        pageDigest: string;
        pageReceipt: string;
        items: Array<{ claimId: string }>;
      };
      expect(page.items).toHaveLength(summary.claimCount);
      const acknowledgement = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/pages/${page.pageNumber}/acknowledge`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': `p02-concurrency-ack-${summary.previewId}`,
          },
          body: JSON.stringify({ pageDigest: page.pageDigest, pageReceipt: page.pageReceipt }),
        },
      );
      expect(acknowledgement.status).toBe(200);
      const confirmation = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${summary.previewId}/confirm`,
        {
          method: 'POST',
          headers: {
            ...ownerHeaders,
            'idempotency-key': `p02-concurrency-confirm-${randomUUID()}`,
          },
          body: JSON.stringify({ acknowledgeCompleteImpact: true }),
        },
      );
      expect(confirmation.status).toBe(200);
      const confirmed = (await confirmation.json()) as { impactToken: string };
      return { previewId: summary.previewId, token: confirmed.impactToken };
    };

    const executeLifecycle = (input: {
      operation: 'REPLACE_STRAND' | 'REPLACE_CABLE' | 'RETIRE_CABLE';
      targetKind: 'strands' | 'cables';
      targetId: string;
      targetVersion: number;
      tubeId?: string;
      token: string;
      idempotencyKey: string;
    }) => {
      const path = `/api/v1/tenants/${tenantId}/fiber/${input.targetKind}/${input.targetId}/${input.operation === 'RETIRE_CABLE' ? 'retire' : 'replace'}`;
      const body =
        input.operation === 'REPLACE_STRAND'
          ? {
              tubeId: input.tubeId,
              strandNumber: `R${randomUUID().slice(0, 8)}`,
              fiberType: 'UNKNOWN',
              reason: 'Concurrency guard verification',
            }
          : input.operation === 'REPLACE_CABLE'
            ? {
                reason: 'Concurrency guard verification',
                successor: {
                  cableCode: `NEXT-${randomUUID().slice(0, 8)}`,
                  name: 'Concurrency guard successor',
                  cableType: 'DISTRIBUTION',
                },
              }
            : { reason: 'Concurrency guard verification' };
      return fetch(`${api}${path}`, {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${input.targetVersion}"`,
          'if-service-impact-match': input.token,
          'idempotency-key': input.idempotencyKey,
        },
        body: JSON.stringify(body),
      });
    };

    const beginRuntimeWriter = async () => {
      const client = await requiredApplicationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await client.query("SELECT set_config('app.principal_id',$1,true)", [principals.owner]);
        await client.query('SET LOCAL ROLE fm_d05_runtime');
        const pid = (await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]
          ?.pid;
        if (!pid) throw new Error('Could not observe race-writer backend PID');
        return { client, pid };
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        client.release();
        throw error;
      }
    };

    const awaitLockWait = async (blockerPid: number, queryFragment: string) => {
      for (let attempt = 0; attempt < 200; attempt += 1) {
        const wait = await requiredDiagnosticPool().query<{
          pid: number;
          locktype: string;
          mode: string;
          relation: string | null;
          transactionid: string | null;
          blocker_pids: number[];
        }>(
          `SELECT a.pid,l.locktype,l.mode,
                  CASE WHEN l.relation IS NULL THEN NULL ELSE l.relation::regclass::text END AS relation,
                  l.transactionid::text,pg_catalog.pg_blocking_pids(a.pid) AS blocker_pids
             FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_locks l ON l.pid=a.pid
            WHERE a.datname=current_database() AND a.wait_event_type='Lock' AND NOT l.granted
              AND position($2 IN a.query)>0
              AND $1::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))
            LIMIT 1`,
          [blockerPid, queryFragment],
        );
        if (wait.rows.length > 0) return wait.rows[0];
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      return undefined;
    };

    const rawConnection = async (
      client: import('pg').PoolClient,
      input: { endA: string; endB: string; key: string },
    ) => {
      const body = {
        claimKind: 'PATCH',
        endpointA: { kind: 'STRAND_END', id: input.endA },
        endpointB: { kind: 'STRAND_END', id: input.endB },
        metadata: { patchIdentifier: `guard-${input.key}` },
      };
      const result = await client.query<{ resource: { claimId: string } }>(
        `SELECT fiber.create_connection(
          $1::uuid,$2::uuid,$3,$4,$5::bytea,'PATCH','STRAND_END',$6::uuid,NULL,
          'STRAND_END',$7::uuid,NULL,$8::jsonb,NULL,NULL,ARRAY[]::uuid[]) AS resource`,
        [
          tenantId,
          principals.owner,
          randomUUID(),
          input.key,
          createHash('sha256')
            .update(canonicalize(body) ?? '')
            .digest(),
          input.endA,
          input.endB,
          JSON.stringify(body.metadata),
        ],
      );
      return result.rows[0]?.resource.claimId;
    };

    const emptyImpactCable = await createCableFixture('empty-impact');
    const emptyTarget = emptyImpactCable.tubes[0]?.strands[0];
    const emptyPeer = emptyImpactCable.tubes[0]?.strands[1];
    if (!emptyTarget || !emptyPeer) throw new Error('Empty-impact fixture strands are missing');
    const emptyReview = await confirmPreview({
      operation: 'REPLACE_STRAND',
      targetKind: 'strands',
      targetId: emptyTarget.strandId,
      targetVersion: emptyTarget.rowVersion,
    });
    const emptyPreviewClaims = await requiredDiagnosticPool().query<{ count: number }>(
      `SELECT count(*)::integer AS count FROM fiber.lifecycle_impact_claim
        WHERE tenant_id=$1::uuid AND preview_id=$2::uuid`,
      [tenantId, emptyReview.previewId],
    );
    expect(emptyPreviewClaims.rows[0]?.count).toBe(0);
    const emptyClaimWriter = await beginRuntimeWriter();
    const emptyClaimId = await rawConnection(emptyClaimWriter.client, {
      endA: emptyTarget.ends[0]?.strandEndId ?? '',
      endB: emptyPeer.ends[0]?.strandEndId ?? '',
      key: `p02-empty-set-claim-${randomUUID()}`,
    });
    if (!emptyClaimId) throw new Error('Empty-set race claim was not created');
    const emptyRaceKey = `p02-empty-set-lifecycle-${randomUUID()}`;
    const emptyLifecyclePromise = executeLifecycle({
      operation: 'REPLACE_STRAND',
      targetKind: 'strands',
      targetId: emptyTarget.strandId,
      targetVersion: emptyTarget.rowVersion,
      tubeId: emptyImpactCable.tubes[0]?.tubeId,
      token: emptyReview.token,
      idempotencyKey: emptyRaceKey,
    });
    const emptyWaiterLock = await awaitLockWait(emptyClaimWriter.pid, 'fiber.replace_strand');
    try {
      expect(emptyWaiterLock).toMatchObject({ blocker_pids: [emptyClaimWriter.pid] });
    } finally {
      await emptyClaimWriter.client.query('COMMIT');
      emptyClaimWriter.client.release();
    }
    console.info(
      '[P02 Amendment 002 empty-impact claim race lock]',
      JSON.stringify({ blockerPid: emptyClaimWriter.pid, waiterLock: emptyWaiterLock }),
    );
    const emptyLifecycleResult = await emptyLifecyclePromise;
    expect(emptyLifecycleResult.status).toBe(412);
    expect(await emptyLifecycleResult.json()).toMatchObject({ code: 'SERVICE_IMPACT_CHANGED' });
    const emptyRaceState = await requiredDiagnosticPool().query<{
      strand_status: string;
      active_claim_count: number;
      replacement_count: number;
      lifecycle_idempotency_count: number;
    }>(
      `SELECT s.status AS strand_status,
              (SELECT count(*)::integer FROM fiber.connection_claim c
                JOIN fiber.connection_claim_endpoint ce ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
                JOIN fiber.endpoint_strand_end_ref sr ON sr.tenant_id=ce.tenant_id AND sr.endpoint_id=ce.endpoint_id
               WHERE c.tenant_id=$1::uuid AND c.status='ACTIVE' AND sr.strand_id=s.id) AS active_claim_count,
              (SELECT count(*)::integer FROM fiber.strand_replacement r
                WHERE r.tenant_id=$1::uuid AND r.predecessor_strand_id=s.id) AS replacement_count,
              (SELECT count(*)::integer FROM infra.idempotency_record i
                WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid AND i.idempotency_key=$3)
                AS lifecycle_idempotency_count
         FROM fiber.strand s WHERE s.tenant_id=$1::uuid AND s.id=$2::uuid`,
      [tenantId, emptyTarget.strandId, emptyRaceKey],
    );
    expect(emptyRaceState.rows[0]).toEqual({
      strand_status: 'ACTIVE',
      active_claim_count: 1,
      replacement_count: 0,
      lifecycle_idempotency_count: 0,
    });

    for (const operation of ['REPLACE_STRAND', 'REPLACE_CABLE', 'RETIRE_CABLE'] as const) {
      const inventoryCable = await createCableFixture(`inventory-${operation.toLowerCase()}`);
      const inventoryTarget = inventoryCable.tubes[0]?.strands[0];
      const inventoryTube = inventoryCable.tubes[0];
      if (!inventoryTarget || !inventoryTube) {
        throw new Error(`Inventory race fixture is missing target data for ${operation}`);
      }
      const preview = await confirmPreview({
        operation,
        targetKind: operation === 'REPLACE_STRAND' ? 'strands' : 'cables',
        targetId:
          operation === 'REPLACE_STRAND' ? inventoryTarget.strandId : inventoryCable.cableId,
        targetVersion:
          operation === 'REPLACE_STRAND'
            ? inventoryTarget.rowVersion
            : inventoryCable.cable.rowVersion,
      });
      const inventoryWriter = await beginRuntimeWriter();
      const inventoryKey = `p02-inventory-race-writer-${operation}-${randomUUID()}`;
      const addedInventory = {
        expectedCableVersion: inventoryCable.cable.rowVersion,
        tubes: [{ tubeNumber: 'T02', strands: [{ strandNumber: '01' }] }],
      };
      await inventoryWriter.client.query(
        `SELECT fiber.create_cable_inventory($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::jsonb)`,
        [
          tenantId,
          principals.owner,
          randomUUID(),
          inventoryCable.cableId,
          inventoryCable.cable.rowVersion,
          inventoryKey,
          createHash('sha256')
            .update(canonicalize(addedInventory) ?? '')
            .digest(),
          JSON.stringify(addedInventory.tubes),
        ],
      );
      const lifecycleKey = `p02-inventory-race-lifecycle-${operation}-${randomUUID()}`;
      const lifecyclePromise = executeLifecycle({
        operation,
        targetKind: operation === 'REPLACE_STRAND' ? 'strands' : 'cables',
        targetId:
          operation === 'REPLACE_STRAND' ? inventoryTarget.strandId : inventoryCable.cableId,
        targetVersion:
          operation === 'REPLACE_STRAND'
            ? inventoryTarget.rowVersion
            : inventoryCable.cable.rowVersion,
        tubeId: inventoryTube.tubeId,
        token: preview.token,
        idempotencyKey: lifecycleKey,
      });
      const lifecycleFunction =
        operation === 'REPLACE_STRAND'
          ? 'fiber.replace_strand'
          : operation === 'REPLACE_CABLE'
            ? 'fiber.replace_cable'
            : 'fiber.retire_cable';
      const lifecycleWaiterLock = await awaitLockWait(inventoryWriter.pid, lifecycleFunction);
      try {
        expect(lifecycleWaiterLock).toMatchObject({ blocker_pids: [inventoryWriter.pid] });
      } finally {
        await inventoryWriter.client.query('COMMIT');
        inventoryWriter.client.release();
      }
      console.info(
        `[P02 Amendment 002 inventory versus ${operation} lock]`,
        JSON.stringify({ blockerPid: inventoryWriter.pid, waiterLock: lifecycleWaiterLock }),
      );
      const lifecycleResult = await lifecyclePromise;
      expect(lifecycleResult.status).toBe(412);
      expect(await lifecycleResult.json()).toMatchObject({ code: 'SERVICE_IMPACT_CHANGED' });
      const staleInventoryState = await requiredDiagnosticPool().query<{
        cable_version: string;
        tube_count: number;
        strand_status: string;
        replacement_count: number;
        lifecycle_idempotency_count: number;
      }>(
        `SELECT c.row_version::text AS cable_version,
                (SELECT count(*)::integer FROM fiber.tube t
                  WHERE t.tenant_id=$1::uuid AND t.cable_id=c.id) AS tube_count,
                (SELECT s.status FROM fiber.strand s
                  WHERE s.tenant_id=$1::uuid AND s.id=$3::uuid) AS strand_status,
                (SELECT count(*)::integer FROM fiber.strand_replacement r
                  WHERE r.tenant_id=$1::uuid AND r.predecessor_strand_id=$3::uuid)
                  + (SELECT count(*)::integer FROM fiber.cable_replacement cr
                      WHERE cr.tenant_id=$1::uuid AND cr.predecessor_cable_id=c.id) AS replacement_count,
                (SELECT count(*)::integer FROM infra.idempotency_record i
                  WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid AND i.idempotency_key=$4)
                  AS lifecycle_idempotency_count
           FROM fiber.cable c WHERE c.tenant_id=$1::uuid AND c.id=$2::uuid`,
        [tenantId, inventoryCable.cableId, inventoryTarget.strandId, lifecycleKey],
      );
      expect(staleInventoryState.rows[0]).toEqual({
        cable_version: '3',
        tube_count: 2,
        strand_status: 'ACTIVE',
        replacement_count: 0,
        lifecycle_idempotency_count: 0,
      });
    }
  }, 240000);

  it('observes D04 coordinated splitter-equipment retirement block and stale-reject D05 strand lifecycle', async () => {
    const ownerHeaders = headers('owner');
    const beginRuntimeWriter = async () => {
      const client = await requiredApplicationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await client.query("SELECT set_config('app.principal_id',$1,true)", [principals.owner]);
        await client.query('SET LOCAL ROLE fm_d05_runtime');
        const pid = (await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]
          ?.pid;
        if (!pid) throw new Error('D04 owner writer backend PID is missing');
        return { client, pid };
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        client.release();
        throw error;
      }
    };
    const awaitLifecycleWait = async (blockerPid: number) => {
      for (let attempt = 0; attempt < 200; attempt += 1) {
        const wait = await requiredDiagnosticPool().query<{
          pid: number;
          locktype: string;
          mode: string;
          relation: string | null;
          transactionid: string | null;
          blocker_pids: number[];
        }>(
          `SELECT a.pid,l.locktype,l.mode,
                  CASE WHEN l.relation IS NULL THEN NULL ELSE l.relation::regclass::text END AS relation,
                  l.transactionid::text,pg_catalog.pg_blocking_pids(a.pid) AS blocker_pids
             FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_locks l ON l.pid=a.pid
            WHERE a.datname=current_database() AND a.wait_event_type='Lock' AND NOT l.granted
              AND position('fiber.replace_strand' IN a.query)>0
              AND $1::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))
            LIMIT 1`,
          [blockerPid],
        );
        if (wait.rows.length > 0) return wait.rows[0];
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      return undefined;
    };
    const cableResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-d04-race-cable-${randomUUID()}` },
      body: JSON.stringify({
        cableCode: `D04R-${randomUUID().slice(0, 8)}`,
        name: 'D04 lifecycle race cable',
        cableType: 'DISTRIBUTION',
      }),
    });
    expect(cableResponse.status).toBe(201);
    const cable = (await cableResponse.json()) as { cableId: string; rowVersion: number };
    const inventoryResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/inventory`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${cable.rowVersion}"`,
          'idempotency-key': `p02-d04-race-inventory-${randomUUID()}`,
        },
        body: JSON.stringify({
          expectedCableVersion: cable.rowVersion,
          tubes: [{ tubeNumber: 'T01', strands: [{ strandNumber: '01' }, { strandNumber: '02' }] }],
        }),
      },
    );
    expect(inventoryResponse.status).toBe(200);
    const inventory = (await inventoryResponse.json()) as {
      tubes: Array<{
        tubeId: string;
        strands: Array<{
          strandId: string;
          rowVersion: number;
          ends: Array<{ strandEndId: string }>;
        }>;
      }>;
    };
    const target = inventory.tubes[0]?.strands[0];
    const targetEnd = target?.ends[1];
    if (!target || !targetEnd) throw new Error('D04 race target strand is incomplete');
    const location = await requiredDiagnosticPool().query<{ id: string }>(
      `SELECT id::text FROM physical.location
        WHERE tenant_id=$1::uuid AND status='ACTIVE' ORDER BY id LIMIT 1`,
      [tenantId],
    );
    const locationId = location.rows[0]?.id;
    if (!locationId) throw new Error('D04 race fixture has no active equipment location');
    const equipmentResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-d04-race-equipment-${randomUUID()}` },
      body: JSON.stringify({ typeKey: 'SPLITTER', displayName: 'D04 lifecycle race splitter' }),
    });
    expect(equipmentResponse.status).toBe(201);
    const equipment = (await equipmentResponse.json()) as {
      equipmentId: string;
      rowVersion: number;
    };
    const install = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${equipment.rowVersion}"`,
          'idempotency-key': `p02-d04-race-install-${randomUUID()}`,
        },
        body: JSON.stringify({ locationId }),
      },
    );
    expect(install.status).toBe(200);
    const proposedPortResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-d04-race-port-${randomUUID()}` },
        body: JSON.stringify({
          portKey: `race-${randomUUID().slice(0, 8)}`,
          label: 'D04 lifecycle race port',
          portType: 'OPTICAL',
          connector: 'SC/APC',
          direction: 'BIDIRECTIONAL',
          fiberMode: 'SINGLE_MODE',
        }),
      },
    );
    expect(proposedPortResponse.status).toBe(201);
    const proposedPort = (await proposedPortResponse.json()) as {
      portId: string;
      rowVersion: number;
    };
    const activatePort = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${proposedPort.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${proposedPort.rowVersion}"`,
          'idempotency-key': `p02-d04-race-activate-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(activatePort.status).toBe(200);
    const inputPortResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
      {
        method: 'POST',
        headers: { ...ownerHeaders, 'idempotency-key': `p02-d04-race-input-${randomUUID()}` },
        body: JSON.stringify({
          portKey: `input-${randomUUID().slice(0, 8)}`,
          label: 'D04 lifecycle race input',
          portType: 'OPTICAL',
          connector: 'SC/APC',
          direction: 'BIDIRECTIONAL',
          fiberMode: 'SINGLE_MODE',
        }),
      },
    );
    expect(inputPortResponse.status).toBe(201);
    const proposedInputPort = (await inputPortResponse.json()) as {
      portId: string;
      rowVersion: number;
    };
    const activateInputPort = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${proposedInputPort.portId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${proposedInputPort.rowVersion}"`,
          'idempotency-key': `p02-d04-race-input-activate-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'ACTIVE' }),
      },
    );
    expect(activateInputPort.status).toBe(200);
    const [outputRead, inputRead, equipmentRead] = await Promise.all([
      fetch(`${api}/api/v1/tenants/${tenantId}/ports/${proposedPort.portId}`, {
        headers: ownerHeaders,
      }),
      fetch(`${api}/api/v1/tenants/${tenantId}/ports/${proposedInputPort.portId}`, {
        headers: ownerHeaders,
      }),
      fetch(`${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}`, {
        headers: ownerHeaders,
      }),
    ]);
    expect(outputRead.status).toBe(200);
    expect(inputRead.status).toBe(200);
    expect(equipmentRead.status).toBe(200);
    const outputPort = (await outputRead.json()) as { rowVersion: number };
    const inputPort = (await inputRead.json()) as { rowVersion: number };
    const currentEquipment = (await equipmentRead.json()) as { rowVersion: number };
    const splitterMap = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/splitter-maps`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-d04-race-map-${randomUUID()}` },
      body: JSON.stringify({
        code: `d04-race-${randomUUID().slice(0, 8)}`,
        splitterEquipmentId: equipment.equipmentId,
        splitterEquipmentVersion: currentEquipment.rowVersion,
        inputPort: { portId: proposedInputPort.portId, portVersion: inputPort.rowVersion },
        outputs: [{ portId: proposedPort.portId, portVersion: outputPort.rowVersion, position: 1 }],
      }),
    });
    expect(splitterMap.status).toBe(201);
    const mappedEquipmentResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}`,
      { headers: ownerHeaders },
    );
    expect(mappedEquipmentResponse.status).toBe(200);
    const mappedEquipment = (await mappedEquipmentResponse.json()) as { rowVersion: number };
    const portResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/ports/${proposedPort.portId}`,
      { headers: ownerHeaders },
    );
    expect(portResponse.status).toBe(200);
    const port = (await portResponse.json()) as { rowVersion: number };
    const terminationResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/connections`, {
      method: 'POST',
      headers: { ...ownerHeaders, 'idempotency-key': `p02-d04-race-termination-${randomUUID()}` },
      body: JSON.stringify({
        claimKind: 'TERMINATION',
        endpointA: { kind: 'STRAND_END', id: targetEnd.strandEndId },
        endpointB: { kind: 'D04_PORT', id: proposedPort.portId, version: port.rowVersion },
        metadata: {},
      }),
    });
    expect(terminationResponse.status).toBe(201);
    const termination = (await terminationResponse.json()) as { claimId: string };
    const startPreview = await fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${target.strandId}/lifecycle-impact`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${target.rowVersion}"`,
          'idempotency-key': `p02-d04-race-preview-${randomUUID()}`,
        },
        body: JSON.stringify({}),
      },
    );
    expect(startPreview.status).toBe(201);
    const previewSummary = (await startPreview.json()) as { previewId: string };
    const previewPath = `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${previewSummary.previewId}`;
    const impactPageResponse = await fetch(`${api}${previewPath}/claims`, {
      headers: ownerHeaders,
    });
    expect(impactPageResponse.status).toBe(200);
    const impactPage = (await impactPageResponse.json()) as {
      pageNumber: number;
      pageDigest: string;
      pageReceipt: string;
      items: Array<{ claimId: string }>;
    };
    expect(impactPage.items).toHaveLength(1);
    const pageAcknowledgement = await fetch(
      `${api}${previewPath}/pages/${impactPage.pageNumber}/acknowledge`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'idempotency-key': `p02-d04-race-ack-${randomUUID()}`,
        },
        body: JSON.stringify({
          pageDigest: impactPage.pageDigest,
          pageReceipt: impactPage.pageReceipt,
        }),
      },
    );
    expect(pageAcknowledgement.status).toBe(200);
    const confirmation = await fetch(`${api}${previewPath}/confirm`, {
      method: 'POST',
      headers: {
        ...ownerHeaders,
        'idempotency-key': `p02-d04-race-confirm-${randomUUID()}`,
      },
      body: JSON.stringify({ acknowledgeCompleteImpact: true }),
    });
    expect(confirmation.status).toBe(200);
    const impactToken = ((await confirmation.json()) as { impactToken: string }).impactToken;

    const d04Writer = await beginRuntimeWriter();
    const d04RetirementKey = `p02-d04-race-retirement-${randomUUID()}`;
    const retirementCommand = {
      equipmentId: equipment.equipmentId,
      version: mappedEquipment.rowVersion,
      operation: 'RETIRE',
    };
    await d04Writer.client.query(
      `SELECT fiber.retire_splitter_equipment_with_connectivity(
        $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea)`,
      [
        tenantId,
        principals.owner,
        randomUUID(),
        equipment.equipmentId,
        mappedEquipment.rowVersion,
        d04RetirementKey,
        createHash('sha256')
          .update(canonicalize(retirementCommand) ?? '')
          .digest(),
      ],
    );
    const lifecycleKey = `p02-d04-race-lifecycle-${randomUUID()}`;
    const lifecyclePromise = fetch(
      `${api}/api/v1/tenants/${tenantId}/fiber/strands/${target.strandId}/replace`,
      {
        method: 'POST',
        headers: {
          ...ownerHeaders,
          'if-match': `"${target.rowVersion}"`,
          'if-service-impact-match': impactToken,
          'idempotency-key': lifecycleKey,
        },
        body: JSON.stringify({
          tubeId: inventory.tubes[0]?.tubeId,
          strandNumber: '99',
          fiberType: 'UNKNOWN',
          reason: 'D04 retirement race verification',
        }),
      },
    );
    const waiterLock = await awaitLifecycleWait(d04Writer.pid);
    try {
      expect(waiterLock).toMatchObject({ blocker_pids: [d04Writer.pid] });
    } finally {
      await d04Writer.client.query('COMMIT');
      d04Writer.client.release();
    }
    const lifecycleResult = await lifecyclePromise;
    expect(lifecycleResult.status).toBe(412);
    expect(await lifecycleResult.json()).toMatchObject({ code: 'SERVICE_IMPACT_CHANGED' });
    const finalState = await requiredDiagnosticPool().query<{
      strand_status: string;
      equipment_lifecycle: string;
      port_lifecycle: string;
      claim_status: string;
      replacement_count: number;
      lifecycle_idempotency_count: number;
    }>(
      `SELECT s.status AS strand_status,e.lifecycle AS equipment_lifecycle,
              p.lifecycle AS port_lifecycle,c.status AS claim_status,
              (SELECT count(*)::integer FROM fiber.strand_replacement r
                WHERE r.tenant_id=$1::uuid AND r.predecessor_strand_id=s.id) AS replacement_count,
              (SELECT count(*)::integer FROM infra.idempotency_record i
                WHERE i.scope_kind='TENANT' AND i.scope_id=$1::uuid AND i.idempotency_key=$4)
                AS lifecycle_idempotency_count
         FROM fiber.strand s
         JOIN fiber.connection_claim c ON c.tenant_id=s.tenant_id AND c.id=$3::uuid
         JOIN physical.physical_port p ON p.tenant_id=s.tenant_id AND p.id=$5::uuid
         JOIN physical.equipment e ON e.tenant_id=p.tenant_id AND e.id=p.equipment_id
        WHERE s.tenant_id=$1::uuid AND s.id=$2::uuid`,
      [tenantId, target.strandId, termination.claimId, lifecycleKey, proposedPort.portId],
    );
    expect(finalState.rows[0]).toEqual({
      strand_status: 'ACTIVE',
      equipment_lifecycle: 'RETIRED',
      port_lifecycle: 'RETIRED',
      claim_status: 'CLOSED',
      replacement_count: 0,
      lifecycle_idempotency_count: 0,
    });
    console.info(
      '[P02 Amendment 002 D04 retirement versus D05 lifecycle]',
      JSON.stringify({
        waiterLock,
        lifecycleStatus: lifecycleResult.status,
        reconciled: finalState.rows[0],
      }),
    );
  }, 180000);

  it('verifies opposite-order simultaneous multi-cable claim writers', async () => {
    const createCable = async (label: string) => {
      const created = await fetch(`${api}/api/v1/tenants/${tenantId}/fiber/cables`, {
        method: 'POST',
        headers: {
          ...headers('owner'),
          'idempotency-key': `p02-multicable-${label}-${randomUUID()}`,
        },
        body: JSON.stringify({
          cableCode: `MULTI-${label}-${randomUUID().slice(0, 8)}`,
          name: `Multi-cable guard ${label}`,
          cableType: 'DISTRIBUTION',
        }),
      });
      expect(created.status).toBe(201);
      const cable = (await created.json()) as { cableId: string; rowVersion: number };
      const inventory = await fetch(
        `${api}/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/inventory`,
        {
          method: 'POST',
          headers: {
            ...headers('owner'),
            'if-match': `"${cable.rowVersion}"`,
            'idempotency-key': `p02-multicable-inventory-${label}-${randomUUID()}`,
          },
          body: JSON.stringify({
            expectedCableVersion: cable.rowVersion,
            tubes: [
              { tubeNumber: 'T01', strands: [{ strandNumber: '01' }, { strandNumber: '02' }] },
            ],
          }),
        },
      );
      expect(inventory.status).toBe(200);
      return (await inventory.json()) as {
        tubes: Array<{ strands: Array<{ ends: Array<{ strandEndId: string }> }> }>;
      };
    };
    const [cableA, cableB] = await Promise.all([createCable('a'), createCable('b')]);
    const a0 = cableA.tubes[0]?.strands[0]?.ends[0]?.strandEndId;
    const a1 = cableA.tubes[0]?.strands[1]?.ends[0]?.strandEndId;
    const b0 = cableB.tubes[0]?.strands[0]?.ends[0]?.strandEndId;
    const b1 = cableB.tubes[0]?.strands[1]?.ends[0]?.strandEndId;
    if (!a0 || !a1 || !b0 || !b1) throw new Error('Multi-cable fixture endpoints are missing');

    const openWriter = async () => {
      const client = await requiredApplicationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await client.query("SELECT set_config('app.principal_id',$1,true)", [principals.owner]);
        await client.query('SET LOCAL ROLE fm_d05_runtime');
        const pid = (await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]
          ?.pid;
        if (!pid) throw new Error('Multi-cable writer backend PID is missing');
        return { client, pid };
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        client.release();
        throw error;
      }
    };
    const createPatch = (
      client: import('pg').PoolClient,
      endpointA: string,
      endpointB: string,
      key: string,
    ) => {
      const metadata = { patchIdentifier: `opposite-order-${key}` };
      const body = {
        claimKind: 'PATCH',
        endpointA: { kind: 'STRAND_END', id: endpointA },
        endpointB: { kind: 'STRAND_END', id: endpointB },
        metadata,
      };
      return client.query<{ resource: { claimId: string } }>(
        `SELECT fiber.create_connection(
          $1::uuid,$2::uuid,$3,$4,$5::bytea,'PATCH','STRAND_END',$6::uuid,NULL,
          'STRAND_END',$7::uuid,NULL,$8::jsonb,NULL,NULL,ARRAY[]::uuid[]) AS resource`,
        [
          tenantId,
          principals.owner,
          randomUUID(),
          key,
          createHash('sha256')
            .update(canonicalize(body) ?? '')
            .digest(),
          endpointA,
          endpointB,
          JSON.stringify(metadata),
        ],
      );
    };
    const firstWriter = await openWriter();
    const secondWriter = await openWriter();
    const deadlocksBefore = await requiredDiagnosticPool().query<{ deadlocks: string }>(
      'SELECT deadlocks::text FROM pg_catalog.pg_stat_database WHERE datname=current_database()',
    );
    let firstCommitted = false;
    let secondCommitted = false;
    try {
      const firstWrite = await createPatch(
        firstWriter.client,
        a0,
        b0,
        `p02-cable-order-ab-${randomUUID()}`,
      );
      const firstClaimId = firstWrite.rows[0]?.resource.claimId;
      if (!firstClaimId) throw new Error('Forward-order multi-cable claim was not inserted');
      const secondWrite = createPatch(
        secondWriter.client,
        b1,
        a1,
        `p02-cable-order-ba-${randomUUID()}`,
      );
      await new Promise((resolve) => setTimeout(resolve, 50));
      const lockObservation = await requiredDiagnosticPool().query<{
        pid: number;
        state: string;
        wait_event_type: string | null;
        wait_event: string | null;
        blocker_pids: number[];
      }>(
        `SELECT a.pid,a.state,a.wait_event_type,a.wait_event,
                pg_catalog.pg_blocking_pids(a.pid) AS blocker_pids
           FROM pg_catalog.pg_stat_activity a
          WHERE a.pid=ANY($1::integer[]) ORDER BY a.pid`,
        [[firstWriter.pid, secondWriter.pid]],
      );
      await firstWriter.client.query('COMMIT');
      firstCommitted = true;
      const secondResult = await secondWrite;
      const secondClaimId = secondResult.rows[0]?.resource.claimId;
      if (!secondClaimId) throw new Error('Reverse-order multi-cable claim was not inserted');
      await secondWriter.client.query('COMMIT');
      secondCommitted = true;
      const createdClaims = await requiredDiagnosticPool().query<{
        id: string;
        status: string;
        endpoint_count: number;
      }>(
        `SELECT c.id::text,c.status,count(ce.endpoint_id)::integer AS endpoint_count
           FROM fiber.connection_claim c
           JOIN fiber.connection_claim_endpoint ce
             ON ce.tenant_id=c.tenant_id AND ce.claim_id=c.id
          WHERE c.tenant_id=$1::uuid AND c.id=ANY($2::uuid[])
          GROUP BY c.tenant_id,c.id,c.status ORDER BY c.id`,
        [tenantId, [firstClaimId, secondClaimId]],
      );
      expect(createdClaims.rows).toEqual(
        expect.arrayContaining([
          { id: firstClaimId, status: 'ACTIVE', endpoint_count: 2 },
          { id: secondClaimId, status: 'ACTIVE', endpoint_count: 2 },
        ]),
      );
      const deadlocksAfter = await requiredDiagnosticPool().query<{ deadlocks: string }>(
        'SELECT deadlocks::text FROM pg_catalog.pg_stat_database WHERE datname=current_database()',
      );
      expect(deadlocksAfter.rows[0]?.deadlocks).toBe(deadlocksBefore.rows[0]?.deadlocks);
      console.info(
        '[P02 Amendment 002 opposite-order multi-cable claim writers]',
        JSON.stringify({
          firstParentOrder: 'A→B',
          secondParentOrder: 'B→A',
          writerPids: [firstWriter.pid, secondWriter.pid],
          lockObservation: lockObservation.rows,
          claimIds: [firstClaimId, secondClaimId],
          endpointCounts: createdClaims.rows.map((claim) => claim.endpoint_count),
          deadlockCount: deadlocksAfter.rows[0]?.deadlocks,
          outcomes: ['ACTIVE', 'ACTIVE'],
        }),
      );
    } finally {
      if (!firstCommitted) await firstWriter.client.query('ROLLBACK').catch(() => undefined);
      if (!secondCommitted) await secondWriter.client.query('ROLLBACK').catch(() => undefined);
      firstWriter.client.release();
      secondWriter.client.release();
    }
  }, 240000);
});
