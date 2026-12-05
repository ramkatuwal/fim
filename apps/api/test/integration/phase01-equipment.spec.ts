import { createHash, randomUUID } from 'node:crypto';
import { Pool, type PoolClient, type QueryResultRow } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IdentityService } from '../../src/domains/identity/identity.service.js';
import { DatabaseService } from '../../src/infrastructure/database.service.js';
import { SessionService } from '../../src/infrastructure/session.service.js';

const phase01 = process.env.TEST_PHASE === 'p01';
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const migrationPool = migrationUrl
  ? new Pool({ connectionString: migrationUrl, max: 5 })
  : undefined;
const database = new DatabaseService();
const identity = new IdentityService(database);
const sessions = new SessionService(database, identity);
const api = process.env.TEST_API_URL ?? 'https://localhost:3000';
const origin = new URL(process.env.APP_BASE_URL ?? 'https://localhost:3000').origin;
const principalId = randomUUID();
const tenantId = randomUUID();
const otherTenantId = randomUUID();
let sessionId = '';
let csrfToken = '';

function requiredMigrationPool(): Pool {
  if (!migrationPool) throw new Error('Isolated P01 migration database is required');
  return migrationPool;
}

async function withD04Transaction<T>(
  tenant: string,
  principal: string,
  work: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
    await client.query("SELECT set_config('app.principal_id',$1,true)", [principal]);
    await client.query('SET LOCAL ROLE fm_d04_command_owner');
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

async function queryD04<T extends QueryResultRow>(
  sql: string,
  values: unknown[] = [],
): Promise<T[]> {
  return withD04Transaction(tenantId, principalId, async (client) => {
    const result = await client.query<T>(sql, values);
    return result.rows;
  });
}

function clearanceHash(targetId: string, operationId: string, operation: string): Buffer {
  return createHash('sha256')
    .update(`${tenantId}:${targetId}:${operationId}:${operation}`)
    .digest();
}

async function registerEquipmentClearance(
  client: PoolClient,
  equipmentId: string,
  expectedVersion: number,
  operationId: string,
  affectedHash: Buffer,
  expiresAt: Date,
  operation = 'RETIRE',
): Promise<string> {
  const result = await client.query<{ clearance_id: string }>(
    `SELECT physical.register_connectivity_clearance(
       $1::uuid,$2::uuid,'EQUIPMENT',$3::uuid,$4,$5::bigint,$6::uuid,$7::bytea,$8::timestamptz
     ) AS clearance_id`,
    [
      tenantId,
      principalId,
      equipmentId,
      operation,
      expectedVersion,
      operationId,
      affectedHash,
      expiresAt,
    ],
  );
  return result.rows[0].clearance_id;
}

async function coordinatedEquipmentLifecycle(
  client: PoolClient,
  equipmentId: string,
  expectedVersion: number,
  lifecycle: string,
  clearanceId: string,
  operationId: string,
  affectedHash: Buffer,
) {
  return client.query<{ resource: Record<string, unknown> }>(
    `SELECT physical.coordinated_equipment_lifecycle(
       $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::uuid,$8,$9::uuid,$10::bytea
     ) AS resource`,
    [
      tenantId,
      principalId,
      `m3-coordinated-${randomUUID()}`,
      equipmentId,
      expectedVersion,
      lifecycle,
      clearanceId,
      lifecycle === 'RETIRED' ? 'RETIRE' : 'ATTRIBUTE_CHANGE',
      operationId,
      affectedHash,
    ],
  );
}

async function consumeEquipmentClearance(
  client: PoolClient,
  equipmentId: string,
  expectedVersion: number,
  clearanceId: string,
  operationId: string,
  affectedHash: Buffer,
  operation = 'RETIRE',
) {
  return client.query(
    `SELECT physical.consume_connectivity_clearance(
       $1::uuid,$2::uuid,$3::uuid,'EQUIPMENT',$4::uuid,$5,$6::bigint,$7::uuid,$8::bytea
     )`,
    [
      tenantId,
      principalId,
      clearanceId,
      equipmentId,
      operation,
      expectedVersion,
      operationId,
      affectedHash,
    ],
  );
}

async function createEquipment(headers: Record<string, string>, name: string) {
  const response = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
    method: 'POST',
    headers: { ...headers, 'idempotency-key': `m3-device-${randomUUID()}` },
    body: JSON.stringify({ typeKey: 'OTHER', displayName: name }),
  });
  expect(response.status).toBe(201);
  return (await response.json()) as { equipmentId: string; rowVersion: number; lifecycle: string };
}

async function createReferenceableEquipment(
  headers: Record<string, string>,
  locationId: string,
  name: string,
): Promise<{ equipmentId: string; rowVersion: number }> {
  let equipment = await createEquipment(headers, name);
  const installed = await fetch(
    `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
    {
      method: 'POST',
      headers: {
        ...headers,
        'if-match': `"${equipment.rowVersion}"`,
        'idempotency-key': `m3-reference-install-${randomUUID()}`,
      },
      body: JSON.stringify({ locationId }),
    },
  );
  expect(installed.status).toBe(200);
  equipment = (await installed.json()) as typeof equipment;
  const marked = await withD04Transaction(tenantId, principalId, async (client) => {
    const result = await client.query<{ mark_connectivity_reference: string }>(
      `SELECT physical.mark_connectivity_reference(
         $1::uuid,$2::uuid,'EQUIPMENT',$3::uuid,$4::bigint,$5
       ) AS mark_connectivity_reference`,
      [
        tenantId,
        principalId,
        equipment.equipmentId,
        equipment.rowVersion,
        `m3-mark-${randomUUID()}`,
      ],
    );
    return Number(result.rows[0].mark_connectivity_reference);
  });
  return { equipmentId: equipment.equipmentId, rowVersion: marked };
}

describe.skipIf(!phase01)(
  'Phase 01 M3 equipment, ports, installation, replacement, and clearance',
  () => {
    beforeAll(async () => {
      const client = await requiredMigrationPool().connect();
      try {
        await client.query('BEGIN');
        await client.query(
          `INSERT INTO identity.principal(id,issuer,subject,display_name)
         VALUES($1::uuid,'https://m3-equipment.invalid',$2,$3)`,
          [principalId, principalId, 'M3 Equipment Fixture'],
        );
        for (const [id, slug, name] of [
          [tenantId, 'm3-equipment', 'M3 Equipment Tenant'],
          [otherTenantId, 'm3-equipment-other', 'M3 Equipment Other Tenant'],
        ] as const) {
          await client.query("SELECT set_config('app.tenant_id',$1,true)", [id]);
          await client.query(
            `INSERT INTO access.tenant(id,slug,slug_key,display_name) VALUES($1,$2,$2,$3)`,
            [id, `${slug}-${id.slice(0, 8)}`, name],
          );
          await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1)', [id]);
          const membership = await client.query<{ id: string }>(
            'INSERT INTO access.membership(tenant_id,principal_id) VALUES($1,$2) RETURNING id',
            [id, principalId],
          );
          await client.query(
            `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1,$2,'tenant_owner',$3)`,
            [id, membership.rows[0].id, principalId],
          );
        }
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
      const session = await sessions.create(principalId);
      sessionId = session.sessionId;
      csrfToken = session.csrfToken;
    }, 30000);

    afterAll(async () => {
      if (sessionId) await sessions.revoke(sessionId);
      await database.onModuleDestroy();
      await migrationPool?.end();
    }, 30000);

    it('pins equipment types, edits, installs/moves/removes, creates ports, and preserves replacements', async () => {
      const headers = {
        cookie: `__Host-fm_session=${sessionId}`,
        origin,
        'x-csrf-token': csrfToken,
        'content-type': 'application/json',
      };
      const catalogResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment-types`, {
        headers: { cookie: `__Host-fm_session=${sessionId}` },
      });
      expect(catalogResponse.status).toBe(200);
      const catalog = (await catalogResponse.json()) as {
        items: Array<{ typeKey: string; typeVersion: number; assignable: boolean }>;
      };
      expect(catalog.items).toHaveLength(12);
      expect(catalog.items).toContainEqual(
        expect.objectContaining({ typeKey: 'OLT', typeVersion: 1, assignable: true }),
      );

      const siteResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/sites`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-site-${randomUUID()}` },
        body: JSON.stringify({ siteCode: `m3-${randomUUID().slice(0, 8)}`, name: 'M3 Site' }),
      });
      expect(siteResponse.status).toBe(201);
      const site = (await siteResponse.json()) as { siteId: string };
      const locations: Array<{ locationId: string; name: string }> = [];
      for (const [locationCode, name] of [
        ['rack-a', 'Rack A'],
        ['rack-b', 'Rack B'],
      ] as const) {
        const result = await fetch(
          `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
          {
            method: 'POST',
            headers: { ...headers, 'idempotency-key': `m3-location-${randomUUID()}` },
            body: JSON.stringify({ locationCode, name, kind: 'RACK' }),
          },
        );
        expect(result.status).toBe(201);
        locations.push((await result.json()) as { locationId: string; name: string });
      }

      const equipmentKey = `m3-equipment-${randomUUID()}`;
      const equipmentBody = {
        typeKey: 'OLT',
        displayName: 'Central OLT',
        manufacturer: 'Example Manufacturer',
        model: 'X-100',
        serialNumber: `serial-${randomUUID().slice(0, 8)}`,
        assetTag: `asset-${randomUUID().slice(0, 8)}`,
        specifications: { rackUnits: 2, attributes: { vendor: 'Example', portCount: 16 } },
      };
      const create = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': equipmentKey },
        body: JSON.stringify(equipmentBody),
      });
      expect(create.status).toBe(201);
      expect(create.headers.get('etag')).toBe('"1"');
      const equipment = (await create.json()) as {
        equipmentId: string;
        equipmentTypeKey: string;
        equipmentTypeVersion: number;
        lifecycle: string;
        rowVersion: number;
      };
      expect(equipment).toMatchObject({
        equipmentTypeKey: 'OLT',
        equipmentTypeVersion: 1,
        lifecycle: 'PROPOSED',
        rowVersion: 1,
      });
      const replay = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': equipmentKey },
        body: JSON.stringify(equipmentBody),
      });
      expect(((await replay.json()) as { equipmentId: string }).equipmentId).toBe(
        equipment.equipmentId,
      );
      const requestMismatch = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': equipmentKey },
        body: JSON.stringify({ ...equipmentBody, displayName: 'Different device' }),
      });
      expect(requestMismatch.status).toBe(409);

      const invalidSpecifications = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-invalid-spec-${randomUUID()}` },
        body: JSON.stringify({ typeKey: 'OLT', specifications: { inventedField: 1 } }),
      });
      expect(invalidSpecifications.status).toBe(422);
      const duplicateAssetTag = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-duplicate-asset-${randomUUID()}` },
        body: JSON.stringify({ typeKey: 'ROUTER', assetTag: equipmentBody.assetTag }),
      });
      expect(duplicateAssetTag.status).toBe(409);

      const updated = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}`,
        {
          method: 'PATCH',
          headers: { ...headers, 'if-match': '"1"' },
          body: JSON.stringify({
            displayName: 'Central OLT Updated',
            manufacturer: equipmentBody.manufacturer,
            model: equipmentBody.model,
            serialNumber: equipmentBody.serialNumber,
            assetTag: equipmentBody.assetTag,
            specifications: equipmentBody.specifications,
          }),
        },
      );
      expect(updated.status).toBe(200);
      expect(updated.headers.get('etag')).toBe('"2"');

      const install = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"2"',
            'idempotency-key': `m3-install-${randomUUID()}`,
          },
          body: JSON.stringify({
            locationId: locations[0].locationId,
            reason: 'Initial installation',
          }),
        },
      );
      expect(install.status).toBe(200);
      expect(install.headers.get('etag')).toBe('"3"');
      expect(((await install.json()) as { lifecycle: string }).lifecycle).toBe('INSTALLED');
      const initialHistory = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
        { headers: { cookie: `__Host-fm_session=${sessionId}` } },
      );
      expect(
        ((await initialHistory.json()) as { items: Array<{ reason?: string }> }).items,
      ).toEqual(
        expect.arrayContaining([expect.objectContaining({ reason: 'Initial installation' })]),
      );

      const move = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
        {
          method: 'POST',
          headers: { ...headers, 'if-match': '"3"', 'idempotency-key': `m3-move-${randomUUID()}` },
          body: JSON.stringify({ locationId: locations[1].locationId, reason: 'Rack relocation' }),
        },
      );
      expect(move.status).toBe(200);
      expect(move.headers.get('etag')).toBe('"4"');
      const moveHistory = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
        { headers: { cookie: `__Host-fm_session=${sessionId}` } },
      );
      const historyAfterMove = (await moveHistory.json()) as {
        items: Array<{ locationId: string; removedAt?: string }>;
      };
      expect(historyAfterMove.items).toHaveLength(2);
      expect(historyAfterMove.items.filter((item) => item.removedAt)).toHaveLength(1);

      const remove = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/removal`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"4"',
            'idempotency-key': `m3-remove-${randomUUID()}`,
          },
          body: JSON.stringify({ reason: 'Stored for repair' }),
        },
      );
      expect(remove.status).toBe(200);
      expect(remove.headers.get('etag')).toBe('"5"');
      expect(((await remove.json()) as { lifecycle: string }).lifecycle).toBe('STORED');
      const overlappingReinstall = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"5"',
            'idempotency-key': `m3-overlapping-reinstall-${randomUUID()}`,
          },
          body: JSON.stringify({
            locationId: locations[0].locationId,
            installedAt: '2000-01-01T00:00:00.000Z',
          }),
        },
      );
      expect(overlappingReinstall.status).toBe(409);
      const reinstall = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/installations`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"5"',
            'idempotency-key': `m3-reinstall-${randomUUID()}`,
          },
          body: JSON.stringify({ locationId: locations[0].locationId }),
        },
      );
      expect(reinstall.status).toBe(200);
      expect(reinstall.headers.get('etag')).toBe('"6"');
      const restricted = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"6"',
            'idempotency-key': `m3-restrict-${randomUUID()}`,
          },
          body: JSON.stringify({ status: 'RESTRICTED' }),
        },
      );
      expect(restricted.status).toBe(200);
      expect(restricted.headers.get('etag')).toBe('"7"');
      const restored = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"7"',
            'idempotency-key': `m3-restore-${randomUUID()}`,
          },
          body: JSON.stringify({ status: 'INSTALLED' }),
        },
      );
      expect(restored.status).toBe(200);
      expect(restored.headers.get('etag')).toBe('"8"');

      const portKey = `m3-port-${randomUUID()}`;
      const portBody = {
        portKey: 'ge-1/1',
        label: 'Uplink 1',
        portType: 'OPTICAL',
        connector: 'SC/APC',
        direction: 'BIDIRECTIONAL',
        fiberMode: 'SINGLE_MODE',
        wavelengthNm: 1550,
        reachM: 20000,
        opticalProvenance: 'Manufacturer datasheet',
      };
      const portResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
        {
          method: 'POST',
          headers: { ...headers, 'idempotency-key': portKey },
          body: JSON.stringify(portBody),
        },
      );
      expect(portResponse.status).toBe(201);
      const port = (await portResponse.json()) as {
        portId: string;
        rowVersion: number;
        lifecycle: string;
        fiberMode: string;
      };
      expect(port).toMatchObject({
        rowVersion: 1,
        lifecycle: 'PROPOSED',
        fiberMode: 'SINGLE_MODE',
      });
      const portReplay = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
        {
          method: 'POST',
          headers: { ...headers, 'idempotency-key': portKey },
          body: JSON.stringify(portBody),
        },
      );
      expect(((await portReplay.json()) as { portId: string }).portId).toBe(port.portId);
      const duplicatePort = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/ports`,
        {
          method: 'POST',
          headers: { ...headers, 'idempotency-key': `m3-port-duplicate-${randomUUID()}` },
          body: JSON.stringify(portBody),
        },
      );
      expect(duplicatePort.status).toBe(409);
      const labelUpdate = await fetch(`${api}/api/v1/tenants/${tenantId}/ports/${port.portId}`, {
        method: 'PATCH',
        headers: { ...headers, 'if-match': '"1"' },
        body: JSON.stringify({ ...portBody, label: 'Uplink 1 Updated' }),
      });
      expect(labelUpdate.status).toBe(200);
      expect(labelUpdate.headers.get('etag')).toBe('"2"');
      const activatePort = await fetch(
        `${api}/api/v1/tenants/${tenantId}/ports/${port.portId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"2"',
            'idempotency-key': `m3-activate-port-${randomUUID()}`,
          },
          body: JSON.stringify({ status: 'ACTIVE' }),
        },
      );
      expect(activatePort.status).toBe(200);
      expect(activatePort.headers.get('etag')).toBe('"3"');
      const replacePort = await fetch(
        `${api}/api/v1/tenants/${tenantId}/ports/${port.portId}/replacement`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"3"',
            'idempotency-key': `m3-port-replace-${randomUUID()}`,
          },
          body: JSON.stringify({
            ...portBody,
            portKey: 'ge-1/1-replacement',
            reason: 'Hardware refresh',
          }),
        },
      );
      expect(replacePort.status).toBe(201);
      const successorPort = (await replacePort.json()) as { portId: string; rowVersion: number };
      expect(successorPort.portId).not.toBe(port.portId);
      const predecessorPort = await fetch(
        `${api}/api/v1/tenants/${tenantId}/ports/${port.portId}`,
        {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        },
      );
      expect(((await predecessorPort.json()) as { lifecycle: string }).lifecycle).toBe('REPLACED');

      const stored = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/removal`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"8"',
            'idempotency-key': `m3-final-remove-${randomUUID()}`,
          },
          body: JSON.stringify({}),
        },
      );
      expect(stored.status).toBe(200);
      expect(stored.headers.get('etag')).toBe('"9"');
      const replacement = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}/replacement`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': '"9"',
            'idempotency-key': `m3-equipment-replace-${randomUUID()}`,
          },
          body: JSON.stringify({
            typeKey: 'ROUTER',
            displayName: 'Successor Router',
            copyPorts: true,
          }),
        },
      );
      expect(replacement.status).toBe(201);
      const successor = (await replacement.json()) as {
        equipmentId: string;
        equipmentTypeKey: string;
        equipmentTypeVersion: number;
        lifecycle: string;
        rowVersion: number;
      };
      expect(successor).toMatchObject({
        equipmentTypeKey: 'ROUTER',
        equipmentTypeVersion: 1,
        lifecycle: 'PROPOSED',
        rowVersion: 1,
      });
      expect(successor.equipmentId).not.toBe(equipment.equipmentId);
      const predecessor = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}`,
        {
          headers: { cookie: `__Host-fm_session=${sessionId}` },
        },
      );
      expect(((await predecessor.json()) as { lifecycle: string }).lifecycle).toBe('REPLACED');
      const successorPorts = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${successor.equipmentId}/ports`,
        { headers: { cookie: `__Host-fm_session=${sessionId}` } },
      );
      const copiedPorts = (await successorPorts.json()) as {
        items: Array<{ portId: string; portKey: string }>;
      };
      expect(copiedPorts.items.map((item) => item.portId)).not.toContain(port.portId);
      expect(copiedPorts.items.map((item) => item.portKey)).toEqual(
        expect.arrayContaining(['ge-1/1', 'ge-1/1-replacement']),
      );
      const relation = await queryD04<{
        predecessor_equipment_id: string;
        successor_equipment_id: string;
      }>(
        `SELECT predecessor_equipment_id,successor_equipment_id FROM physical.equipment_replacement
        WHERE tenant_id=$1 AND predecessor_equipment_id=$2`,
        [tenantId, equipment.equipmentId],
      );
      expect(relation).toEqual([
        {
          predecessor_equipment_id: equipment.equipmentId,
          successor_equipment_id: successor.equipmentId,
        },
      ]);

      const parentResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-parent-${randomUUID()}` },
        body: JSON.stringify({ typeKey: 'ROUTER', displayName: 'Parent Router' }),
      });
      expect(parentResponse.status).toBe(201);
      const parent = (await parentResponse.json()) as { equipmentId: string; rowVersion: number };
      const childResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-child-${randomUUID()}` },
        body: JSON.stringify({
          typeKey: 'OTHER',
          displayName: 'Child Device',
          parentEquipmentId: parent.equipmentId,
        }),
      });
      expect(childResponse.status).toBe(201);
      const child = (await childResponse.json()) as { equipmentId: string };
      const equipmentCycle = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${parent.equipmentId}`,
        {
          method: 'PATCH',
          headers: { ...headers, 'if-match': '"1"' },
          body: JSON.stringify({
            displayName: 'Parent Router',
            parentEquipmentId: child.equipmentId,
          }),
        },
      );
      expect(equipmentCycle.status).toBe(409);

      const foreignEquipment = await fetch(`${api}/api/v1/tenants/${otherTenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-foreign-parent-${randomUUID()}` },
        body: JSON.stringify({ typeKey: 'OTHER', displayName: 'Foreign Parent' }),
      });
      expect(foreignEquipment.status).toBe(201);
      const foreignParent = (await foreignEquipment.json()) as { equipmentId: string };
      const crossTenantParent = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-cross-parent-${randomUUID()}` },
        body: JSON.stringify({
          typeKey: 'OTHER',
          displayName: 'Invalid Cross-Tenant Child',
          parentEquipmentId: foreignParent.equipmentId,
        }),
      });
      expect(crossTenantParent.status).toBe(404);
    }, 90000);

    it('serializes competing equipment updates and records one audit/outbox event', async () => {
      const headers = {
        cookie: `__Host-fm_session=${sessionId}`,
        origin,
        'x-csrf-token': csrfToken,
        'content-type': 'application/json',
      };
      const created = await fetch(`${api}/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-race-create-${randomUUID()}` },
        body: JSON.stringify({ typeKey: 'OTHER', displayName: 'Race Test Equipment' }),
      });
      expect(created.status).toBe(201);
      const equipment = (await created.json()) as { equipmentId: string; rowVersion: number };
      const before = await requiredMigrationPool().query<{
        audit_count: number;
        outbox_count: number;
      }>(
        `SELECT count(*)::integer AS audit_count,
                (SELECT count(*)::integer FROM infra.outbox_event
                  WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.updated') AS outbox_count
           FROM audit.audit_event
          WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.updated'`,
        [tenantId],
      );

      const responses = await Promise.all(
        ['Concurrent Update A', 'Concurrent Update B'].map((displayName) =>
          fetch(`${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}`, {
            method: 'PATCH',
            headers: { ...headers, 'if-match': '"1"' },
            body: JSON.stringify({ displayName }),
          }),
        ),
      );
      expect(responses.map((response) => response.status).sort()).toEqual([200, 412]);

      const after = await requiredMigrationPool().query<{
        audit_count: number;
        outbox_count: number;
      }>(
        `SELECT count(*)::integer AS audit_count,
                (SELECT count(*)::integer FROM infra.outbox_event
                  WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.updated') AS outbox_count
           FROM audit.audit_event
          WHERE scope_kind='TENANT' AND scope_id=$1 AND event_type='equipment.updated'`,
        [tenantId],
      );
      expect(after.rows[0].audit_count - before.rows[0].audit_count).toBe(1);
      expect(after.rows[0].outbox_count - before.rows[0].outbox_count).toBe(1);
      const current = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${equipment.equipmentId}`,
        { headers: { cookie: `__Host-fm_session=${sessionId}` } },
      );
      expect(((await current.json()) as { rowVersion: number }).rowVersion).toBe(2);
    }, 30000);

    it('keeps clearance issuance private and consumes an exact clearance once in the transaction', async () => {
      const headers = {
        cookie: `__Host-fm_session=${sessionId}`,
        origin,
        'x-csrf-token': csrfToken,
        'content-type': 'application/json',
      };
      const siteResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/sites`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m3-clearance-site-${randomUUID()}` },
        body: JSON.stringify({
          siteCode: `clear-${randomUUID().slice(0, 8)}`,
          name: 'Clearance Site',
        }),
      });
      expect(siteResponse.status).toBe(201);
      const site = (await siteResponse.json()) as { siteId: string };
      const locationResponse = await fetch(
        `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
        {
          method: 'POST',
          headers: { ...headers, 'idempotency-key': `m3-clearance-location-${randomUUID()}` },
          body: JSON.stringify({
            locationCode: 'clear-rack',
            name: 'Clearance Rack',
            kind: 'RACK',
          }),
        },
      );
      expect(locationResponse.status).toBe(201);
      const location = (await locationResponse.json()) as { locationId: string };

      const acl = await requiredMigrationPool().query<{
        api_register: boolean;
        runtime_register: boolean;
        api_mark: boolean;
        runtime_mark: boolean;
        api_coordinated: boolean;
        runtime_coordinated: boolean;
        api_consume: boolean;
        runtime_consume: boolean;
        api_d05_command_owner_member: boolean;
      }>(
        `SELECT has_function_privilege('fm_api_login',
                'physical.register_connectivity_clearance(uuid,uuid,text,uuid,text,bigint,uuid,bytea,timestamptz)','EXECUTE') AS api_register,
              has_function_privilege('fm_d04_runtime',
                'physical.register_connectivity_clearance(uuid,uuid,text,uuid,text,bigint,uuid,bytea,timestamptz)','EXECUTE') AS runtime_register,
              has_function_privilege('fm_api_login',
                'physical.mark_connectivity_reference(uuid,uuid,text,uuid,bigint,text)','EXECUTE') AS api_mark,
              has_function_privilege('fm_d04_runtime',
                'physical.mark_connectivity_reference(uuid,uuid,text,uuid,bigint,text)','EXECUTE') AS runtime_mark,
              has_function_privilege('fm_api_login',
                'physical.coordinated_equipment_lifecycle(uuid,uuid,text,uuid,bigint,text,uuid,text,uuid,bytea)','EXECUTE') AS api_coordinated,
              has_function_privilege('fm_d04_runtime',
                'physical.coordinated_equipment_lifecycle(uuid,uuid,text,uuid,bigint,text,uuid,text,uuid,bytea)','EXECUTE') AS runtime_coordinated,
              has_function_privilege('fm_api_login',
                'physical.consume_connectivity_clearance(uuid,uuid,uuid,text,uuid,text,bigint,uuid,bytea)','EXECUTE') AS api_consume,
              has_function_privilege('fm_d04_runtime',
                'physical.consume_connectivity_clearance(uuid,uuid,uuid,text,uuid,text,bigint,uuid,bytea)','EXECUTE') AS runtime_consume,
              pg_catalog.pg_has_role('fm_api_login','fm_d05_command_owner','MEMBER') AS api_d05_command_owner_member`,
      );
      expect(acl.rows[0]).toEqual({
        api_register: false,
        runtime_register: false,
        api_mark: false,
        runtime_mark: false,
        api_coordinated: false,
        runtime_coordinated: false,
        api_consume: false,
        runtime_consume: false,
        api_d05_command_owner_member: false,
      });

      const fixture = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Clearance Device',
      );
      const publicRestriction = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${fixture.equipmentId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            ...headers,
            'if-match': `"${fixture.rowVersion}"`,
            'idempotency-key': `m3-no-public-clearance-${randomUUID()}`,
          },
          body: JSON.stringify({ status: 'RESTRICTED' }),
        },
      );
      expect(publicRestriction.status).toBe(404);

      if (process.env.TEST_PHASE === 'p01') {
        const deniedOperationId = randomUUID();
        await expect(
          withD04Transaction(tenantId, principalId, (client) =>
            registerEquipmentClearance(
              client,
              fixture.equipmentId,
              fixture.rowVersion,
              deniedOperationId,
              clearanceHash(fixture.equipmentId, deniedOperationId, 'ATTRIBUTE_CHANGE'),
              new Date(Date.now() + 30000),
              'ATTRIBUTE_CHANGE',
            ),
          ),
        ).rejects.toMatchObject({ code: '42501' });
        return;
      }

      const operationId = randomUUID();
      const affectedHash = clearanceHash(fixture.equipmentId, operationId, 'ATTRIBUTE_CHANGE');
      const clearanceId = await withD04Transaction(tenantId, principalId, async (client) => {
        const issued = await registerEquipmentClearance(
          client,
          fixture.equipmentId,
          fixture.rowVersion,
          operationId,
          affectedHash,
          new Date(Date.now() + 30000),
          'ATTRIBUTE_CHANGE',
        );
        const coordinated = await coordinatedEquipmentLifecycle(
          client,
          fixture.equipmentId,
          fixture.rowVersion,
          'RESTRICTED',
          issued,
          operationId,
          affectedHash,
        );
        expect(coordinated.rows[0].resource).toMatchObject({ lifecycle: 'RESTRICTED' });
        await client.query('SAVEPOINT clearance_replay');
        await expect(
          consumeEquipmentClearance(
            client,
            fixture.equipmentId,
            fixture.rowVersion,
            issued,
            operationId,
            affectedHash,
            'ATTRIBUTE_CHANGE',
          ),
        ).rejects.toMatchObject({ code: '42501' });
        await client.query('ROLLBACK TO SAVEPOINT clearance_replay');
        await client.query('RELEASE SAVEPOINT clearance_replay');
        return issued;
      });
      const restricted = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${fixture.equipmentId}`,
        { headers: { cookie: `__Host-fm_session=${sessionId}` } },
      );
      expect(((await restricted.json()) as { lifecycle: string }).lifecycle).toBe('RESTRICTED');
      const consumed = await queryD04<{ consumed_at: string | null }>(
        'SELECT consumed_at FROM physical.connectivity_clearance WHERE tenant_id=$1 AND clearance_id=$2',
        [tenantId, clearanceId],
      );
      expect(consumed[0]?.consumed_at).toBeTruthy();

      const cross = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Cross Transaction Device',
      );
      const crossOperation = randomUUID();
      const crossHash = clearanceHash(cross.equipmentId, crossOperation, 'ATTRIBUTE_CHANGE');
      const crossClearance = await withD04Transaction(tenantId, principalId, (client) =>
        registerEquipmentClearance(
          client,
          cross.equipmentId,
          cross.rowVersion,
          crossOperation,
          crossHash,
          new Date(Date.now() + 30000),
          'ATTRIBUTE_CHANGE',
        ),
      );
      await expect(
        withD04Transaction(tenantId, principalId, (client) =>
          coordinatedEquipmentLifecycle(
            client,
            cross.equipmentId,
            cross.rowVersion,
            'RESTRICTED',
            crossClearance,
            crossOperation,
            crossHash,
          ),
        ),
      ).rejects.toMatchObject({ code: '42501' });

      const expired = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Expired Clearance Device',
      );
      const expiredOperation = randomUUID();
      const expiredHash = clearanceHash(expired.equipmentId, expiredOperation, 'ATTRIBUTE_CHANGE');
      await expect(
        withD04Transaction(tenantId, principalId, async (client) => {
          const expiredClearance = await registerEquipmentClearance(
            client,
            expired.equipmentId,
            expired.rowVersion,
            expiredOperation,
            expiredHash,
            new Date(Date.now() + 100),
            'ATTRIBUTE_CHANGE',
          );
          await client.query('SELECT pg_catalog.pg_sleep(0.2)');
          return coordinatedEquipmentLifecycle(
            client,
            expired.equipmentId,
            expired.rowVersion,
            'RESTRICTED',
            expiredClearance,
            expiredOperation,
            expiredHash,
          );
        }),
      ).rejects.toMatchObject({ code: '42501' });

      const stale = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Stale Clearance Device',
      );
      const staleOperation = randomUUID();
      const staleHash = clearanceHash(stale.equipmentId, staleOperation, 'ATTRIBUTE_CHANGE');
      await expect(
        withD04Transaction(tenantId, principalId, async (client) => {
          const staleClearance = await registerEquipmentClearance(
            client,
            stale.equipmentId,
            stale.rowVersion,
            staleOperation,
            staleHash,
            new Date(Date.now() + 30000),
            'ATTRIBUTE_CHANGE',
          );
          await client.query(
            `UPDATE physical.equipment SET display_name='Changed after issuance',
               row_version=row_version+1,updated_at=now()
             WHERE tenant_id=$1 AND id=$2`,
            [tenantId, stale.equipmentId],
          );
          return coordinatedEquipmentLifecycle(
            client,
            stale.equipmentId,
            stale.rowVersion,
            'RESTRICTED',
            staleClearance,
            staleOperation,
            staleHash,
          );
        }),
      ).rejects.toMatchObject({ code: '40001' });

      const mismatched = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Mismatched Clearance Device',
      );
      const mismatchedOperation = randomUUID();
      const mismatchedHash = clearanceHash(
        mismatched.equipmentId,
        mismatchedOperation,
        'ATTRIBUTE_CHANGE',
      );
      await withD04Transaction(tenantId, principalId, async (client) => {
        const mismatchedClearance = await registerEquipmentClearance(
          client,
          mismatched.equipmentId,
          mismatched.rowVersion,
          mismatchedOperation,
          mismatchedHash,
          new Date(Date.now() + 30000),
          'ATTRIBUTE_CHANGE',
        );
        const wrongHash = Buffer.from(mismatchedHash);
        wrongHash[0] ^= 0xff;
        await client.query('SAVEPOINT clearance_wrong_hash');
        await expect(
          consumeEquipmentClearance(
            client,
            mismatched.equipmentId,
            mismatched.rowVersion,
            mismatchedClearance,
            mismatchedOperation,
            wrongHash,
            'ATTRIBUTE_CHANGE',
          ),
        ).rejects.toMatchObject({ code: '42501' });
        await client.query('ROLLBACK TO SAVEPOINT clearance_wrong_hash');
        await client.query('RELEASE SAVEPOINT clearance_wrong_hash');
        await client.query('SAVEPOINT clearance_wrong_operation');
        await expect(
          consumeEquipmentClearance(
            client,
            mismatched.equipmentId,
            mismatched.rowVersion,
            mismatchedClearance,
            mismatchedOperation,
            mismatchedHash,
            'RETIRE',
          ),
        ).rejects.toMatchObject({ code: '42501' });
        await client.query('ROLLBACK TO SAVEPOINT clearance_wrong_operation');
        await client.query('RELEASE SAVEPOINT clearance_wrong_operation');
        const accepted = await coordinatedEquipmentLifecycle(
          client,
          mismatched.equipmentId,
          mismatched.rowVersion,
          'RESTRICTED',
          mismatchedClearance,
          mismatchedOperation,
          mismatchedHash,
        );
        expect(accepted.rows[0].resource).toMatchObject({ lifecycle: 'RESTRICTED' });
      });

      const concurrent = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Concurrent Clearance Device',
      );
      const concurrentOperation = randomUUID();
      const concurrentHash = clearanceHash(
        concurrent.equipmentId,
        concurrentOperation,
        'ATTRIBUTE_CHANGE',
      );
      await withD04Transaction(tenantId, principalId, async (issuer) => {
        const concurrentClearance = await registerEquipmentClearance(
          issuer,
          concurrent.equipmentId,
          concurrent.rowVersion,
          concurrentOperation,
          concurrentHash,
          new Date(Date.now() + 30000),
          'ATTRIBUTE_CHANGE',
        );
        await expect(
          withD04Transaction(tenantId, principalId, (consumer) =>
            consumeEquipmentClearance(
              consumer,
              concurrent.equipmentId,
              concurrent.rowVersion,
              concurrentClearance,
              concurrentOperation,
              concurrentHash,
              'ATTRIBUTE_CHANGE',
            ),
          ),
        ).rejects.toMatchObject({ code: '42501' });
        const committedUse = await coordinatedEquipmentLifecycle(
          issuer,
          concurrent.equipmentId,
          concurrent.rowVersion,
          'RESTRICTED',
          concurrentClearance,
          concurrentOperation,
          concurrentHash,
        );
        expect(committedUse.rows[0].resource).toMatchObject({ lifecycle: 'RESTRICTED' });
      });

      const rollback = await createReferenceableEquipment(
        headers,
        location.locationId,
        'Rollback Clearance Device',
      );
      const rollbackOperation = randomUUID();
      const rollbackHash = clearanceHash(
        rollback.equipmentId,
        rollbackOperation,
        'ATTRIBUTE_CHANGE',
      );
      await expect(
        withD04Transaction(tenantId, principalId, async (client) => {
          const rollbackClearance = await registerEquipmentClearance(
            client,
            rollback.equipmentId,
            rollback.rowVersion,
            rollbackOperation,
            rollbackHash,
            new Date(Date.now() + 30000),
            'ATTRIBUTE_CHANGE',
          );
          await coordinatedEquipmentLifecycle(
            client,
            rollback.equipmentId,
            rollback.rowVersion,
            'RESTRICTED',
            rollbackClearance,
            rollbackOperation,
            rollbackHash,
          );
          throw new Error('injected coordinator failure');
        }),
      ).rejects.toThrow('injected coordinator failure');
      const afterRollback = await fetch(
        `${api}/api/v1/tenants/${tenantId}/equipment/${rollback.equipmentId}`,
        { headers: { cookie: `__Host-fm_session=${sessionId}` } },
      );
      expect(((await afterRollback.json()) as { lifecycle: string }).lifecycle).toBe('INSTALLED');
      const rollbackClearanceCount = await queryD04<{ count: number }>(
        `SELECT count(*)::integer AS count FROM physical.connectivity_clearance
          WHERE tenant_id=$1 AND target_id=$2 AND operation_id=$3`,
        [tenantId, rollback.equipmentId, rollbackOperation],
      );
      expect(rollbackClearanceCount[0].count).toBe(0);
    }, 60000);
  },
);
