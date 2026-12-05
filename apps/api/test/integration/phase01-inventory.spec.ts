import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IdentityService } from '../../src/domains/identity/identity.service.js';
import { DatabaseService } from '../../src/infrastructure/database.service.js';
import { SessionService } from '../../src/infrastructure/session.service.js';

const phase01 = process.env.TEST_PHASE === 'p01';
const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const migrationPool = migrationUrl
  ? new Pool({ connectionString: migrationUrl, max: 1 })
  : undefined;
const database = new DatabaseService();
const identity = new IdentityService(database);
const sessions = new SessionService(database, identity);
const api = process.env.TEST_API_URL ?? 'https://localhost:3000';
const origin = new URL(process.env.APP_BASE_URL ?? 'https://localhost:3000').origin;
const principalId = randomUUID();
const viewerPrincipalId = randomUUID();
const editorPrincipalId = randomUUID();
const auditReaderPrincipalId = randomUUID();
const tenantId = randomUUID();
const otherTenantId = randomUUID();
const viewerTenantId = randomUUID();
const auditReaderTenantId = randomUUID();
let ownerSession = '';
let ownerCsrf = '';
let viewerSession = '';
let viewerCsrf = '';
let editorSession = '';
let editorCsrf = '';
let auditReaderSession = '';

function requiredMigrationPool(): Pool {
  if (!migrationPool) throw new Error('Isolated P01 migration database is required');
  return migrationPool;
}

async function executeAsOwner(
  role: 'fm_d11_append_owner' | 'fm_infra_api_owner',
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

async function queryD03Tenant<T extends import('pg').QueryResultRow>(
  tenant: string,
  sql: string,
  values: unknown[],
): Promise<T[]> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE fm_d03_command_owner');
    await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenant]);
    const result = await client.query<T>(sql, values);
    await client.query('COMMIT');
    return result.rows;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

describe.skipIf(!phase01)('Phase 01 M2 places, sites, locations, and support assets', () => {
  beforeAll(async () => {
    const client = await requiredMigrationPool().connect();
    try {
      await client.query('BEGIN');
      for (const id of [
        principalId,
        viewerPrincipalId,
        editorPrincipalId,
        auditReaderPrincipalId,
      ]) {
        await client.query(
          `INSERT INTO identity.principal(id,issuer,subject,display_name)
           VALUES($1::uuid,'https://m2-inventory.invalid',$2,$3)`,
          [id, id, `M2 fixture ${id.slice(0, 8)}`],
        );
      }
      for (const [id, slug, name, principal, role] of [
        [tenantId, 'm2-owner', 'M2 Owner', principalId, 'tenant_owner'],
        [otherTenantId, 'm2-other', 'M2 Other Tenant', principalId, 'tenant_owner'],
        [viewerTenantId, 'm2-viewer', 'M2 Viewer', viewerPrincipalId, 'tenant_viewer'],
        [
          auditReaderTenantId,
          'm2-audit-reader',
          'M2 Audit Reader',
          auditReaderPrincipalId,
          'audit_reader',
        ],
      ] as const) {
        await client.query("SELECT set_config('app.tenant_id',$1,true)", [id]);
        await client.query(
          `INSERT INTO access.tenant(id,slug,slug_key,display_name) VALUES($1,$2,$2,$3)`,
          [id, `${slug}-${id.slice(0, 8)}`, name],
        );
        await client.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1)', [id]);
        const membership = await client.query<{ id: string }>(
          'INSERT INTO access.membership(tenant_id,principal_id) VALUES($1,$2) RETURNING id',
          [id, principal],
        );
        await client.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1,$2,$3,$4)`,
          [id, membership.rows[0].id, role, principalId],
        );
      }
      await client.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
      const editorMembership = await client.query<{ id: string }>(
        'INSERT INTO access.membership(tenant_id,principal_id) VALUES($1,$2) RETURNING id',
        [tenantId, editorPrincipalId],
      );
      await client.query(
        `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
         VALUES($1,$2,'tenant_editor',$3)`,
        [tenantId, editorMembership.rows[0].id, principalId],
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
    const owner = await sessions.create(principalId);
    ownerSession = owner.sessionId;
    ownerCsrf = owner.csrfToken;
    const viewer = await sessions.create(viewerPrincipalId);
    viewerSession = viewer.sessionId;
    viewerCsrf = viewer.csrfToken;
    const editor = await sessions.create(editorPrincipalId);
    editorSession = editor.sessionId;
    editorCsrf = editor.csrfToken;
    const auditReader = await sessions.create(auditReaderPrincipalId);
    auditReaderSession = auditReader.sessionId;
  }, 30000);

  afterAll(async () => {
    if (ownerSession) await sessions.revoke(ownerSession);
    if (viewerSession) await sessions.revoke(viewerSession);
    if (editorSession) await sessions.revoke(editorSession);
    if (auditReaderSession) await sessions.revoke(auditReaderSession);
    await database.onModuleDestroy();
    await migrationPool?.end();
  }, 30000);

  it('creates and reads a tenant-isolated place → site → location tree → support asset flow', async () => {
    const headers = {
      cookie: `__Host-fm_session=${ownerSession}`,
      origin,
      'x-csrf-token': ownerCsrf,
      'content-type': 'application/json',
    };
    const placeKey = `m2-place-${randomUUID()}`;
    const placeBody = {
      name: 'North Exchange',
      code: `place-${randomUUID().slice(0, 8)}`,
      kind: 'PREMISES',
      address: { line1: '100 Network Way', locality: 'Seattle', countryCode: 'US' },
      centroid: { latitude: 47.61, longitude: -122.33 },
    };
    const placeResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': placeKey },
      body: JSON.stringify(placeBody),
    });
    expect(placeResponse.status).toBe(201);
    expect(placeResponse.headers.get('etag')).toBe('"1"');
    const place = (await placeResponse.json()) as {
      placeId: string;
      rowVersion: number;
      name: string;
    };
    expect(place).toMatchObject({ name: 'North Exchange', rowVersion: 1 });
    const replay = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': placeKey },
      body: JSON.stringify(placeBody),
    });
    expect(replay.status).toBe(201);
    expect(((await replay.json()) as { placeId: string }).placeId).toBe(place.placeId);
    const replayConflict = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': placeKey },
      body: JSON.stringify({ ...placeBody, name: 'Different request' }),
    });
    expect(replayConflict.status).toBe(409);
    const placeChildResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': `m2-place-child-${randomUUID()}` },
      body: JSON.stringify({
        name: 'North Exchange Annex',
        kind: 'OTHER',
        parentPlaceId: place.placeId,
      }),
    });
    expect(placeChildResponse.status).toBe(201);
    const placeChild = (await placeChildResponse.json()) as { placeId: string };
    const placeCycle = await fetch(`${api}/api/v1/tenants/${tenantId}/places/${place.placeId}`, {
      method: 'PATCH',
      headers: { ...headers, 'if-match': '"1"' },
      body: JSON.stringify({ ...placeBody, parentPlaceId: placeChild.placeId }),
    });
    expect(placeCycle.status).toBe(409);
    let placeDepthParent = placeChild.placeId;
    for (let depth = 3; depth <= 12; depth += 1) {
      const response = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-place-depth-${depth}-${randomUUID()}` },
        body: JSON.stringify({
          name: `Place depth ${depth}`,
          kind: 'OTHER',
          parentPlaceId: placeDepthParent,
        }),
      });
      expect(response.status).toBe(201);
      placeDepthParent = ((await response.json()) as { placeId: string }).placeId;
    }
    const excessivePlaceDepth = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': `m2-place-depth-over-${randomUUID()}` },
      body: JSON.stringify({
        name: 'Place depth 13',
        kind: 'OTHER',
        parentPlaceId: placeDepthParent,
      }),
    });
    expect(excessivePlaceDepth.status).toBe(409);
    const bbox = await fetch(`${api}/api/v1/tenants/${tenantId}/places?bbox=-123,47,-122,48`, {
      headers: { cookie: `__Host-fm_session=${ownerSession}` },
    });
    expect(bbox.status).toBe(200);
    expect(
      ((await bbox.json()) as { items: Array<{ placeId: string }> }).items.map(
        (item) => item.placeId,
      ),
    ).toContain(place.placeId);

    const siteResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/sites`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': `m2-site-${randomUUID()}` },
      body: JSON.stringify({
        siteCode: `site-${randomUUID().slice(0, 8)}`,
        name: 'North Exchange Site',
        placeId: place.placeId,
        timezone: 'UTC',
      }),
    });
    expect(siteResponse.status).toBe(201);
    const site = (await siteResponse.json()) as { siteId: string; rowVersion: number };
    expect(siteResponse.headers.get('etag')).toBe('"1"');
    const secondSiteResponse = await fetch(`${api}/api/v1/tenants/${tenantId}/sites`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': `m2-second-site-${randomUUID()}` },
      body: JSON.stringify({ siteCode: `site-${randomUUID().slice(0, 8)}`, name: 'Second Site' }),
    });
    expect(secondSiteResponse.status).toBe(201);
    const secondSite = (await secondSiteResponse.json()) as { siteId: string };

    const rootKey = `m2-root-${randomUUID()}`;
    const rootBody = { locationCode: 'building-a', name: 'Building A', kind: 'BUILDING' };
    const rootResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': rootKey },
        body: JSON.stringify(rootBody),
      },
    );
    expect(rootResponse.status).toBe(201);
    const root = (await rootResponse.json()) as { locationId: string; rowVersion: number };
    const rootReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': rootKey },
        body: JSON.stringify(rootBody),
      },
    );
    expect(rootReplay.status).toBe(201);
    expect(((await rootReplay.json()) as { locationId: string }).locationId).toBe(root.locationId);
    const childResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-child-${randomUUID()}` },
        body: JSON.stringify({
          parentLocationId: root.locationId,
          locationCode: 'room-1',
          name: 'Room 1',
          kind: 'ROOM',
        }),
      },
    );
    expect(childResponse.status).toBe(201);
    const child = (await childResponse.json()) as { locationId: string; parentLocationId: string };
    expect(child.parentLocationId).toBe(root.locationId);
    const secondSiteRootResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${secondSite.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-other-root-${randomUUID()}` },
        body: JSON.stringify({
          locationCode: 'other-building',
          name: 'Other Building',
          kind: 'BUILDING',
        }),
      },
    );
    expect(secondSiteRootResponse.status).toBe(201);
    const secondSiteRoot = (await secondSiteRootResponse.json()) as { locationId: string };
    const movableLocationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${secondSite.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-movable-${randomUUID()}` },
        body: JSON.stringify({
          parentLocationId: secondSiteRoot.locationId,
          locationCode: 'movable-room',
          name: 'Movable Room',
          kind: 'ROOM',
        }),
      },
    );
    expect(movableLocationResponse.status).toBe(201);
    const movableLocation = (await movableLocationResponse.json()) as { locationId: string };
    const moveKey = `m2-move-${randomUUID()}`;
    const moveHeaders = { ...headers, 'if-match': '"1"', 'idempotency-key': moveKey };
    const moveBody = { parentLocationId: null };
    const moveResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/locations/${movableLocation.locationId}/move`,
      { method: 'POST', headers: moveHeaders, body: JSON.stringify(moveBody) },
    );
    expect(moveResponse.status).toBe(200);
    expect(moveResponse.headers.get('etag')).toBe('"2"');
    const moveReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/locations/${movableLocation.locationId}/move`,
      { method: 'POST', headers: moveHeaders, body: JSON.stringify(moveBody) },
    );
    expect(moveReplay.status).toBe(200);
    expect(moveReplay.headers.get('etag')).toBe('"2"');
    const lifecycleLocationResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${secondSite.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-lifecycle-location-${randomUUID()}` },
        body: JSON.stringify({ locationCode: 'status-room', name: 'Status Room', kind: 'ROOM' }),
      },
    );
    expect(lifecycleLocationResponse.status).toBe(201);
    const lifecycleLocation = (await lifecycleLocationResponse.json()) as { locationId: string };
    const lifecycleKey = `m2-location-lifecycle-${randomUUID()}`;
    const lifecycleHeaders = { ...headers, 'if-match': '"1"', 'idempotency-key': lifecycleKey };
    const lifecycleUrl = `${api}/api/v1/tenants/${tenantId}/locations/${lifecycleLocation.locationId}/lifecycle`;
    const lifecycleResponse = await fetch(lifecycleUrl, {
      method: 'POST',
      headers: lifecycleHeaders,
      body: JSON.stringify({ status: 'RESTRICTED' }),
    });
    expect(lifecycleResponse.status).toBe(200);
    expect(lifecycleResponse.headers.get('etag')).toBe('"2"');
    const lifecycleReplay = await fetch(lifecycleUrl, {
      method: 'POST',
      headers: lifecycleHeaders,
      body: JSON.stringify({ status: 'RESTRICTED' }),
    });
    expect(lifecycleReplay.status).toBe(200);
    expect(lifecycleReplay.headers.get('etag')).toBe('"2"');
    const mismatchedLocationParent = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-site-mismatch-${randomUUID()}` },
        body: JSON.stringify({
          parentLocationId: secondSiteRoot.locationId,
          locationCode: 'wrong-site',
          name: 'Wrong Site Parent',
          kind: 'ROOM',
        }),
      },
    );
    expect(mismatchedLocationParent.status).toBe(404);
    const cycle = await fetch(
      `${api}/api/v1/tenants/${tenantId}/locations/${root.locationId}/move`,
      {
        method: 'POST',
        headers: { ...headers, 'if-match': '"1"', 'idempotency-key': `m2-cycle-${randomUUID()}` },
        body: JSON.stringify({ parentLocationId: child.locationId }),
      },
    );
    expect(cycle.status).toBe(409);
    let locationDepthParent = child.locationId;
    for (let depth = 3; depth <= 12; depth += 1) {
      const response = await fetch(
        `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
        {
          method: 'POST',
          headers: { ...headers, 'idempotency-key': `m2-location-depth-${depth}-${randomUUID()}` },
          body: JSON.stringify({
            parentLocationId: locationDepthParent,
            locationCode: `depth-${depth}`,
            name: `Location depth ${depth}`,
            kind: 'ROOM',
          }),
        },
      );
      expect(response.status).toBe(201);
      locationDepthParent = ((await response.json()) as { locationId: string }).locationId;
    }
    const excessiveLocationDepth = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-location-depth-over-${randomUUID()}` },
        body: JSON.stringify({
          parentLocationId: locationDepthParent,
          locationCode: 'depth-13',
          name: 'Location depth 13',
          kind: 'ROOM',
        }),
      },
    );
    expect(excessiveLocationDepth.status).toBe(409);
    const retireLocationWithChild = await fetch(
      `${api}/api/v1/tenants/${tenantId}/locations/${root.locationId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...headers,
          'if-match': '"1"',
          'idempotency-key': `m2-retire-root-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect(retireLocationWithChild.status).toBe(409);
    const retireSiteWithChildren = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...headers,
          'if-match': '"1"',
          'idempotency-key': `m2-retire-site-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect(retireSiteWithChildren.status).toBe(409);
    const assetKey = `m2-asset-${randomUUID()}`;
    const assetBody = {
      kind: 'DUCT',
      assetCode: `duct-${randomUUID().slice(0, 8)}`,
      name: 'North duct',
      geometry: {
        type: 'LineString',
        coordinates: [
          [-122.33, 47.61],
          [-122.32, 47.62],
        ],
      },
    };
    const assetResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': assetKey },
        body: JSON.stringify(assetBody),
      },
    );
    expect(assetResponse.status).toBe(201);
    const asset = (await assetResponse.json()) as { supportAssetId: string; geometry: unknown };
    expect(asset.geometry).toMatchObject({ type: 'LineString' });
    const assetReplay = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': assetKey },
        body: JSON.stringify(assetBody),
      },
    );
    expect(assetReplay.status).toBe(201);
    expect(((await assetReplay.json()) as { supportAssetId: string }).supportAssetId).toBe(
      asset.supportAssetId,
    );
    const foreignAssetResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${secondSite.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-other-asset-${randomUUID()}` },
        body: JSON.stringify({
          kind: 'POLE',
          assetCode: `pole-${randomUUID().slice(0, 8)}`,
          name: 'Other-site pole',
        }),
      },
    );
    expect(foreignAssetResponse.status).toBe(201);
    const foreignAsset = (await foreignAssetResponse.json()) as { supportAssetId: string };
    const mismatchedAssetParent = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-asset-site-mismatch-${randomUUID()}` },
        body: JSON.stringify({
          parentSupportAssetId: foreignAsset.supportAssetId,
          kind: 'DUCT',
          assetCode: `bad-parent-${randomUUID().slice(0, 8)}`,
          name: 'Wrong-site parent',
        }),
      },
    );
    expect(mismatchedAssetParent.status).toBe(404);
    const assetChildResponse = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-asset-child-${randomUUID()}` },
        body: JSON.stringify({
          parentSupportAssetId: asset.supportAssetId,
          kind: 'CONDUIT',
          assetCode: `conduit-${randomUUID().slice(0, 8)}`,
          name: 'North conduit',
        }),
      },
    );
    expect(assetChildResponse.status).toBe(201);
    const assetChild = (await assetChildResponse.json()) as { supportAssetId: string };
    const assetCycle = await fetch(
      `${api}/api/v1/tenants/${tenantId}/support-assets/${asset.supportAssetId}`,
      {
        method: 'PATCH',
        headers: { ...headers, 'if-match': '"1"' },
        body: JSON.stringify({
          parentSupportAssetId: assetChild.supportAssetId,
          kind: assetBody.kind,
          assetCode: assetBody.assetCode,
          name: assetBody.name,
          geometry: assetBody.geometry,
        }),
      },
    );
    expect(assetCycle.status).toBe(409);
    const retireAssetWithChild = await fetch(
      `${api}/api/v1/tenants/${tenantId}/support-assets/${asset.supportAssetId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...headers,
          'if-match': '"1"',
          'idempotency-key': `m2-retire-asset-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect(retireAssetWithChild.status).toBe(409);
    let supportDepthParent = assetChild.supportAssetId;
    for (let depth = 3; depth <= 12; depth += 1) {
      const response = await fetch(
        `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
        {
          method: 'POST',
          headers: { ...headers, 'idempotency-key': `m2-support-depth-${depth}-${randomUUID()}` },
          body: JSON.stringify({
            parentSupportAssetId: supportDepthParent,
            kind: 'CONDUIT',
            assetCode: `conduit-${depth}-${randomUUID().slice(0, 6)}`,
            name: `Support depth ${depth}`,
          }),
        },
      );
      expect(response.status).toBe(201);
      supportDepthParent = ((await response.json()) as { supportAssetId: string }).supportAssetId;
    }
    const excessiveSupportDepth = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-support-depth-over-${randomUUID()}` },
        body: JSON.stringify({
          parentSupportAssetId: supportDepthParent,
          kind: 'CONDUIT',
          assetCode: `conduit-over-${randomUUID().slice(0, 8)}`,
          name: 'Support depth 13',
        }),
      },
    );
    expect(excessiveSupportDepth.status).toBe(409);

    const locations = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/locations`,
      {
        headers: { cookie: `__Host-fm_session=${ownerSession}` },
      },
    );
    expect(
      ((await locations.json()) as { items: Array<{ locationId: string }> }).items.map(
        (item) => item.locationId,
      ),
    ).toEqual(expect.arrayContaining([root.locationId, child.locationId]));
    const assets = await fetch(
      `${api}/api/v1/tenants/${tenantId}/sites/${site.siteId}/support-assets`,
      {
        headers: { cookie: `__Host-fm_session=${ownerSession}` },
      },
    );
    expect(
      ((await assets.json()) as { items: Array<{ supportAssetId: string }> }).items.map(
        (item) => item.supportAssetId,
      ),
    ).toContain(asset.supportAssetId);

    const updated = await fetch(`${api}/api/v1/tenants/${tenantId}/places/${place.placeId}`, {
      method: 'PATCH',
      headers: { ...headers, 'if-match': '"1"' },
      body: JSON.stringify({ ...placeBody, name: 'North Exchange Updated' }),
    });
    expect(updated.status).toBe(200);
    expect(updated.headers.get('etag')).toBe('"2"');
    const stale = await fetch(`${api}/api/v1/tenants/${tenantId}/places/${place.placeId}`, {
      method: 'PATCH',
      headers: { ...headers, 'if-match': '"1"' },
      body: JSON.stringify({ ...placeBody, name: 'Stale update' }),
    });
    expect(stale.status).toBe(412);
    const otherTenantRead = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/places/${place.placeId}`,
      {
        headers: { cookie: `__Host-fm_session=${ownerSession}` },
      },
    );
    expect(otherTenantRead.status).toBe(404);
    const crossTenantPlaceReference = await fetch(`${api}/api/v1/tenants/${otherTenantId}/sites`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': `m2-cross-place-${randomUUID()}` },
      body: JSON.stringify({
        siteCode: `cross-${randomUUID().slice(0, 8)}`,
        name: 'Cross-tenant place reference',
        placeId: place.placeId,
      }),
    });
    expect(crossTenantPlaceReference.status).toBe(404);
    const crossTenantSiteReference = await fetch(
      `${api}/api/v1/tenants/${otherTenantId}/sites/${site.siteId}/locations`,
      {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-cross-site-${randomUUID()}` },
        body: JSON.stringify({
          locationCode: 'cross-site',
          name: 'Cross-tenant site reference',
          kind: 'ROOM',
        }),
      },
    );
    expect(crossTenantSiteReference.status).toBe(404);
    const viewerRead = await fetch(`${api}/api/v1/tenants/${viewerTenantId}/places`, {
      headers: { cookie: `__Host-fm_session=${viewerSession}` },
    });
    expect(viewerRead.status).toBe(200);
    const viewerCreate = await fetch(`${api}/api/v1/tenants/${viewerTenantId}/places`, {
      method: 'POST',
      headers: {
        cookie: `__Host-fm_session=${viewerSession}`,
        origin,
        'x-csrf-token': viewerCsrf,
        'idempotency-key': `viewer-${randomUUID()}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ ...placeBody, name: 'Viewer prohibited' }),
    });
    expect(viewerCreate.status).toBe(404);
    const editorHeaders = {
      cookie: `__Host-fm_session=${editorSession}`,
      origin,
      'x-csrf-token': editorCsrf,
      'idempotency-key': `editor-place-${randomUUID()}`,
      'content-type': 'application/json',
    };
    const editorCreate = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
      method: 'POST',
      headers: editorHeaders,
      body: JSON.stringify({
        ...placeBody,
        name: 'Editor Place',
        code: `editor-${randomUUID().slice(0, 8)}`,
      }),
    });
    expect(editorCreate.status).toBe(201);
    const editorPlace = (await editorCreate.json()) as { placeId: string; rowVersion: number };
    const firstPage = await fetch(`${api}/api/v1/tenants/${tenantId}/places?limit=1`, {
      headers: { cookie: `__Host-fm_session=${ownerSession}` },
    });
    const firstPageBody = (await firstPage.json()) as {
      items: Array<{ placeId: string }>;
      nextCursor?: string;
    };
    expect(firstPageBody.nextCursor).toBeTruthy();
    const secondPage = await fetch(
      `${api}/api/v1/tenants/${tenantId}/places?limit=1&cursor=${encodeURIComponent(firstPageBody.nextCursor ?? '')}`,
      {
        headers: { cookie: `__Host-fm_session=${ownerSession}` },
      },
    );
    expect(secondPage.status).toBe(200);
    expect(((await secondPage.json()) as { items: Array<{ placeId: string }> }).items).toHaveLength(
      1,
    );
    const cursor = firstPageBody.nextCursor ?? '';
    const tamperedCursor = `${cursor.slice(0, 4)}${cursor[4] === 'A' ? 'B' : 'A'}${cursor.slice(5)}`;
    const tamperedPage = await fetch(
      `${api}/api/v1/tenants/${tenantId}/places?cursor=${encodeURIComponent(tamperedCursor)}`,
      {
        headers: { cookie: `__Host-fm_session=${ownerSession}` },
      },
    );
    expect(tamperedPage.status).toBe(400);
    const editorUpdate = await fetch(
      `${api}/api/v1/tenants/${tenantId}/places/${editorPlace.placeId}`,
      {
        method: 'PATCH',
        headers: { ...editorHeaders, 'if-match': '"1"' },
        body: JSON.stringify({
          ...placeBody,
          name: 'Editor Place Updated',
          code: `editor-${randomUUID().slice(0, 8)}`,
        }),
      },
    );
    expect(editorUpdate.status).toBe(200);
    const editorRetire = await fetch(
      `${api}/api/v1/tenants/${tenantId}/places/${editorPlace.placeId}/lifecycle`,
      {
        method: 'POST',
        headers: {
          ...editorHeaders,
          'if-match': '"2"',
          'idempotency-key': `editor-lifecycle-${randomUUID()}`,
        },
        body: JSON.stringify({ status: 'RETIRED' }),
      },
    );
    expect(editorRetire.status).toBe(404);
    const auditReaderRead = await fetch(`${api}/api/v1/tenants/${auditReaderTenantId}/places`, {
      headers: { cookie: `__Host-fm_session=${auditReaderSession}` },
    });
    expect(auditReaderRead.status).toBe(404);

    const counts = await requiredMigrationPool().query<{
      audit_count: string;
      outbox_count: string;
    }>(
      `SELECT count(*) FILTER(WHERE event_type LIKE 'place.%' OR event_type LIKE 'site.%' OR
         event_type LIKE 'location.%' OR event_type LIKE 'support_asset.%')::text AS audit_count,
       (SELECT count(*)::text FROM infra.outbox_event WHERE scope_id=$1 AND
         (event_type LIKE 'place.%' OR event_type LIKE 'site.%' OR event_type LIKE 'location.%' OR event_type LIKE 'support_asset.%')) AS outbox_count
       FROM audit.audit_event WHERE scope_id=$1`,
      [tenantId],
    );
    expect(Number(counts.rows[0].audit_count)).toBeGreaterThanOrEqual(6);
    expect(Number(counts.rows[0].outbox_count)).toBeGreaterThanOrEqual(6);
  }, 60000);

  it('rolls back M2 writes when D11 audit or outbox append fails', async () => {
    const headers = {
      cookie: `__Host-fm_session=${ownerSession}`,
      origin,
      'x-csrf-token': ownerCsrf,
      'content-type': 'application/json',
    };
    const auditName = `Audit failure ${randomUUID()}`;
    await executeAsOwner(
      'fm_d11_append_owner',
      `REVOKE EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) FROM fm_d03_command_owner`,
    );
    try {
      const response = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-audit-${randomUUID()}` },
        body: JSON.stringify({ name: auditName, kind: 'OTHER' }),
      });
      expect(response.status).toBe(404);
      const rows = await queryD03Tenant<{ id: string }>(
        tenantId,
        'SELECT id FROM geospatial.place WHERE tenant_id=$1 AND name=$2',
        [tenantId, auditName],
      );
      expect(rows).toEqual([]);
    } finally {
      await executeAsOwner(
        'fm_d11_append_owner',
        `GRANT EXECUTE ON FUNCTION audit.append_event(text,uuid,text,integer,text,text,text,bytea) TO fm_d03_command_owner`,
      );
    }

    const outboxName = `Outbox failure ${randomUUID()}`;
    await executeAsOwner(
      'fm_infra_api_owner',
      `REVOKE EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) FROM fm_d03_command_owner`,
    );
    try {
      const response = await fetch(`${api}/api/v1/tenants/${tenantId}/places`, {
        method: 'POST',
        headers: { ...headers, 'idempotency-key': `m2-outbox-${randomUUID()}` },
        body: JSON.stringify({ name: outboxName, kind: 'OTHER' }),
      });
      expect(response.status).toBe(404);
      const result = await queryD03Tenant<{ row_count: number }>(
        tenantId,
        `SELECT count(*)::integer AS row_count FROM geospatial.place WHERE tenant_id=$1 AND name=$2`,
        [tenantId, outboxName],
      );
      expect(result[0].row_count).toBe(0);
    } finally {
      await executeAsOwner(
        'fm_infra_api_owner',
        `GRANT EXECUTE ON FUNCTION infra.enqueue_outbox_event(uuid,text,uuid,bigint,text,integer,text,uuid,bytea) TO fm_d03_command_owner`,
      );
    }
  }, 30000);
});
