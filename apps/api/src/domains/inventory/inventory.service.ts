import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { Page } from '@fibermap/contracts';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  PreconditionFailedException,
  UnprocessableEntityException,
} from '@nestjs/common';
import canonicalize from 'canonicalize';
import { loadConfig } from '../../config.js';
// biome-ignore lint/style/useImportType: DatabaseService is a Nest constructor injection token.
import { DatabaseService } from '../../infrastructure/database.service.js';

type Domain = 'geospatial' | 'physical';
export type JsonObject = Record<string, unknown>;

@Injectable()
export class InventoryService {
  constructor(private readonly database: DatabaseService) {}

  async listPlaces(
    principalId: string,
    tenantId: string,
    query: URLSearchParams,
  ): Promise<Page<JsonObject>> {
    const limit = pageLimit(query.get('limit'));
    const cursor = decodeCursor(query.get('cursor'), 'places', tenantId);
    const bbox = parseBbox(query.get('bbox'));
    const rows = await this.callRows(
      'geospatial',
      principalId,
      tenantId,
      `SELECT resource,last_id FROM geospatial.list_places($1::uuid,$2::uuid,$3,$4,$5::uuid,$6,
       $7::float8,$8::float8,$9::float8,$10::float8,$11,$12::uuid)`,
      [
        tenantId,
        principalId,
        query.get('q'),
        query.get('kind'),
        query.get('parentId'),
        query.get('status'),
        bbox?.[0] ?? null,
        bbox?.[1] ?? null,
        bbox?.[2] ?? null,
        bbox?.[3] ?? null,
        limit,
        cursor,
      ],
    );
    return makePage(rows, limit, 'places', tenantId);
  }

  async getPlace(principalId: string, tenantId: string, id: string): Promise<JsonObject> {
    return this.required(
      await this.callOne(
        'geospatial',
        principalId,
        tenantId,
        'SELECT geospatial.get_place($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
      ),
    );
  }

  async createPlace(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
  ) {
    const input = placeInput(body);
    const result = await this.callOne(
      'geospatial',
      principalId,
      tenantId,
      `SELECT geospatial.create_place($1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7,$8,$9::uuid,$10::jsonb,$11::jsonb,$12::jsonb,$13) AS resource`,
      [
        tenantId,
        principalId,
        requestId,
        validateIdempotencyKey(key),
        hash(input),
        input.name,
        input.code,
        input.kind,
        input.parentPlaceId,
        input.address,
        input.centroid,
        input.boundary,
        input.source,
      ],
    );
    const { replayed, ...resource } = this.required(result);
    return { resource, replayed: replayed === true };
  }

  async updatePlace(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    body: unknown,
  ) {
    const input = placeInput(body);
    const resource = await this.callOne(
      'geospatial',
      principalId,
      tenantId,
      `SELECT geospatial.update_place($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7,$8,$9::uuid,$10::jsonb,$11::jsonb,$12::jsonb,$13) AS resource`,
      [
        tenantId,
        principalId,
        requestId,
        id,
        expectedVersion(version),
        input.name,
        input.code,
        input.kind,
        input.parentPlaceId,
        input.address,
        input.centroid,
        input.boundary,
        input.source,
      ],
    );
    return this.required(resource);
  }

  async placeLifecycle(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    status: unknown,
  ) {
    const next = lifecycle(status);
    const result = this.required(
      await this.callOne(
        'geospatial',
        principalId,
        tenantId,
        'SELECT geospatial.change_place_lifecycle($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8) AS resource',
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ status: next }),
          next,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async listSites(
    principalId: string,
    tenantId: string,
    query: URLSearchParams,
  ): Promise<Page<JsonObject>> {
    const limit = pageLimit(query.get('limit'));
    const rows = await this.callRows(
      'physical',
      principalId,
      tenantId,
      'SELECT resource,last_id FROM physical.list_sites($1::uuid,$2::uuid,$3,$4,$5,$6::uuid)',
      [
        tenantId,
        principalId,
        query.get('q'),
        query.get('status'),
        limit,
        decodeCursor(query.get('cursor'), 'sites', tenantId),
      ],
    );
    return makePage(rows, limit, 'sites', tenantId);
  }

  async getSite(principalId: string, tenantId: string, id: string) {
    return this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.get_site($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
      ),
    );
  }

  async createSite(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
  ) {
    const input = siteInput(body);
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        `SELECT physical.create_site($1::uuid,$2::uuid,$3,$4,$5::bytea,$6::uuid,$7,$8,$9,$10::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(key),
          hash(input),
          input.placeId,
          input.siteCode,
          input.name,
          input.timezone,
          input.boundary,
        ],
      ),
    );
    const { replayed, ...resource } = result;
    return { resource, replayed: replayed === true };
  }

  async updateSite(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    body: unknown,
  ) {
    const input = siteInput(body);
    return this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        `SELECT physical.update_site($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6::uuid,$7,$8,$9,$10::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          input.placeId,
          input.siteCode,
          input.name,
          input.timezone,
          input.boundary,
        ],
      ),
    );
  }

  async siteLifecycle(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    status: unknown,
  ) {
    const next = lifecycle(status);
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.change_site_lifecycle($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8) AS resource',
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ status: next }),
          next,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async listLocations(principalId: string, tenantId: string, siteId: string) {
    return this.callJsonRows(
      'physical',
      principalId,
      tenantId,
      'SELECT physical.list_locations($1::uuid,$2::uuid,$3::uuid) AS resource',
      [tenantId, principalId, siteId],
    );
  }

  async getLocation(principalId: string, tenantId: string, id: string) {
    return this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.get_location($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
      ),
    );
  }

  async createLocation(
    principalId: string,
    tenantId: string,
    requestId: string,
    siteId: string,
    key: string,
    body: unknown,
  ) {
    const input = locationInput(body);
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        `SELECT physical.create_location($1::uuid,$2::uuid,$3,$4::uuid,$5,$6::bytea,$7::uuid,$8,$9,$10,$11::jsonb,$12::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          siteId,
          validateIdempotencyKey(key),
          hash(input),
          input.parentLocationId,
          input.locationCode,
          input.name,
          input.kind,
          input.centroid,
          input.boundary,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async updateLocation(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    body: unknown,
  ) {
    const input = locationInput(body);
    return this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        `SELECT physical.update_location($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7,$8,$9::jsonb,$10::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          input.locationCode,
          input.name,
          input.kind,
          input.centroid,
          input.boundary,
        ],
      ),
    );
  }

  async moveLocation(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    body: unknown,
  ) {
    const input = objectBody(body, ['parentLocationId']);
    const parentLocationId = optionalUuid(input.parentLocationId, 'parentLocationId');
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.move_location($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::uuid) AS resource',
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ parentLocationId }),
          parentLocationId,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async locationLifecycle(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    status: unknown,
  ) {
    const next = lifecycle(status);
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.change_location_lifecycle($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8) AS resource',
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ status: next }),
          next,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async listSupportAssets(principalId: string, tenantId: string, siteId: string) {
    return this.callJsonRows(
      'physical',
      principalId,
      tenantId,
      'SELECT physical.list_support_assets($1::uuid,$2::uuid,$3::uuid) AS resource',
      [tenantId, principalId, siteId],
    );
  }

  async getSupportAsset(principalId: string, tenantId: string, id: string) {
    return this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.get_support_asset($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
      ),
    );
  }

  async createSupportAsset(
    principalId: string,
    tenantId: string,
    requestId: string,
    siteId: string,
    key: string,
    body: unknown,
  ) {
    const input = supportAssetInput(body);
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        `SELECT physical.create_support_asset($1::uuid,$2::uuid,$3,$4::uuid,$5,$6::bytea,$7::uuid,$8,$9,$10,$11::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          siteId,
          validateIdempotencyKey(key),
          hash(input),
          input.parentSupportAssetId,
          input.kind,
          input.assetCode,
          input.name,
          input.geometry,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async updateSupportAsset(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    body: unknown,
  ) {
    const input = supportAssetInput(body);
    return this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        `SELECT physical.update_support_asset($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6::uuid,$7,$8,$9,$10::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          input.parentSupportAssetId,
          input.kind,
          input.assetCode,
          input.name,
          input.geometry,
        ],
      ),
    );
  }

  async supportAssetLifecycle(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    status: unknown,
  ) {
    const next = lifecycle(status);
    const result = this.required(
      await this.callOne(
        'physical',
        principalId,
        tenantId,
        'SELECT physical.change_support_asset_lifecycle($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8) AS resource',
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ status: next }),
          next,
        ],
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  private async callOne(
    domain: Domain,
    principalId: string,
    tenantId: string,
    sql: string,
    params: unknown[],
  ) {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, domain, async () => {
        try {
          const result = await client.query<{ resource: JsonObject | null }>(sql, params);
          return result.rows[0]?.resource ?? null;
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    });
  }

  private async callRows(
    domain: Domain,
    principalId: string,
    tenantId: string,
    sql: string,
    params: unknown[],
  ) {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, domain, async () => {
        try {
          const result = await client.query<{ resource: JsonObject; last_id: string }>(sql, params);
          return result.rows;
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    });
  }

  private async callJsonRows(
    domain: Domain,
    principalId: string,
    tenantId: string,
    sql: string,
    params: unknown[],
  ) {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, domain, async () => {
        try {
          const result = await client.query<{ resource: JsonObject }>(sql, params);
          return result.rows.map((row) => row.resource);
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    });
  }

  private required<T extends JsonObject | null>(resource: T): Exclude<T, null> {
    if (!resource) throw new NotFoundException('Resource not found');
    return resource as Exclude<T, null>;
  }
}

export interface CursorRow {
  resource: JsonObject;
  last_id: string;
}

export function makePage(
  rows: CursorRow[],
  limit: number,
  scope: string,
  tenantId: string,
): Page<JsonObject> {
  const hasNext = rows.length > limit;
  const visible = hasNext ? rows.slice(0, limit) : rows;
  const last = visible.at(-1);
  return {
    items: visible.map((row) => row.resource),
    ...(hasNext && last ? { nextCursor: encodeCursor(last.last_id, scope, tenantId) } : {}),
  };
}

export function encodeCursor(id: string, scope: string, tenantId: string): string {
  const payload = Buffer.from(`${scope}:${tenantId}:${id}`, 'utf8').toString('base64url');
  const signature = createHmac('sha256', Buffer.from(loadConfig().sessionHmacKey, 'hex'))
    .update(payload)
    .digest('base64url');
  return `${payload}.${signature}`;
}

export function decodeCursor(value: string | null, scope: string, tenantId: string): string | null {
  if (value === null) return null;
  if (value.length > 256) throw new BadRequestException('Cursor is invalid');
  try {
    const [payload, signature, extra] = value.split('.');
    if (!payload || !signature || extra !== undefined) throw new Error();
    const expected = createHmac('sha256', Buffer.from(loadConfig().sessionHmacKey, 'hex'))
      .update(payload)
      .digest();
    const received = Buffer.from(signature, 'base64url');
    if (received.length !== expected.length || !timingSafeEqual(received, expected))
      throw new Error();
    const decoded = Buffer.from(payload, 'base64url').toString('utf8');
    const match = new RegExp(`^${scope}:${tenantId}:([0-9a-f-]{36})$`, 'i').exec(decoded);
    if (
      !match ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(match[1])
    ) {
      throw new Error();
    }
    return match[1];
  } catch {
    throw new BadRequestException('Cursor is invalid');
  }
}

export function pageLimit(value: string | null): number {
  if (value === null) return 50;
  if (!/^\d+$/.test(value)) throw new BadRequestException('Limit is invalid');
  const result = Number(value);
  if (!Number.isSafeInteger(result) || result < 1 || result > 100)
    throw new BadRequestException('Limit must be between 1 and 100');
  return result;
}

function parseBbox(value: string | null): [number, number, number, number] | null {
  if (value === null) return null;
  const values = value.split(',').map(Number);
  if (
    values.length !== 4 ||
    values.some((part) => !Number.isFinite(part)) ||
    values[0] < -180 ||
    values[0] > 180 ||
    values[2] < -180 ||
    values[2] > 180 ||
    values[1] < -90 ||
    values[1] > 90 ||
    values[3] < -90 ||
    values[3] > 90 ||
    values[0] > values[2] ||
    values[1] > values[3]
  ) {
    throw new BadRequestException('Bounding box must be west,south,east,north in WGS84');
  }
  return values as [number, number, number, number];
}

function objectBody(value: unknown, allowed: string[]): JsonObject {
  if (!isObject(value) || Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new BadRequestException('Request contains unsupported fields');
  }
  return value;
}

function placeInput(value: unknown) {
  const body = objectBody(value, [
    'name',
    'code',
    'kind',
    'parentPlaceId',
    'address',
    'centroid',
    'boundary',
    'source',
  ]);
  const name = text(body.name, 'name', 200);
  const code = optionalCode(body.code, 'code');
  const kinds = ['ADDRESS', 'PREMISES', 'ADMIN_BOUNDARY', 'LANDMARK', 'OTHER'];
  if (typeof body.kind !== 'string' || !kinds.includes(body.kind))
    throw new BadRequestException('Place kind is invalid');
  const address = addressInput(body.address);
  const centroid = pointInput(body.centroid);
  const boundary = geometryInput(body.boundary, ['Polygon', 'MultiPolygon']);
  const source = optionalText(body.source, 'source', 200);
  return {
    name,
    code,
    kind: body.kind,
    parentPlaceId: optionalUuid(body.parentPlaceId, 'parentPlaceId'),
    address,
    centroid,
    boundary,
    source,
  };
}

function siteInput(value: unknown) {
  const body = objectBody(value, ['placeId', 'siteCode', 'name', 'timezone', 'boundary']);
  const siteCode = text(body.siteCode, 'siteCode', 64);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(siteCode))
    throw new BadRequestException('Site code is invalid');
  const timezone = body.timezone === undefined ? 'UTC' : text(body.timezone, 'timezone', 100);
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: timezone });
  } catch {
    throw new BadRequestException('Timezone must be an IANA timezone');
  }
  return {
    placeId: optionalUuid(body.placeId, 'placeId'),
    siteCode,
    name: text(body.name, 'name', 200),
    timezone,
    boundary: geometryInput(body.boundary, ['Polygon', 'MultiPolygon']),
  };
}

function locationInput(value: unknown) {
  const body = objectBody(value, [
    'parentLocationId',
    'locationCode',
    'name',
    'kind',
    'centroid',
    'boundary',
  ]);
  const kinds = ['BUILDING', 'FLOOR', 'ROOM', 'ZONE', 'RACK', 'CABINET', 'ENCLOSURE', 'OTHER'];
  if (typeof body.kind !== 'string' || !kinds.includes(body.kind))
    throw new BadRequestException('Location kind is invalid');
  return {
    parentLocationId: optionalUuid(body.parentLocationId, 'parentLocationId'),
    locationCode: requiredCode(body.locationCode, 'locationCode'),
    name: text(body.name, 'name', 200),
    kind: body.kind,
    centroid: pointInput(body.centroid),
    boundary: geometryInput(body.boundary, ['Polygon', 'MultiPolygon']),
  };
}

function supportAssetInput(value: unknown) {
  const body = objectBody(value, ['parentSupportAssetId', 'kind', 'assetCode', 'name', 'geometry']);
  const kinds = ['DUCT', 'POLE', 'TRENCH', 'CONDUIT', 'OTHER'];
  if (typeof body.kind !== 'string' || !kinds.includes(body.kind))
    throw new BadRequestException('Support asset kind is invalid');
  return {
    parentSupportAssetId: optionalUuid(body.parentSupportAssetId, 'parentSupportAssetId'),
    kind: body.kind,
    assetCode: requiredCode(body.assetCode, 'assetCode'),
    name: text(body.name, 'name', 200),
    geometry: geometryInput(body.geometry, ['Point', 'LineString', 'Polygon', 'MultiPolygon']),
  };
}

function addressInput(value: unknown): JsonObject | null {
  if (value === undefined || value === null) return null;
  const body = objectBody(value, [
    'line1',
    'line2',
    'locality',
    'region',
    'postalCode',
    'countryCode',
  ]);
  const result: JsonObject = {};
  for (const [key, max] of [
    ['line1', 200],
    ['line2', 200],
    ['locality', 120],
    ['region', 120],
    ['postalCode', 32],
  ] as const) {
    const part = optionalText(body[key], key, max);
    if (part !== undefined) result[key] = part;
  }
  const country = optionalText(body.countryCode, 'countryCode', 2);
  if (country !== undefined && country !== null) {
    if (!/^[A-Z]{2}$/.test(country))
      throw new BadRequestException('Country code must be uppercase ISO alpha-2');
    result.countryCode = country;
  }
  return result;
}

function pointInput(value: unknown): JsonObject | null {
  if (value === undefined || value === null) return null;
  if (
    !isObject(value) ||
    Object.keys(value).some((key) => !['latitude', 'longitude'].includes(key)) ||
    typeof value.latitude !== 'number' ||
    typeof value.longitude !== 'number' ||
    !Number.isFinite(value.latitude) ||
    !Number.isFinite(value.longitude) ||
    value.latitude < -90 ||
    value.latitude > 90 ||
    value.longitude < -180 ||
    value.longitude > 180
  )
    throw new BadRequestException('WGS84 point is invalid');
  return { latitude: value.latitude, longitude: value.longitude };
}

function geometryInput(value: unknown, allowedTypes: string[]): JsonObject | null {
  if (value === undefined || value === null) return null;
  if (
    !isObject(value) ||
    Object.keys(value).some((key) => !['type', 'coordinates'].includes(key)) ||
    typeof value.type !== 'string' ||
    !allowedTypes.includes(value.type) ||
    value.coordinates === undefined
  )
    throw new BadRequestException('GeoJSON geometry is invalid');
  const encoded = JSON.stringify(value);
  if (Buffer.byteLength(encoded, 'utf8') > 1024 * 1024)
    throw new BadRequestException('GeoJSON exceeds 1 MiB');
  if (value.type === 'Point' && !isCoordinate(value.coordinates))
    throw new BadRequestException('GeoJSON point is invalid');
  if (
    value.type === 'LineString' &&
    (!Array.isArray(value.coordinates) || value.coordinates.length < 2)
  ) {
    throw new BadRequestException('GeoJSON line must contain at least two points');
  }
  if (value.type === 'Polygon') validatePolygon(value.coordinates);
  if (value.type === 'MultiPolygon') {
    if (!Array.isArray(value.coordinates) || value.coordinates.length === 0)
      throw new BadRequestException('GeoJSON multipolygon is invalid');
    for (const polygon of value.coordinates) validatePolygon(polygon);
  }
  let vertexCount = 0;
  const visit = (item: unknown): void => {
    if (Array.isArray(item)) {
      if (item.length >= 2 && typeof item[0] === 'number' && typeof item[1] === 'number') {
        if (
          item.length !== 2 ||
          !Number.isFinite(item[0]) ||
          !Number.isFinite(item[1]) ||
          item[0] < -180 ||
          item[0] > 180 ||
          item[1] < -90 ||
          item[1] > 90
        )
          throw new BadRequestException('GeoJSON coordinates must be finite WGS84 pairs');
        vertexCount++;
        return;
      }
      for (const child of item) visit(child);
    } else throw new BadRequestException('GeoJSON coordinates are invalid');
  };
  visit(value.coordinates);
  if (vertexCount === 0 || vertexCount > 10000)
    throw new BadRequestException('GeoJSON must contain 1 to 10000 vertices');
  return value;
}

function validatePolygon(value: unknown): void {
  if (!Array.isArray(value) || value.length === 0)
    throw new BadRequestException('GeoJSON polygon is invalid');
  for (const ring of value) {
    if (!Array.isArray(ring) || ring.length < 4) {
      throw new BadRequestException(
        'GeoJSON polygon rings must contain at least four points and be closed',
      );
    }
    const first = ring[0];
    const last = ring[ring.length - 1];
    if (
      !isCoordinate(first) ||
      !isCoordinate(last) ||
      first[0] !== last[0] ||
      first[1] !== last[1]
    ) {
      throw new BadRequestException(
        'GeoJSON polygon rings must contain at least four points and be closed',
      );
    }
  }
}

function isCoordinate(value: unknown): value is [number, number] {
  return (
    Array.isArray(value) &&
    value.length === 2 &&
    typeof value[0] === 'number' &&
    typeof value[1] === 'number' &&
    Number.isFinite(value[0]) &&
    Number.isFinite(value[1]) &&
    value[0] >= -180 &&
    value[0] <= 180 &&
    value[1] >= -90 &&
    value[1] <= 90
  );
}

function text(value: unknown, field: string, max: number): string {
  if (typeof value !== 'string') throw new BadRequestException(`${field} is required`);
  const result = value.trim().normalize('NFC');
  if (!result || result.length > max) throw new BadRequestException(`${field} is invalid`);
  return result;
}
function optionalText(value: unknown, field: string, max: number): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== 'string') throw new BadRequestException(`${field} is invalid`);
  const result = value.trim().normalize('NFC');
  if (result.length > max) throw new BadRequestException(`${field} is too long`);
  return result || null;
}
function requiredCode(value: unknown, field: string): string {
  const result = text(value, field, 64);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(result))
    throw new BadRequestException(`${field} is invalid`);
  return result;
}
function optionalCode(value: unknown, field: string): string | null | undefined {
  if (value === undefined || value === null) return value;
  return requiredCode(value, field);
}
function optionalUuid(value: unknown, field: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (
    typeof value !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
  )
    throw new BadRequestException(`${field} is invalid`);
  return value;
}
function lifecycle(value: unknown): string {
  if (typeof value !== 'string' || !['ACTIVE', 'RESTRICTED', 'RETIRED'].includes(value))
    throw new BadRequestException('Lifecycle status is invalid');
  return value;
}
export function expectedVersion(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1)
    throw new BadRequestException('If-Match must contain a valid ETag');
  return value;
}
export function validateIdempotencyKey(value: string): string {
  if (!value || value.length < 8 || value.length > 128 || !/^[A-Za-z0-9._~-]+$/.test(value))
    throw new BadRequestException('A valid Idempotency-Key is required');
  return value;
}
export function hash(value: unknown): Buffer {
  const body = canonicalize(value);
  if (!body) throw new BadRequestException('Request body is invalid');
  return createHash('sha256').update(body).digest();
}
function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function mapDatabaseError(error: unknown): Error {
  const code = isObject(error) && typeof error.code === 'string' ? error.code : '';
  const constraint =
    isObject(error) && typeof error.constraint === 'string' ? error.constraint : '';
  if (code === '42501') return new NotFoundException('Resource not found');
  if (code === 'P0002') return new NotFoundException('Resource not found');
  if (code === '40001')
    return new PreconditionFailedException('The resource has changed; reload and retry');
  if (code === 'PT412') {
    const message = isObject(error) && typeof error.message === 'string' ? error.message : '';
    if (
      /lifecycle impact|lifecycle affected claim set|lifecycle target version|lifecycle page sequence|lifecycle parent set|splitter impact set|cable version or lifecycle changed|parent cable changed/i.test(
        message,
      )
    ) {
      return new PreconditionFailedException({
        code: 'SERVICE_IMPACT_CHANGED',
        message: 'The reviewed lifecycle impact changed; preview and confirm again',
      });
    }
    if (/affected set changed|port set changed|mapping set changed/i.test(message)) {
      return new PreconditionFailedException({
        code: 'AFFECTED_SET_CHANGED',
        message: 'The affected connectivity set changed; reload and retry',
      });
    }
    return new PreconditionFailedException({
      code: 'STALE_TOPOLOGY_TOKEN',
      message: 'The observed topology changed; trace again and retry',
    });
  }
  if (code === '23505')
    return new ConflictException('A resource with the same code already exists');
  if (code === '23503') return new NotFoundException('Resource or parent is unavailable');
  if (code === '23P01')
    return new ConflictException('The equipment installation interval overlaps existing history');
  if (code === '23514' && /boundary|geometry/.test(constraint))
    return new UnprocessableEntityException('Geometry is invalid');
  if (code === '23514')
    return new ConflictException('The inventory invariant prevents this change');
  if (code === '22023' || code === '22P02' || code === '22001')
    return new UnprocessableEntityException('The inventory request is invalid');
  if (error instanceof Error) return error;
  return new Error('Inventory operation failed');
}
