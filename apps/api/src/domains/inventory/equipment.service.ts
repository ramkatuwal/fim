import { createHash } from 'node:crypto';
import type { Page } from '@fibermap/contracts';
import {
  BadRequestException,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import canonicalize from 'canonicalize';
import type { QueryResultRow } from 'pg';
// biome-ignore lint/style/useImportType: DatabaseService is a Nest constructor injection token.
import { DatabaseService } from '../../infrastructure/database.service.js';
import {
  type CursorRow,
  decodeCursor,
  expectedVersion,
  type JsonObject,
  makePage,
  mapDatabaseError,
  pageLimit,
  validateIdempotencyKey,
} from './inventory.service.js';

interface EquipmentTypeRow extends QueryResultRow {
  resource: JsonObject;
}

@Injectable()
export class EquipmentService {
  constructor(private readonly database: DatabaseService) {}

  async listEquipmentTypes(principalId: string, tenantId: string): Promise<JsonObject[]> {
    return this.callJsonRows(
      'SELECT physical.list_equipment_types($1::uuid,$2::uuid) AS resource',
      [tenantId, principalId],
      principalId,
      tenantId,
    );
  }

  async listEquipment(
    principalId: string,
    tenantId: string,
    query: URLSearchParams,
  ): Promise<Page<JsonObject>> {
    const limit = pageLimit(query.get('limit'));
    const rows = await this.callRows(
      `SELECT resource,last_id FROM physical.list_equipment(
         $1::uuid,$2::uuid,$3,$4,$5,$6::uuid,$7::uuid,$8,$9::uuid
       )`,
      [
        tenantId,
        principalId,
        query.get('q'),
        query.get('status'),
        query.get('type'),
        optionalUuid(query.get('siteId'), 'siteId'),
        optionalUuid(query.get('locationId'), 'locationId'),
        limit,
        decodeCursor(query.get('cursor'), 'equipment', tenantId),
      ],
      principalId,
      tenantId,
    );
    return makePage(rows, limit, 'equipment', tenantId);
  }

  async getEquipment(principalId: string, tenantId: string, id: string): Promise<JsonObject> {
    return this.required(
      await this.callOne(
        'SELECT physical.get_equipment($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
        principalId,
        tenantId,
      ),
    );
  }

  async listInstallations(
    principalId: string,
    tenantId: string,
    equipmentId: string,
  ): Promise<JsonObject[]> {
    return this.callJsonRows(
      'SELECT physical.list_equipment_installations($1::uuid,$2::uuid,$3::uuid) AS resource',
      [tenantId, principalId, equipmentId],
      principalId,
      tenantId,
    );
  }

  async createEquipment(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
  ) {
    const input = equipmentInput(body, true);
    const result = this.required(
      await this.callOne(
        `SELECT physical.create_equipment(
           $1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7,$8,$9,$10,$11,$12::uuid,$13::jsonb
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(key),
          requestHash(input),
          input.typeKey,
          input.displayName,
          input.manufacturer,
          input.model,
          input.serialNumber,
          input.assetTag,
          input.parentEquipmentId,
          input.specifications,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed, ...resource } = result;
    return { resource, replayed: replayed === true };
  }

  async updateEquipment(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    body: unknown,
  ): Promise<JsonObject> {
    const patch = objectBody(body, [
      'displayName',
      'manufacturer',
      'model',
      'serialNumber',
      'assetTag',
      'parentEquipmentId',
      'specifications',
    ]);
    if (Object.keys(patch).length === 0) {
      throw new UnprocessableEntityException('Equipment update must contain at least one field');
    }
    const current = this.required(
      await this.callOne(
        'SELECT physical.get_equipment($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
        principalId,
        tenantId,
      ),
    );
    const input = equipmentInput(
      {
        displayName: has(patch, 'displayName') ? patch.displayName : current.displayName,
        manufacturer: has(patch, 'manufacturer') ? patch.manufacturer : current.manufacturer,
        model: has(patch, 'model') ? patch.model : current.model,
        serialNumber: has(patch, 'serialNumber') ? patch.serialNumber : current.serialNumber,
        assetTag: has(patch, 'assetTag') ? patch.assetTag : current.assetTag,
        parentEquipmentId: has(patch, 'parentEquipmentId')
          ? patch.parentEquipmentId
          : current.parentEquipmentId,
        specifications: has(patch, 'specifications')
          ? patch.specifications
          : current.specifications,
      },
      false,
    );
    return this.required(
      await this.callOne(
        `SELECT physical.update_equipment(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7,$8,$9,$10,$11::uuid,$12::jsonb
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          input.displayName,
          input.manufacturer,
          input.model,
          input.serialNumber,
          input.assetTag,
          input.parentEquipmentId,
          input.specifications,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async changeEquipmentLifecycle(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    lifecycle: unknown,
  ) {
    const next = equipmentLifecycle(lifecycle);
    const result = this.required(
      await this.callOne(
        `SELECT physical.change_equipment_lifecycle(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          requestHash({ lifecycle: next }),
          next,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async installEquipment(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    body: unknown,
  ) {
    const input = installationInput(body);
    const result = this.required(
      await this.callOne(
        `SELECT physical.install_equipment(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::uuid,$9::timestamptz,$10
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          requestHash(input),
          input.locationId,
          input.installedAt,
          input.reason,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async removeEquipment(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    body: unknown,
  ) {
    const input = removalInput(body);
    const result = this.required(
      await this.callOne(
        `SELECT physical.remove_equipment(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          requestHash(input),
          input.reason,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async replaceEquipment(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    body: unknown,
  ) {
    const input = replacementEquipmentInput(body);
    const result = this.required(
      await this.callOne(
        `SELECT physical.replace_equipment(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8,$9,$10,$11,$12,$13,
           $14::uuid,$15::jsonb,$16::boolean,$17
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          requestHash(input),
          input.typeKey,
          input.displayName,
          input.manufacturer,
          input.model,
          input.serialNumber,
          input.assetTag,
          input.parentEquipmentId,
          input.specifications,
          input.copyPorts,
          input.reason,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async listPorts(
    principalId: string,
    tenantId: string,
    equipmentId: string,
  ): Promise<JsonObject[]> {
    return this.callJsonRows(
      'SELECT physical.list_ports($1::uuid,$2::uuid,$3::uuid) AS resource',
      [tenantId, principalId, equipmentId],
      principalId,
      tenantId,
    );
  }

  async getPort(principalId: string, tenantId: string, id: string): Promise<JsonObject> {
    return this.required(
      await this.callOne(
        'SELECT physical.get_port($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
        principalId,
        tenantId,
      ),
    );
  }

  async createPort(
    principalId: string,
    tenantId: string,
    requestId: string,
    equipmentId: string,
    key: string,
    body: unknown,
  ) {
    const input = portInput(body);
    const result = this.required(
      await this.callOne(
        `SELECT physical.create_port(
           $1::uuid,$2::uuid,$3,$4::uuid,$5,$6::bytea,$7,$8,$9,$10,$11,$12,$13::integer,$14::integer,$15
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          equipmentId,
          validateIdempotencyKey(key),
          requestHash(input),
          input.portKey,
          input.label,
          input.portType,
          input.connector,
          input.direction,
          input.fiberMode,
          input.wavelengthNm,
          input.reachM,
          input.opticalProvenance,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed, ...resource } = result;
    return { resource, replayed: replayed === true };
  }

  async updatePort(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    body: unknown,
  ): Promise<JsonObject> {
    const patch = objectBody(body, [
      'portKey',
      'label',
      'portType',
      'connector',
      'direction',
      'fiberMode',
      'wavelengthNm',
      'reachM',
      'opticalProvenance',
    ]);
    if (Object.keys(patch).length === 0) {
      throw new UnprocessableEntityException('Port update must contain at least one field');
    }
    const current = this.required(
      await this.callOne(
        'SELECT physical.get_port($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, id],
        principalId,
        tenantId,
      ),
    );
    const input = portInput({
      portKey: has(patch, 'portKey') ? patch.portKey : current.portKey,
      label: has(patch, 'label') ? patch.label : current.label,
      portType: has(patch, 'portType') ? patch.portType : current.portType,
      connector: has(patch, 'connector') ? patch.connector : current.connector,
      direction: has(patch, 'direction') ? patch.direction : current.direction,
      fiberMode: has(patch, 'fiberMode') ? patch.fiberMode : current.fiberMode,
      wavelengthNm: has(patch, 'wavelengthNm') ? patch.wavelengthNm : current.wavelengthNm,
      reachM: has(patch, 'reachM') ? patch.reachM : current.reachM,
      opticalProvenance: has(patch, 'opticalProvenance')
        ? patch.opticalProvenance
        : current.opticalProvenance,
    });
    return this.required(
      await this.callOne(
        `SELECT physical.update_port(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7,$8,$9,$10,$11,$12::integer,$13::integer,$14
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          input.portKey,
          input.label,
          input.portType,
          input.connector,
          input.direction,
          input.fiberMode,
          input.wavelengthNm,
          input.reachM,
          input.opticalProvenance,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async changePortLifecycle(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    lifecycle: unknown,
  ) {
    const next = portLifecycle(lifecycle);
    const result = this.required(
      await this.callOne(
        `SELECT physical.change_port_lifecycle(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          requestHash({ lifecycle: next }),
          next,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  async replacePort(
    principalId: string,
    tenantId: string,
    requestId: string,
    id: string,
    version: number,
    key: string,
    body: unknown,
  ) {
    const input = replacementPortInput(body);
    const result = this.required(
      await this.callOne(
        `SELECT physical.replace_port(
           $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::uuid,
           $9,$10,$11,$12,$13,$14,$15::integer,$16::integer,$17,$18
         ) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          id,
          expectedVersion(version),
          validateIdempotencyKey(key),
          requestHash(input),
          input.equipmentId,
          input.portKey,
          input.label,
          input.portType,
          input.connector,
          input.direction,
          input.fiberMode,
          input.wavelengthNm,
          input.reachM,
          input.opticalProvenance,
          input.reason,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource;
  }

  private async callOne(
    sql: string,
    params: unknown[],
    principalId: string,
    tenantId: string,
  ): Promise<JsonObject | null> {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, 'physical', async () => {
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
    sql: string,
    params: unknown[],
    principalId: string,
    tenantId: string,
  ): Promise<CursorRow[]> {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, 'physical', async () => {
        try {
          const result = await client.query<CursorRow>(sql, params);
          return result.rows;
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    });
  }

  private async callJsonRows(
    sql: string,
    params: unknown[],
    principalId: string,
    tenantId: string,
  ): Promise<JsonObject[]> {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, 'physical', async () => {
        try {
          const result = await client.query<EquipmentTypeRow>(sql, params);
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

function equipmentInput(value: unknown, includeType: boolean) {
  const fields = [
    ...(includeType ? ['typeKey'] : []),
    'displayName',
    'manufacturer',
    'model',
    'serialNumber',
    'assetTag',
    'parentEquipmentId',
    'specifications',
  ];
  const body = objectBody(value, fields);
  const typeKey = includeType ? text(body.typeKey, 'typeKey', 64).toUpperCase() : undefined;
  if (typeKey && !/^[A-Z][A-Z0-9_]{0,63}$/.test(typeKey)) {
    throw new UnprocessableEntityException('Equipment type key is invalid');
  }
  return {
    typeKey,
    displayName: optionalText(body.displayName, 'displayName', 200),
    manufacturer: optionalText(body.manufacturer, 'manufacturer', 120),
    model: optionalText(body.model, 'model', 120),
    serialNumber: optionalText(body.serialNumber, 'serialNumber', 200),
    assetTag: optionalText(body.assetTag, 'assetTag', 120),
    parentEquipmentId: optionalUuid(body.parentEquipmentId, 'parentEquipmentId'),
    specifications: specificationsInput(body.specifications),
  };
}

function replacementEquipmentInput(value: unknown) {
  const body = objectBody(value, [
    'typeKey',
    'displayName',
    'manufacturer',
    'model',
    'serialNumber',
    'assetTag',
    'parentEquipmentId',
    'specifications',
    'copyPorts',
    'reason',
  ]);
  const input = equipmentInput(
    Object.fromEntries(
      Object.entries(body).filter(([key]) => key !== 'copyPorts' && key !== 'reason'),
    ),
    true,
  );
  if (body.copyPorts !== undefined && typeof body.copyPorts !== 'boolean') {
    throw new UnprocessableEntityException('copyPorts must be boolean');
  }
  return {
    ...input,
    copyPorts: body.copyPorts === true,
    reason: optionalText(body.reason, 'reason', 1000),
  };
}

function portInput(value: unknown) {
  const body = objectBody(value, [
    'portKey',
    'label',
    'portType',
    'connector',
    'direction',
    'fiberMode',
    'wavelengthNm',
    'reachM',
    'opticalProvenance',
  ]);
  const portKey = text(body.portKey, 'portKey', 120);
  if (
    typeof body.portType !== 'string' ||
    !['OPTICAL', 'ELECTRICAL', 'OTHER'].includes(body.portType)
  ) {
    throw new UnprocessableEntityException('Port type is invalid');
  }
  const direction = body.direction === undefined ? 'UNKNOWN' : body.direction;
  if (
    typeof direction !== 'string' ||
    !['IN', 'OUT', 'BIDIRECTIONAL', 'UNKNOWN'].includes(direction)
  ) {
    throw new UnprocessableEntityException('Port direction is invalid');
  }
  const fiberMode = body.fiberMode === undefined ? 'UNKNOWN' : body.fiberMode;
  if (
    typeof fiberMode !== 'string' ||
    !['SINGLE_MODE', 'MULTI_MODE', 'UNKNOWN'].includes(fiberMode)
  ) {
    throw new UnprocessableEntityException('Fiber mode is invalid');
  }
  return {
    portKey,
    label: optionalText(body.label, 'label', 200),
    portType: body.portType,
    connector: body.connector === undefined ? 'UNKNOWN' : text(body.connector, 'connector', 80),
    direction,
    fiberMode,
    wavelengthNm: optionalPositiveInteger(body.wavelengthNm, 'wavelengthNm'),
    reachM: optionalPositiveInteger(body.reachM, 'reachM'),
    opticalProvenance: optionalText(body.opticalProvenance, 'opticalProvenance', 500),
  };
}

function replacementPortInput(value: unknown) {
  const body = objectBody(value, [
    'equipmentId',
    'portKey',
    'label',
    'portType',
    'connector',
    'direction',
    'fiberMode',
    'wavelengthNm',
    'reachM',
    'opticalProvenance',
    'reason',
  ]);
  const portBody = Object.fromEntries(
    Object.entries(body).filter(([key]) => key !== 'equipmentId' && key !== 'reason'),
  );
  return {
    equipmentId: optionalUuid(body.equipmentId, 'equipmentId'),
    ...portInput(portBody),
    reason: optionalText(body.reason, 'reason', 1000),
  };
}

function installationInput(value: unknown) {
  const body = objectBody(value, ['locationId', 'installedAt', 'reason']);
  const locationId = requiredUuid(body.locationId, 'locationId');
  let installedAt: string | null = null;
  if (body.installedAt !== undefined && body.installedAt !== null) {
    if (typeof body.installedAt !== 'string' || !Number.isFinite(Date.parse(body.installedAt))) {
      throw new UnprocessableEntityException('installedAt must be an ISO timestamp');
    }
    installedAt = new Date(body.installedAt).toISOString();
  }
  return { locationId, installedAt, reason: optionalText(body.reason, 'reason', 1000) };
}

function removalInput(value: unknown) {
  const body = objectBody(value, ['reason']);
  return { reason: optionalText(body.reason, 'reason', 1000) };
}

function specificationsInput(value: unknown): JsonObject {
  if (value === undefined || value === null) return {};
  if (
    !isObject(value) ||
    Object.keys(value).some(
      (key) =>
        !['dimensionsMm', 'weightKg', 'powerInput', 'rackUnits', 'notes', 'attributes'].includes(
          key,
        ),
    )
  ) {
    throw new UnprocessableEntityException('Equipment specifications contain unsupported fields');
  }
  if (Buffer.byteLength(JSON.stringify(value), 'utf8') > 32768) {
    throw new UnprocessableEntityException('Equipment specifications exceed 32 KiB');
  }
  if (value.attributes !== undefined && value.attributes !== null) {
    if (
      !isObject(value.attributes) ||
      Object.values(value.attributes).some(
        (item) => !['string', 'number', 'boolean'].includes(typeof item),
      )
    ) {
      throw new UnprocessableEntityException('Specification attributes must be scalar values');
    }
  }
  return value;
}

function equipmentLifecycle(value: unknown): string {
  const allowed = ['PROPOSED', 'INSTALLED', 'STORED', 'RESTRICTED', 'RETIRED', 'REPLACED'];
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new UnprocessableEntityException('Equipment lifecycle is invalid');
  }
  return value;
}

function portLifecycle(value: unknown): string {
  const allowed = ['PROPOSED', 'ACTIVE', 'RESTRICTED', 'RETIRED', 'REPLACED'];
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new UnprocessableEntityException('Port lifecycle is invalid');
  }
  return value;
}

function optionalPositiveInteger(value: unknown, field: string): number | null {
  if (value === undefined || value === null || value === '') return null;
  const parsed = typeof value === 'number' ? value : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new UnprocessableEntityException(`${field} must be a positive integer`);
  }
  return parsed;
}

function optionalText(value: unknown, field: string, max: number): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw new UnprocessableEntityException(`${field} is invalid`);
  const normalized = value.trim().normalize('NFC');
  if (normalized.length > max) throw new UnprocessableEntityException(`${field} is too long`);
  return normalized || null;
}

function text(value: unknown, field: string, max: number): string {
  if (typeof value !== 'string') throw new UnprocessableEntityException(`${field} is required`);
  const normalized = value.trim().normalize('NFC');
  if (!normalized || normalized.length > max)
    throw new UnprocessableEntityException(`${field} is invalid`);
  return normalized;
}

function optionalUuid(value: unknown, field: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !uuidPattern.test(value)) {
    throw new UnprocessableEntityException(`${field} is invalid`);
  }
  return value;
}

function requiredUuid(value: unknown, field: string): string {
  const id = optionalUuid(value, field);
  if (!id) throw new UnprocessableEntityException(`${field} is required`);
  return id;
}

function objectBody(value: unknown, allowed: string[]): JsonObject {
  if (!isObject(value) || Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new UnprocessableEntityException('Request contains unsupported fields');
  }
  return value;
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function has(value: JsonObject, key: string): boolean {
  return Object.hasOwn(value, key);
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function requestHash(value: unknown): Buffer {
  const canonical = canonicalize(value);
  if (!canonical) throw new BadRequestException('Request body is invalid');
  return createHash('sha256').update(canonical).digest();
}
