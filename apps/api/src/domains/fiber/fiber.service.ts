import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type {
  FiberCable,
  FiberCableType,
  FiberStrand,
  FiberTube,
  GeoJsonGeometry,
  Page,
} from '@fibermap/contracts';
import {
  BadRequestException,
  HttpException,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import canonicalize from 'canonicalize';
import { loadConfig } from '../../config.js';
// biome-ignore lint/style/useImportType: DatabaseService is a Nest constructor injection token.
import {
  DatabaseService,
  type TransactionIsolation,
} from '../../infrastructure/database.service.js';
import {
  decodeCursor,
  encodeCursor,
  expectedVersion,
  type JsonObject,
  mapDatabaseError,
  validateIdempotencyKey,
} from '../inventory/inventory.service.js';

interface PageRow {
  resource: JsonObject;
  last_id: string;
}

export type LifecycleImpactOperation = 'REPLACE_STRAND' | 'REPLACE_CABLE' | 'RETIRE_CABLE';

interface LifecycleImpactExecutionResult extends JsonObject {
  status?: string;
  errorCode?: string;
}

interface CableInput {
  cableCode: string;
  name: string;
  cableType: FiberCableType;
  route: GeoJsonGeometry | null;
  placeId: string | null;
  supportAssetId: string | null;
  specifications: JsonObject;
  provenance: JsonObject;
}

@Injectable()
export class FiberService {
  constructor(private readonly database: DatabaseService) {}

  async listCables(
    principalId: string,
    tenantId: string,
    query: URLSearchParams,
  ): Promise<Page<FiberCable>> {
    const limit = pageLimit(query.get('limit'));
    const filters = {
      q: optionalQuery(query.get('q')),
      status: optionalEnum(query.get('status'), ['ACTIVE', 'RESTRICTED', 'RETIRED'], 'status'),
      cableType: optionalEnum(
        query.get('type') ?? query.get('cableType'),
        ['OUTSIDE_PLANT', 'INSIDE_PLANT', 'DROP', 'FEEDER', 'DISTRIBUTION', 'PATCH_CORD', 'OTHER'],
        'cableType',
      ),
      placeId: optionalUuid(query.get('placeId'), 'placeId'),
      supportAssetId: optionalUuid(query.get('supportAssetId'), 'supportAssetId'),
      bbox: parseBbox(query.get('bbox')),
    };
    const scope = `fiber-cables-${filterDigest(filters)}`;
    const rows = await this.callRows(
      `SELECT resource,last_id FROM fiber.list_cables(
        $1::uuid,$2::uuid,$3,$4,$5,$6::uuid,$7::uuid,$8::float8,$9::float8,
        $10::float8,$11::float8,$12::integer,$13::uuid)`,
      [
        tenantId,
        principalId,
        filters.q,
        filters.status,
        filters.cableType,
        filters.placeId,
        filters.supportAssetId,
        filters.bbox?.[0] ?? null,
        filters.bbox?.[1] ?? null,
        filters.bbox?.[2] ?? null,
        filters.bbox?.[3] ?? null,
        limit,
        decodeCursor(query.get('cursor'), scope, tenantId),
      ],
      principalId,
      tenantId,
    );
    return page<FiberCable>(rows, limit, scope, tenantId);
  }

  async getCable(principalId: string, tenantId: string, cableId: string): Promise<FiberCable> {
    return this.required(
      await this.callOne(
        'SELECT fiber.get_cable($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, cableId],
        principalId,
        tenantId,
      ),
    ) as unknown as FiberCable;
  }

  async createCable(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
  ): Promise<{ resource: FiberCable; replayed: boolean }> {
    const input = cableInput(body);
    const result = this.required(
      await this.callOne(
        `SELECT fiber.create_cable($1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7,$8,$9::jsonb,
          $10::uuid,$11::uuid,$12::jsonb,$13::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(key),
          hash(input),
          input.cableCode,
          input.name,
          input.cableType,
          input.route,
          input.placeId,
          input.supportAssetId,
          input.specifications,
          input.provenance,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed, ...resource } = result;
    return { resource: resource as unknown as FiberCable, replayed: replayed === true };
  }

  async updateCable(
    principalId: string,
    tenantId: string,
    requestId: string,
    cableId: string,
    version: number,
    body: unknown,
  ): Promise<FiberCable> {
    const patch = objectBody(body, [
      'cableCode',
      'name',
      'cableType',
      'route',
      'placeId',
      'supportAssetId',
      'specifications',
      'provenance',
    ]);
    if (Object.keys(patch).length === 0) {
      throw new UnprocessableEntityException('Cable update must contain at least one field');
    }
    const current = await this.getCable(principalId, tenantId, cableId);
    const input = cableInput({
      cableCode: has(patch, 'cableCode') ? patch.cableCode : current.cableCode,
      name: has(patch, 'name') ? patch.name : current.name,
      cableType: has(patch, 'cableType') ? patch.cableType : current.cableType,
      route: has(patch, 'route') ? patch.route : current.route,
      placeId: has(patch, 'placeId') ? patch.placeId : current.placeId,
      supportAssetId: has(patch, 'supportAssetId') ? patch.supportAssetId : current.supportAssetId,
      specifications: has(patch, 'specifications') ? patch.specifications : current.specifications,
      provenance: has(patch, 'provenance') ? patch.provenance : current.provenance,
    });
    return this.required(
      await this.callOne(
        `SELECT fiber.update_cable($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7,$8,
          $9::jsonb,$10::uuid,$11::uuid,$12::jsonb,$13::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          cableId,
          expectedVersion(version),
          input.cableCode,
          input.name,
          input.cableType,
          input.route,
          input.placeId,
          input.supportAssetId,
          input.specifications,
          input.provenance,
        ],
        principalId,
        tenantId,
      ),
    ) as unknown as FiberCable;
  }

  async retireCable(
    principalId: string,
    tenantId: string,
    requestId: string,
    cableId: string,
    version: number,
    key: string,
    body: unknown,
    impactToken: string,
  ): Promise<FiberCable> {
    const input = objectBody(body, ['reason']);
    const reason = text(input.reason, 'reason', 1000);
    const result = this.required(
      await this.callOne(
        `SELECT fiber.retire_cable($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8,$9) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          cableId,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ reason, impactToken }),
          reason,
          impactToken,
        ],
        principalId,
        tenantId,
      ),
    );
    const { replayed: _replayed, ...resource } = result;
    return resource as unknown as FiberCable;
  }

  async replaceCable(
    principalId: string,
    tenantId: string,
    requestId: string,
    cableId: string,
    version: number,
    key: string,
    body: unknown,
    impactToken: string,
  ): Promise<JsonObject> {
    const input = objectBody(body, ['successor', 'reason']);
    const successor = cableInput(input.successor);
    const inventory =
      input.successor && typeof input.successor === 'object' && !Array.isArray(input.successor)
        ? (input.successor as Record<string, unknown>).inventory
        : undefined;
    const successorWire = {
      ...successor,
      ...(inventory === undefined ? {} : { inventory: inventoryInput(inventory) }),
    };
    const reason = text(input.reason, 'reason', 1000);
    return this.required(
      await this.callOne(
        `SELECT fiber.replace_cable($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::jsonb,$9,$10) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          cableId,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ successor: successorWire, reason, impactToken }),
          successorWire,
          reason,
          impactToken,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async createInventory(
    principalId: string,
    tenantId: string,
    requestId: string,
    cableId: string,
    version: number,
    key: string,
    body: unknown,
  ): Promise<JsonObject> {
    const input = objectBody(body, ['expectedCableVersion', 'tubes']);
    const bodyVersion = positiveInteger(input.expectedCableVersion, 'expectedCableVersion');
    if (bodyVersion !== version)
      throw new BadRequestException('Cable version does not match If-Match');
    const tubes = inventoryInput(input.tubes);
    return this.required(
      await this.callOne(
        `SELECT fiber.create_cable_inventory($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          cableId,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash({ expectedCableVersion: bodyVersion, tubes }),
          JSON.stringify(tubes),
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async listTubes(
    principalId: string,
    tenantId: string,
    cableId: string,
    query: URLSearchParams,
  ): Promise<Page<FiberTube>> {
    const limit = pageLimit(query.get('limit'));
    const scope = `fiber-tubes-${cableId}`;
    const rows = await this.callRows(
      'SELECT resource,last_id FROM fiber.list_tubes($1::uuid,$2::uuid,$3::uuid,$4::integer,$5::uuid)',
      [tenantId, principalId, cableId, limit, decodeCursor(query.get('cursor'), scope, tenantId)],
      principalId,
      tenantId,
    );
    return page<FiberTube>(rows, limit, scope, tenantId);
  }

  async listStrands(
    principalId: string,
    tenantId: string,
    cableId: string,
    query: URLSearchParams,
  ): Promise<Page<FiberStrand>> {
    const limit = pageLimit(query.get('limit'));
    const tubeId = optionalUuid(query.get('tubeId'), 'tubeId');
    const scope = `fiber-strands-${cableId}-${tubeId ?? 'all'}`;
    const rows = await this.callRows(
      `SELECT resource,last_id FROM fiber.list_strands(
        $1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::integer,$6::uuid)`,
      [
        tenantId,
        principalId,
        cableId,
        tubeId,
        limit,
        decodeCursor(query.get('cursor'), scope, tenantId),
      ],
      principalId,
      tenantId,
    );
    return page<FiberStrand>(rows, limit, scope, tenantId);
  }

  async getStrand(principalId: string, tenantId: string, strandId: string): Promise<FiberStrand> {
    return this.required(
      await this.callOne(
        'SELECT fiber.get_strand($1::uuid,$2::uuid,$3::uuid) AS resource',
        [tenantId, principalId, strandId],
        principalId,
        tenantId,
      ),
    ) as unknown as FiberStrand;
  }

  async replaceStrand(
    principalId: string,
    tenantId: string,
    requestId: string,
    strandId: string,
    version: number,
    key: string,
    body: unknown,
    impactToken: string,
  ): Promise<JsonObject> {
    const input = objectBody(body, [
      'tubeId',
      'strandNumber',
      'color',
      'fiberType',
      'provenance',
      'reason',
    ]);
    const strandNumber = code(input.strandNumber, 'strandNumber');
    const fiberTypes = ['SINGLE_MODE', 'MULTI_MODE', 'UNKNOWN'];
    const fiberType = input.fiberType ?? 'UNKNOWN';
    if (typeof fiberType !== 'string' || !fiberTypes.includes(fiberType)) {
      throw new BadRequestException('fiberType is invalid');
    }
    const color = optionalText(input.color, 'color', 32);
    const provenance = jsonObject(input.provenance, 'provenance', 8192);
    const reason = text(input.reason, 'reason', 1000);
    const command = {
      tubeId: uuid(input.tubeId, 'tubeId'),
      strandNumber,
      color,
      fiberType,
      provenance,
      reason,
      impactToken,
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.replace_strand($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,
          $8::uuid,$9,$10,$11,$12::jsonb,$13,$14) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          strandId,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash(command),
          command.tubeId,
          command.strandNumber,
          command.color,
          command.fiberType,
          command.provenance,
          command.reason,
          impactToken,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async startLifecycleImpactPreview(
    principalId: string,
    tenantId: string,
    requestId: string,
    targetId: string,
    targetVersion: number,
    operation: LifecycleImpactOperation,
    idempotencyKey: string,
  ): Promise<JsonObject> {
    const requestHash = hash({ operation, targetId, targetVersion });
    return this.required(
      await this.callOne(
        `SELECT fiber.start_lifecycle_impact_preview(
          $1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7::uuid,$8::bigint) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(idempotencyKey),
          requestHash,
          operation,
          targetId,
          expectedVersion(targetVersion),
        ],
        principalId,
        tenantId,
        'REPEATABLE READ',
      ),
    );
  }

  async getLifecycleImpactPage(
    principalId: string,
    tenantId: string,
    previewId: string,
    cursor: string | null,
  ): Promise<JsonObject> {
    return this.required(
      await this.callOne(
        `SELECT fiber.get_lifecycle_impact_page($1::uuid,$2::uuid,$3::uuid,$4) AS resource`,
        [tenantId, principalId, uuid(previewId, 'previewId'), cursor],
        principalId,
        tenantId,
      ),
    );
  }

  async acknowledgeLifecycleImpactPage(
    principalId: string,
    tenantId: string,
    requestId: string,
    previewId: string,
    pageNumber: number,
    pageDigest: string,
    pageReceipt: string,
    idempotencyKey: string,
  ): Promise<JsonObject> {
    const command = { previewId, pageNumber, pageDigest, pageReceipt };
    return this.required(
      await this.callOne(
        `SELECT fiber.acknowledge_lifecycle_impact_page(
          $1::uuid,$2::uuid,$3,$4::uuid,$5::integer,$6,$7,$8,$9::bytea) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          uuid(previewId, 'previewId'),
          positiveInteger(pageNumber, 'pageNumber'),
          text(pageDigest, 'pageDigest', 64),
          text(pageReceipt, 'pageReceipt', 256),
          validateIdempotencyKey(idempotencyKey),
          hash(command),
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async confirmLifecycleImpactPreview(
    principalId: string,
    tenantId: string,
    requestId: string,
    previewId: string,
    idempotencyKey: string,
  ): Promise<JsonObject> {
    const command = { previewId, acknowledgeCompleteImpact: true };
    const result = this.required(
      await this.callOne(
        `SELECT fiber.confirm_lifecycle_impact_preview(
          $1::uuid,$2::uuid,$3,$4::uuid,$5,$6::bytea) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          uuid(previewId, 'previewId'),
          validateIdempotencyKey(idempotencyKey),
          hash(command),
        ],
        principalId,
        tenantId,
      ),
    ) as LifecycleImpactExecutionResult;
    if (result.status === 'STALE' || result.errorCode === 'SERVICE_IMPACT_CHANGED') {
      throw new HttpException('Lifecycle impact changed; start a new preview.', 412);
    }
    return result;
  }

  async createConnection(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
    topologyToken: string | undefined,
  ): Promise<JsonObject> {
    const input = objectBody(body, [
      'claimKind',
      'endpointA',
      'endpointB',
      'metadata',
      'traceAnchorEndpointIds',
    ]);
    const claimKinds = ['TERMINATION', 'PATCH', 'SPLICE'];
    if (typeof input.claimKind !== 'string' || !claimKinds.includes(input.claimKind)) {
      throw new BadRequestException('claimKind is invalid');
    }
    const endpoint = (value: unknown, field: string) => {
      const item = objectBody(value, ['kind', 'id', 'version']);
      if (item.kind !== 'STRAND_END' && item.kind !== 'D04_PORT') {
        throw new BadRequestException(`${field}.kind is invalid`);
      }
      const kind = item.kind;
      const version =
        item.version === undefined
          ? kind === 'D04_PORT'
            ? positiveInteger(item.version, `${field}.version`)
            : null
          : positiveInteger(item.version, `${field}.version`);
      return { kind, id: uuid(item.id, `${field}.id`), version };
    };
    const traceAnchorEndpointIds =
      input.traceAnchorEndpointIds === undefined
        ? []
        : uuidList(input.traceAnchorEndpointIds, 'traceAnchorEndpointIds', 1, 16);
    const observation = topologyToken ? decodeTopologyToken(topologyToken, tenantId) : null;
    if ((observation === null) !== (traceAnchorEndpointIds.length === 0)) {
      throw new BadRequestException(
        'If-Topology-Match and traceAnchorEndpointIds must be supplied together',
      );
    }
    const command = {
      claimKind: input.claimKind,
      endpointA: endpoint(input.endpointA, 'endpointA'),
      endpointB: endpoint(input.endpointB, 'endpointB'),
      metadata: jsonObject(input.metadata, 'metadata', 8192),
      traceObservation: observation
        ? { traceId: observation.traceId, digest: observation.digest, traceAnchorEndpointIds }
        : null,
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.create_connection($1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7,$8::uuid,
          $9::bigint,$10,$11::uuid,$12::bigint,$13::jsonb,$14::uuid,$15,$16::uuid[]) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(key),
          hash(command),
          command.claimKind,
          command.endpointA.kind,
          command.endpointA.id,
          command.endpointA.version,
          command.endpointB.kind,
          command.endpointB.id,
          command.endpointB.version,
          command.metadata,
          observation?.traceId ?? null,
          observation?.digest ?? null,
          traceAnchorEndpointIds,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async closeConnection(
    principalId: string,
    tenantId: string,
    requestId: string,
    claimId: string,
    version: number,
    key: string,
  ): Promise<JsonObject> {
    const idempotencyKey = validateIdempotencyKey(key);
    const command = { claimId, version };
    return this.required(
      await this.callOne(
        `SELECT fiber.close_connection($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          claimId,
          expectedVersion(version),
          idempotencyKey,
          hash(command),
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async createSplitterMap(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
  ): Promise<JsonObject> {
    const input = objectBody(body, [
      'code',
      'splitterEquipmentId',
      'splitterEquipmentVersion',
      'inputPort',
      'outputs',
      'declaredRatio',
      'declaredCapacity',
    ]);
    const port = (value: unknown, field: string) => {
      const item = objectBody(value, ['portId', 'portVersion', 'position']);
      return {
        portId: uuid(item.portId, `${field}.portId`),
        portVersion: positiveInteger(item.portVersion, `${field}.portVersion`),
        ...(field === 'outputs'
          ? { position: positiveInteger(item.position, `${field}.position`) }
          : {}),
      };
    };
    if (!Array.isArray(input.outputs) || input.outputs.length < 1 || input.outputs.length > 128) {
      throw new BadRequestException('outputs must contain between 1 and 128 splitter ports');
    }
    const outputs = input.outputs.map((value) => port(value, 'outputs'));
    const declaredCapacity =
      input.declaredCapacity === undefined || input.declaredCapacity === null
        ? null
        : positiveInteger(input.declaredCapacity, 'declaredCapacity');
    if (declaredCapacity !== null && declaredCapacity < outputs.length) {
      throw new BadRequestException('declaredCapacity cannot be less than the output count');
    }
    const declaredRatio = optionalText(input.declaredRatio, 'declaredRatio', 32);
    const command = {
      code: code(input.code, 'code'),
      equipmentId: uuid(input.splitterEquipmentId, 'splitterEquipmentId'),
      equipmentVersion: positiveInteger(input.splitterEquipmentVersion, 'splitterEquipmentVersion'),
      inputPort: port(input.inputPort, 'inputPort'),
      outputs,
      declaredRatio,
      declaredCapacity,
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.create_splitter_map($1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7::uuid,
          $8::bigint,$9::uuid,$10::bigint,$11::jsonb,$12,$13::integer) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(key),
          hash(command),
          command.code,
          command.equipmentId,
          command.equipmentVersion,
          command.inputPort.portId,
          command.inputPort.portVersion,
          JSON.stringify(command.outputs),
          command.declaredRatio,
          command.declaredCapacity,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async replaceSplitterMapVersion(
    principalId: string,
    tenantId: string,
    requestId: string,
    groupId: string,
    groupVersion: number,
    key: string,
    body: unknown,
  ): Promise<JsonObject> {
    const input = objectBody(body, ['inputPort', 'outputs', 'declaredRatio', 'declaredCapacity']);
    const port = (value: unknown, field: string) => {
      const item = objectBody(value, ['portId', 'portVersion', 'position']);
      return {
        portId: uuid(item.portId, `${field}.portId`),
        portVersion: positiveInteger(item.portVersion, `${field}.portVersion`),
        ...(field === 'outputs'
          ? { position: positiveInteger(item.position, `${field}.position`) }
          : {}),
      };
    };
    if (!Array.isArray(input.outputs) || input.outputs.length < 1 || input.outputs.length > 128) {
      throw new BadRequestException('outputs must contain between 1 and 128 splitter ports');
    }
    const outputs = input.outputs.map((value) => port(value, 'outputs'));
    const declaredCapacity =
      input.declaredCapacity === undefined || input.declaredCapacity === null
        ? null
        : positiveInteger(input.declaredCapacity, 'declaredCapacity');
    if (declaredCapacity !== null && declaredCapacity < outputs.length) {
      throw new BadRequestException('declaredCapacity cannot be less than the output count');
    }
    const command = {
      groupId,
      groupVersion: expectedVersion(groupVersion),
      inputPort: port(input.inputPort, 'inputPort'),
      outputs,
      declaredRatio: optionalText(input.declaredRatio, 'declaredRatio', 32),
      declaredCapacity,
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.replace_splitter_map_version($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,
          $6,$7::bytea,$8::uuid,$9::bigint,$10::jsonb,$11,$12::integer) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          groupId,
          command.groupVersion,
          validateIdempotencyKey(key),
          hash(command),
          command.inputPort.portId,
          command.inputPort.portVersion,
          JSON.stringify(command.outputs),
          command.declaredRatio,
          command.declaredCapacity,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async createSpliceAssembly(
    principalId: string,
    tenantId: string,
    requestId: string,
    key: string,
    body: unknown,
  ): Promise<JsonObject> {
    const input = objectBody(body, [
      'assemblyCode',
      'closureEquipmentId',
      'closureEquipmentVersion',
    ]);
    const closureEquipmentId = optionalUuid(input.closureEquipmentId, 'closureEquipmentId');
    const closureEquipmentVersion =
      closureEquipmentId === null
        ? null
        : positiveInteger(input.closureEquipmentVersion, 'closureEquipmentVersion');
    if (closureEquipmentId === null && input.closureEquipmentVersion !== undefined) {
      throw new BadRequestException('closureEquipmentVersion requires closureEquipmentId');
    }
    const command = {
      assemblyCode: code(input.assemblyCode, 'assemblyCode'),
      closureEquipmentId,
      closureEquipmentVersion,
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.create_splice_assembly($1::uuid,$2::uuid,$3,$4,$5::bytea,$6,$7::uuid,$8::bigint) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          validateIdempotencyKey(key),
          hash(command),
          command.assemblyCode,
          command.closureEquipmentId,
          command.closureEquipmentVersion,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async retirePortWithConnectivity(
    principalId: string,
    tenantId: string,
    requestId: string,
    portId: string,
    version: number,
    key: string,
  ): Promise<JsonObject> {
    const command = { portId, version };
    return this.required(
      await this.callOne(
        `SELECT fiber.retire_port_with_connectivity($1::uuid,$2::uuid,$3,$4::uuid,
          $5::bigint,$6,$7::bytea) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          portId,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash(command),
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async replacePortWithConnectivity(
    principalId: string,
    tenantId: string,
    requestId: string,
    portId: string,
    version: number,
    key: string,
    body: unknown,
  ): Promise<JsonObject> {
    const input = objectBody(body, [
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
    if (
      typeof input.portType !== 'string' ||
      !['OPTICAL', 'ELECTRICAL', 'OTHER'].includes(input.portType)
    ) {
      throw new BadRequestException('portType is invalid');
    }
    if (
      typeof input.direction !== 'string' ||
      !['IN', 'OUT', 'BIDIRECTIONAL', 'UNKNOWN'].includes(input.direction)
    ) {
      throw new BadRequestException('direction is invalid');
    }
    if (
      typeof input.fiberMode !== 'string' ||
      !['SINGLE_MODE', 'MULTI_MODE', 'UNKNOWN'].includes(input.fiberMode)
    ) {
      throw new BadRequestException('fiberMode is invalid');
    }
    const command = {
      portId,
      version: expectedVersion(version),
      portKey: code(input.portKey, 'portKey'),
      label: text(input.label, 'label', 200),
      portType: input.portType,
      connector: optionalText(input.connector, 'connector', 80),
      direction: input.direction,
      fiberMode: input.fiberMode,
      wavelengthNm:
        input.wavelengthNm == null ? null : positiveInteger(input.wavelengthNm, 'wavelengthNm'),
      reachM: input.reachM == null ? null : positiveInteger(input.reachM, 'reachM'),
      opticalProvenance: optionalText(input.opticalProvenance, 'opticalProvenance', 500),
      reason: text(input.reason, 'reason', 1000),
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.replace_port_with_connectivity($1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,
          $6,$7::bytea,$8,$9,$10,$11,$12,$13,$14::integer,$15::integer,$16,$17) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          portId,
          command.version,
          validateIdempotencyKey(key),
          hash(command),
          command.portKey,
          command.label,
          command.portType,
          command.connector,
          command.direction,
          command.fiberMode,
          command.wavelengthNm,
          command.reachM,
          command.opticalProvenance,
          command.reason,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async retireSplitterEquipmentWithConnectivity(
    principalId: string,
    tenantId: string,
    requestId: string,
    equipmentId: string,
    version: number,
    key: string,
  ): Promise<JsonObject> {
    const command = { equipmentId, version, operation: 'RETIRE' };
    return this.required(
      await this.callOne(
        `SELECT fiber.retire_splitter_equipment_with_connectivity($1::uuid,$2::uuid,$3,$4::uuid,
          $5::bigint,$6,$7::bytea) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          equipmentId,
          expectedVersion(version),
          validateIdempotencyKey(key),
          hash(command),
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async replaceSplitterEquipmentWithConnectivity(
    principalId: string,
    tenantId: string,
    requestId: string,
    equipmentId: string,
    version: number,
    key: string,
    value: unknown,
  ): Promise<JsonObject> {
    const body = objectBody(value, ['successor', 'reason']);
    const successor = objectBody(body.successor, [
      'typeKey',
      'displayName',
      'manufacturer',
      'model',
      'serialNumber',
      'assetTag',
      'parentEquipmentId',
      'specifications',
      'copyPorts',
    ]);
    const typeKey = text(successor.typeKey, 'typeKey', 64).toUpperCase();
    if (typeKey !== 'SPLITTER')
      throw new BadRequestException('replacement typeKey must be SPLITTER');
    if (successor.copyPorts !== undefined && typeof successor.copyPorts !== 'boolean') {
      throw new BadRequestException('copyPorts must be boolean');
    }
    const command = {
      equipmentId,
      version: expectedVersion(version),
      successor: {
        typeKey,
        displayName: text(successor.displayName, 'displayName', 200),
        manufacturer: optionalText(successor.manufacturer, 'manufacturer', 120),
        model: optionalText(successor.model, 'model', 120),
        serialNumber: optionalText(successor.serialNumber, 'serialNumber', 200),
        assetTag: optionalText(successor.assetTag, 'assetTag', 120),
        parentEquipmentId: optionalUuid(successor.parentEquipmentId, 'parentEquipmentId'),
        specifications: jsonObject(successor.specifications, 'specifications', 8192),
        copyPorts: successor.copyPorts === true,
      },
      reason: text(body.reason, 'reason', 1000),
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.replace_splitter_equipment_with_connectivity(
          $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8,$9,$10,$11,$12,$13,
          $14::uuid,$15::jsonb,$16::boolean,$17) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          equipmentId,
          command.version,
          validateIdempotencyKey(key),
          hash(command),
          command.successor.typeKey,
          command.successor.displayName,
          command.successor.manufacturer,
          command.successor.model,
          command.successor.serialNumber,
          command.successor.assetTag,
          command.successor.parentEquipmentId,
          command.successor.specifications,
          command.successor.copyPorts,
          command.reason,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async moveSplitterEquipmentWithConnectivity(
    principalId: string,
    tenantId: string,
    requestId: string,
    equipmentId: string,
    version: number,
    key: string,
    value: unknown,
  ): Promise<JsonObject> {
    const body = objectBody(value, ['locationId', 'installedAt', 'reason']);
    const command = {
      equipmentId,
      version: expectedVersion(version),
      locationId: uuid(body.locationId, 'locationId'),
      installedAt: optionalTimestamp(body.installedAt, 'installedAt'),
      reason: text(body.reason, 'reason', 1000),
    };
    return this.required(
      await this.callOne(
        `SELECT fiber.move_splitter_equipment_with_connectivity(
          $1::uuid,$2::uuid,$3,$4::uuid,$5::bigint,$6,$7::bytea,$8::uuid,$9::timestamptz,$10) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          equipmentId,
          command.version,
          validateIdempotencyKey(key),
          hash(command),
          command.locationId,
          command.installedAt,
          command.reason,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async updatePortAttributes(
    principalId: string,
    tenantId: string,
    requestId: string,
    portId: string,
    version: number,
    key: string,
    body: unknown,
  ): Promise<JsonObject> {
    const input = objectBody(body, [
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
    if (Object.keys(input).length === 0) {
      throw new BadRequestException('Port update must contain at least one field');
    }
    const attributes: JsonObject = {};
    if (has(input, 'portKey')) attributes.portKey = text(input.portKey, 'portKey', 120);
    if (has(input, 'label')) attributes.label = optionalText(input.label, 'label', 200);
    if (has(input, 'portType')) {
      if (
        typeof input.portType !== 'string' ||
        !['OPTICAL', 'ELECTRICAL', 'OTHER'].includes(input.portType)
      ) {
        throw new BadRequestException('portType is invalid');
      }
      attributes.portType = input.portType;
    }
    if (has(input, 'connector')) {
      attributes.connector =
        input.connector === null ? null : text(input.connector, 'connector', 80);
    }
    if (has(input, 'direction')) {
      if (
        typeof input.direction !== 'string' ||
        !['IN', 'OUT', 'BIDIRECTIONAL', 'UNKNOWN'].includes(input.direction)
      ) {
        throw new BadRequestException('direction is invalid');
      }
      attributes.direction = input.direction;
    }
    if (has(input, 'fiberMode')) {
      if (
        typeof input.fiberMode !== 'string' ||
        !['SINGLE_MODE', 'MULTI_MODE', 'UNKNOWN'].includes(input.fiberMode)
      ) {
        throw new BadRequestException('fiberMode is invalid');
      }
      attributes.fiberMode = input.fiberMode;
    }
    for (const field of ['wavelengthNm', 'reachM'] as const) {
      if (has(input, field)) {
        attributes[field] = input[field] === null ? null : positiveInteger(input[field], field);
      }
    }
    if (has(input, 'opticalProvenance')) {
      attributes.opticalProvenance = optionalText(
        input.opticalProvenance,
        'opticalProvenance',
        500,
      );
    }
    const idempotencyKey = validateIdempotencyKey(key);
    const command = { portId, version: expectedVersion(version), attributes };
    return this.required(
      await this.callOne(
        `SELECT fiber.update_port_attributes_with_connectivity($1::uuid,$2::uuid,$3,$4::uuid,
          $5::bigint,$6,$7::bytea,$8::jsonb) AS resource`,
        [
          tenantId,
          principalId,
          requestId,
          portId,
          command.version,
          idempotencyKey,
          hash(command),
          attributes,
        ],
        principalId,
        tenantId,
      ),
    );
  }

  async trace(principalId: string, tenantId: string, query: URLSearchParams): Promise<JsonObject> {
    const startKind = optionalEnum(query.get('startKind'), ['STRAND_END', 'D04_PORT'], 'startKind');
    const direction = optionalEnum(query.get('direction'), ['FORWARD', 'REVERSE'], 'direction');
    const destinationKind = optionalEnum(
      query.get('destinationKind'),
      ['STRAND_END', 'D04_PORT'],
      'destinationKind',
    );
    if (!startKind || !direction) {
      throw new BadRequestException('startKind and direction are required');
    }
    const startId = uuid(query.get('startId'), 'startId');
    const destinationId = optionalUuid(query.get('destinationId'), 'destinationId');
    if ((destinationKind === null) !== (destinationId === null)) {
      throw new BadRequestException('destinationKind and destinationId must be supplied together');
    }
    const asOfText = query.get('asOf');
    const asOf = asOfText === null ? null : new Date(asOfText);
    if (asOf && (!Number.isFinite(asOf.getTime()) || !asOfText?.includes('T'))) {
      throw new BadRequestException('asOf must be an ISO 8601 timestamp');
    }
    const maxNodes = boundedQueryInteger(query.get('maxNodes'), 2000, 1, 10000, 'maxNodes');
    const maxDepth = boundedQueryInteger(query.get('maxDepth'), 100, 1, 500, 'maxDepth');
    const result = await this.database.transaction(async (client) => {
      await client.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, 'fiber', async () => {
        try {
          const response = await client.query<{ resource: JsonObject | null }>(
            `SELECT fiber.trace_topology($1::uuid,$2::uuid,$3,$4::uuid,$5,$6,$7::uuid,
              $8::timestamptz,$9::integer,$10::integer) AS resource`,
            [
              tenantId,
              principalId,
              startKind,
              startId,
              direction,
              destinationKind,
              destinationId,
              asOf?.toISOString() ?? null,
              maxNodes,
              maxDepth,
            ],
          );
          return response.rows[0]?.resource ?? null;
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    });
    const trace = this.required(result);
    if (
      trace.status === 'COMPLETE' &&
      trace.scopeComplete === true &&
      trace.truncated !== true &&
      asOf === null
    ) {
      const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
      const observation = await this.callOne(
        'SELECT fiber.issue_trace_observation($1::uuid,$2::uuid,$3::jsonb,$4::integer,$5::timestamptz) AS resource',
        [tenantId, principalId, trace, 1, expiresAt],
        principalId,
        tenantId,
      );
      const digest = observation?.digest;
      if (typeof digest !== 'string') {
        trace.tokenIssuanceStatus = 'STALE';
      } else {
        const tokenPayload = {
          tenantId,
          traceId: trace.traceId,
          formatVersion: 1,
          expiresAt,
          digest,
        };
        const encoded = Buffer.from(JSON.stringify(tokenPayload)).toString('base64url');
        const signature = createHmac('sha256', Buffer.from(loadConfig().sessionHmacKey, 'hex'))
          .update(`fiber-topology\0${encoded}`)
          .digest('base64url');
        trace.topologyToken = `${encoded}.${signature}`;
      }
    }
    return trace;
  }

  async getPortOccupancy(
    principalId: string,
    tenantId: string,
    portId: string,
    query: URLSearchParams,
  ): Promise<JsonObject> {
    const asOf = timestampQuery(query.get('asOf'), 'asOf');
    return this.required(
      await this.callOne(
        'SELECT fiber.get_port_occupancy($1::uuid,$2::uuid,$3::uuid,$4::timestamptz) AS resource',
        [tenantId, principalId, portId, asOf],
        principalId,
        tenantId,
      ),
    );
  }

  private async callOne(
    sql: string,
    params: unknown[],
    principalId: string,
    tenantId: string,
    isolationLevel: TransactionIsolation = 'READ COMMITTED',
  ) {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, 'fiber', async () => {
        try {
          const result = await client.query<{ resource: JsonObject | null }>(sql, params);
          return result.rows[0]?.resource ?? null;
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    }, isolationLevel);
  }

  private async callRows(
    sql: string,
    params: unknown[],
    principalId: string,
    tenantId: string,
  ): Promise<PageRow[]> {
    return this.database.transaction(async (client) => {
      await this.database.setRequestContext(client, principalId, tenantId);
      return this.database.withRole(client, 'fiber', async () => {
        try {
          const result = await client.query<PageRow>(sql, params);
          return result.rows;
        } catch (error) {
          throw mapDatabaseError(error);
        }
      });
    });
  }

  private required<T extends JsonObject | null>(value: T): Exclude<T, null> {
    if (!value) throw new NotFoundException('Resource not found');
    return value as Exclude<T, null>;
  }
}

function page<T>(rows: PageRow[], limit: number, scope: string, tenantId: string): Page<T> {
  const hasNext = rows.length > limit;
  const visible = hasNext ? rows.slice(0, limit) : rows;
  const last = visible.at(-1);
  return {
    items: visible.map((row) => row.resource as unknown as T),
    ...(hasNext && last ? { nextCursor: encodeCursor(last.last_id, scope, tenantId) } : {}),
  };
}

function pageLimit(value: string | null): number {
  if (value === null) return 50;
  if (!/^\d+$/.test(value)) throw new BadRequestException('Limit is invalid');
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
    throw new BadRequestException('Limit must be between 1 and 200');
  }
  return limit;
}

function boundedQueryInteger(
  value: string | null,
  fallback: number,
  minimum: number,
  maximum: number,
  field: string,
): number {
  if (value === null) return fallback;
  if (!/^\d+$/.test(value)) throw new BadRequestException(`${field} is invalid`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new BadRequestException(`${field} must be between ${minimum} and ${maximum}`);
  }
  return parsed;
}

function timestampQuery(value: string | null, field: string): string | null {
  if (value === null || value === '') return null;
  const timestamp = new Date(value);
  if (!Number.isFinite(timestamp.getTime()) || !value.includes('T')) {
    throw new BadRequestException(`${field} must be an ISO 8601 timestamp`);
  }
  return timestamp.toISOString();
}

function parseBbox(value: string | null): [number, number, number, number] | null {
  if (value === null) return null;
  const values = value.split(',').map(Number);
  if (
    values.length !== 4 ||
    values.some((item) => !Number.isFinite(item)) ||
    values[0] < -180 ||
    values[0] > values[2] ||
    values[2] > 180 ||
    values[1] < -90 ||
    values[1] > values[3] ||
    values[3] > 90
  ) {
    throw new BadRequestException('Bounding box must be west,south,east,north in WGS84');
  }
  return values as [number, number, number, number];
}

function cableInput(value: unknown): CableInput {
  const body = objectBody(value, [
    'cableCode',
    'name',
    'cableType',
    'route',
    'placeId',
    'supportAssetId',
    'specifications',
    'provenance',
    'inventory',
  ]);
  const cableTypes: FiberCableType[] = [
    'OUTSIDE_PLANT',
    'INSIDE_PLANT',
    'DROP',
    'FEEDER',
    'DISTRIBUTION',
    'PATCH_CORD',
    'OTHER',
  ];
  if (
    typeof body.cableType !== 'string' ||
    !cableTypes.includes(body.cableType as FiberCableType)
  ) {
    throw new BadRequestException('cableType is invalid');
  }
  return {
    cableCode: code(body.cableCode, 'cableCode'),
    name: text(body.name, 'name', 200),
    cableType: body.cableType as FiberCableType,
    route: routeInput(body.route),
    placeId: optionalUuid(body.placeId, 'placeId'),
    supportAssetId: optionalUuid(body.supportAssetId, 'supportAssetId'),
    specifications: jsonObject(body.specifications, 'specifications', 8192),
    provenance: jsonObject(body.provenance, 'provenance', 8192),
  };
}

function inventoryInput(value: unknown): JsonObject[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 500) {
    throw new BadRequestException('tubes must contain between 1 and 500 entries');
  }
  let total = value.length;
  const tubes = value.map((item) => {
    const tube = objectBody(item, ['tubeNumber', 'color', 'provenance', 'strands']);
    const strands = tube.strands;
    if (!Array.isArray(strands) || strands.length === 0) {
      throw new BadRequestException('each tube must contain at least one strand');
    }
    total += strands.length;
    return {
      tubeNumber: code(tube.tubeNumber, 'tubeNumber'),
      color: optionalText(tube.color, 'color', 32),
      provenance: jsonObject(tube.provenance, 'provenance', 8192),
      strands: strands.map((entry) => {
        const strand = objectBody(entry, ['strandNumber', 'color', 'fiberType', 'provenance']);
        const fiberTypes = ['SINGLE_MODE', 'MULTI_MODE', 'UNKNOWN'];
        const fiberType = strand.fiberType ?? 'UNKNOWN';
        if (typeof fiberType !== 'string' || !fiberTypes.includes(fiberType)) {
          throw new BadRequestException('fiberType is invalid');
        }
        return {
          strandNumber: code(strand.strandNumber, 'strandNumber'),
          color: optionalText(strand.color, 'color', 32),
          fiberType,
          provenance: jsonObject(strand.provenance, 'provenance', 8192),
        };
      }),
    };
  });
  if (total > 500)
    throw new BadRequestException('inventory batch is limited to 500 tubes and strands combined');
  return tubes as unknown as JsonObject[];
}

function routeInput(value: unknown): GeoJsonGeometry | null {
  if (value === undefined || value === null) return null;
  if (
    !isObject(value) ||
    Object.keys(value).some((key) => !['type', 'coordinates'].includes(key)) ||
    value.type !== 'MultiLineString' ||
    !Array.isArray(value.coordinates) ||
    value.coordinates.length === 0
  ) {
    throw new BadRequestException('route must be a GeoJSON MultiLineString');
  }
  let vertices = 0;
  for (const line of value.coordinates) {
    if (!Array.isArray(line) || line.length < 2)
      throw new BadRequestException('route lines need at least two points');
    for (const point of line) {
      if (
        !Array.isArray(point) ||
        point.length !== 2 ||
        typeof point[0] !== 'number' ||
        typeof point[1] !== 'number' ||
        !Number.isFinite(point[0]) ||
        !Number.isFinite(point[1]) ||
        point[0] < -180 ||
        point[0] > 180 ||
        point[1] < -90 ||
        point[1] > 90
      ) {
        throw new BadRequestException(
          'route coordinates must be finite WGS84 longitude/latitude pairs',
        );
      }
      vertices++;
    }
  }
  if (vertices > 10000 || Buffer.byteLength(JSON.stringify(value), 'utf8') > 1024 * 1024) {
    throw new BadRequestException('route geometry exceeds size limits');
  }
  return value as unknown as GeoJsonGeometry;
}

function objectBody(value: unknown, allowed: string[]): JsonObject {
  if (!isObject(value) || Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new BadRequestException('Request contains unsupported fields');
  }
  return value;
}

function jsonObject(value: unknown, field: string, maxBytes: number): JsonObject {
  if (value === undefined || value === null) return {};
  if (!isObject(value) || Buffer.byteLength(JSON.stringify(value), 'utf8') > maxBytes) {
    throw new BadRequestException(`${field} must be a bounded JSON object`);
  }
  return value;
}

function code(value: unknown, field: string): string {
  const result = text(value, field, 64);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(result)) {
    throw new BadRequestException(`${field} is invalid`);
  }
  return result;
}

function text(value: unknown, field: string, max: number): string {
  if (typeof value !== 'string') throw new BadRequestException(`${field} is required`);
  const result = value.trim().normalize('NFC');
  if (!result || result.length > max) throw new BadRequestException(`${field} is invalid`);
  return result;
}

function optionalTimestamp(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) {
    throw new BadRequestException(`${field} must be an ISO timestamp`);
  }
  return new Date(value).toISOString();
}

function optionalText(value: unknown, field: string, max: number): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.trim().length > max) {
    throw new BadRequestException(`${field} is invalid`);
  }
  return value.trim().normalize('NFC') || null;
}

function optionalUuid(value: unknown, field: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (
    typeof value !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
  ) {
    throw new BadRequestException(`${field} is invalid`);
  }
  return value;
}

function uuid(value: unknown, field: string): string {
  const result = optionalUuid(value, field);
  if (!result) throw new BadRequestException(`${field} is required`);
  return result;
}

function uuidList(value: unknown, field: string, min: number, max: number): string[] {
  if (!Array.isArray(value) || value.length < min || value.length > max) {
    throw new BadRequestException(`${field} must contain between ${min} and ${max} UUIDs`);
  }
  const result = value.map((entry) => uuid(entry, field));
  if (new Set(result).size !== result.length) {
    throw new BadRequestException(`${field} must not contain duplicates`);
  }
  return result;
}

interface TopologyObservationToken {
  traceId: string;
  digest: string;
}

function decodeTopologyToken(token: string, tenantId: string): TopologyObservationToken {
  const unavailable = () => new NotFoundException('Topology observation is unavailable');
  if (token.length > 4096) throw unavailable();
  const [encoded, signature, extra] = token.split('.');
  if (!encoded || !signature || extra !== undefined) throw unavailable();
  const expected = createHmac('sha256', Buffer.from(loadConfig().sessionHmacKey, 'hex'))
    .update(`fiber-topology\0${encoded}`)
    .digest();
  let supplied: Buffer;
  try {
    supplied = Buffer.from(signature, 'base64url');
  } catch {
    throw unavailable();
  }
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
    throw unavailable();
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >;
    if (
      payload.tenantId !== tenantId ||
      payload.formatVersion !== 1 ||
      typeof payload.traceId !== 'string' ||
      typeof payload.digest !== 'string' ||
      !/^[0-9a-f]{64}$/.test(payload.digest) ||
      typeof payload.expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(payload.expiresAt)) ||
      Date.parse(payload.expiresAt) <= Date.now()
    ) {
      throw unavailable();
    }
    return { traceId: uuid(payload.traceId, 'traceId'), digest: payload.digest };
  } catch {
    throw unavailable();
  }
}

function optionalEnum(value: string | null, allowed: string[], field: string): string | null {
  if (value === null || value === '') return null;
  if (!allowed.includes(value)) throw new BadRequestException(`${field} is invalid`);
  return value;
}

function optionalQuery(value: string | null): string | null {
  if (value === null || value.trim() === '') return null;
  return value.trim().normalize('NFC').slice(0, 200);
}

function positiveInteger(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw new BadRequestException(`${field} is invalid`);
  }
  return value;
}

function hash(value: unknown): Buffer {
  const encoded = canonicalize(value);
  if (!encoded) throw new BadRequestException('Request body is invalid');
  return createHash('sha256').update(encoded).digest();
}

function filterDigest(value: unknown): string {
  return createHash('sha256')
    .update(canonicalize(value) ?? '')
    .digest('hex');
}

function has(value: JsonObject, key: string): boolean {
  return Object.hasOwn(value, key);
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
