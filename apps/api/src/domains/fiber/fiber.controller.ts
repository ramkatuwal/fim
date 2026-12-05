import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  HttpException,
  NotFoundException,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { CsrfGuard, SessionGuard } from '../../infrastructure/session.guard.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { FiberService } from './fiber.service.js';

@Controller('api/v1/tenants/:tenantId/fiber')
@UseGuards(SessionGuard)
export class FiberController {
  constructor(private readonly fiber: FiberService) {}

  @Get('cables')
  listCables(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.fiber.listCables(this.principal(request), tenantId, new URLSearchParams(query));
  }

  @Post('cables')
  @UseGuards(CsrfGuard)
  async createCable(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.createCable(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/fiber/cables/${result.resource.cableId}`)
      .setHeader('ETag', `"${result.resource.rowVersion}"`)
      .json(result.resource);
  }

  @Get('cables/:cableId')
  async getCable(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
  ) {
    const resource = await this.fiber.getCable(this.principal(request), tenantId, cableId);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Patch('cables/:cableId')
  @UseGuards(CsrfGuard)
  async updateCable(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.fiber.updateCable(
      this.principal(request),
      tenantId,
      request.correlationId,
      cableId,
      parseEtag(etag),
      body,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('cables/:cableId/retire')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async retireCable(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('if-service-impact-match') impactToken: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.fiber.retireCable(
      this.principal(request),
      tenantId,
      request.correlationId,
      cableId,
      parseEtag(etag),
      key ?? '',
      body,
      impactToken ?? '',
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('cables/:cableId/replace')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async replaceCable(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('if-service-impact-match') impactToken: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.replaceCable(
      this.principal(request),
      tenantId,
      request.correlationId,
      cableId,
      parseEtag(etag),
      key ?? '',
      body,
      impactToken ?? '',
    );
    const successor = result.cable as { cableId: string; rowVersion: number };
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/fiber/cables/${successor.cableId}`)
      .setHeader('ETag', `"${successor.rowVersion}"`)
      .json(result);
  }

  @Post('cables/:cableId/inventory')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async createInventory(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const result = await this.fiber.createInventory(
      this.principal(request),
      tenantId,
      request.correlationId,
      cableId,
      parseEtag(etag),
      key ?? '',
      body,
    );
    const cable = result.cable as { rowVersion: number };
    response.setHeader('ETag', `"${cable.rowVersion}"`);
    return result;
  }

  @Get('cables/:cableId/tubes')
  listTubes(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.fiber.listTubes(
      this.principal(request),
      tenantId,
      cableId,
      new URLSearchParams(query),
    );
  }

  @Get('cables/:cableId/strands')
  listStrands(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.fiber.listStrands(
      this.principal(request),
      tenantId,
      cableId,
      new URLSearchParams(query),
    );
  }

  @Get('strands/:strandId')
  async getStrand(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('strandId', ParseUUIDPipe) strandId: string,
  ) {
    const resource = await this.fiber.getStrand(this.principal(request), tenantId, strandId);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('strands/:strandId/replace')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async replaceStrand(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('strandId', ParseUUIDPipe) strandId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('if-service-impact-match') impactToken: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const result = await this.fiber.replaceStrand(
      this.principal(request),
      tenantId,
      request.correlationId,
      strandId,
      parseEtag(etag),
      key ?? '',
      body,
      impactToken ?? '',
    );
    const strand = result.strand as { rowVersion: number };
    response.setHeader('ETag', `"${strand.rowVersion}"`);
    return result;
  }

  @Post('strands/:strandId/lifecycle-impact')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async startStrandLifecycleImpact(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('strandId', ParseUUIDPipe) strandId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
  ) {
    return this.fiber.startLifecycleImpactPreview(
      this.principal(request),
      tenantId,
      request.correlationId,
      strandId,
      parseEtag(etag),
      'REPLACE_STRAND',
      key ?? '',
    );
  }

  @Post('cables/:cableId/lifecycle-impact')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async startCableLifecycleImpact(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('cableId', ParseUUIDPipe) cableId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const input = impactOperationBody(body);
    return this.fiber.startLifecycleImpactPreview(
      this.principal(request),
      tenantId,
      request.correlationId,
      cableId,
      parseEtag(etag),
      input.operation,
      key ?? '',
    );
  }

  @Get('lifecycle-impacts/:previewId/claims')
  getLifecycleImpactPage(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('previewId', ParseUUIDPipe) previewId: string,
    @Query('cursor') cursor: string | undefined,
  ) {
    return this.fiber.getLifecycleImpactPage(
      this.principal(request),
      tenantId,
      previewId,
      cursor ?? null,
    );
  }

  @Post('lifecycle-impacts/:previewId/pages/:pageNumber/acknowledge')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  acknowledgeLifecycleImpactPage(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('previewId', ParseUUIDPipe) previewId: string,
    @Param('pageNumber', ParseIntPipe) pageNumber: number,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const receipt = impactPageReceiptBody(body);
    return this.fiber.acknowledgeLifecycleImpactPage(
      this.principal(request),
      tenantId,
      request.correlationId,
      previewId,
      pageNumber,
      receipt.pageDigest,
      receipt.pageReceipt,
      key ?? '',
    );
  }

  @Post('lifecycle-impacts/:previewId/confirm')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  confirmLifecycleImpactPreview(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('previewId', ParseUUIDPipe) previewId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    confirmImpactBody(body);
    return this.fiber.confirmLifecycleImpactPreview(
      this.principal(request),
      tenantId,
      request.correlationId,
      previewId,
      key ?? '',
    );
  }

  @Post('connections')
  @UseGuards(CsrfGuard)
  async createConnection(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Headers('if-topology-match') topologyToken: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.createConnection(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
      topologyToken,
    );
    response
      .status(201)
      .setHeader(
        'Location',
        `/api/v1/tenants/${tenantId}/fiber/connections/${String(result.claimId)}`,
      )
      .setHeader('ETag', `"${String(result.version)}"`)
      .json(result);
  }

  @Post('connections/:claimId/close')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async closeConnection(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('claimId', ParseUUIDPipe) claimId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
  ) {
    const result = await this.fiber.closeConnection(
      this.principal(request),
      tenantId,
      request.correlationId,
      claimId,
      parseEtag(etag),
      key ?? '',
    );
    response.setHeader('ETag', `"${String(result.version)}"`);
    return result;
  }

  @Post('splitter-maps')
  @UseGuards(CsrfGuard)
  async createSplitterMap(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.createSplitterMap(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader(
        'Location',
        `/api/v1/tenants/${tenantId}/fiber/splitter-maps/${String(result.groupId)}`,
      )
      .setHeader('ETag', `"${String(result.version)}"`)
      .json(result);
  }

  @Post('splitter-maps/:groupId/versions')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async replaceSplitterMapVersion(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('groupId', ParseUUIDPipe) groupId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const result = await this.fiber.replaceSplitterMapVersion(
      this.principal(request),
      tenantId,
      request.correlationId,
      groupId,
      parseEtag(etag),
      key ?? '',
      body,
    );
    response.setHeader('ETag', `"${String(result.rowVersion)}"`);
    return result;
  }

  @Post('splice-assemblies')
  @UseGuards(CsrfGuard)
  async createSpliceAssembly(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.createSpliceAssembly(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader(
        'Location',
        `/api/v1/tenants/${tenantId}/fiber/splice-assemblies/${String(result.assemblyId)}`,
      )
      .setHeader('ETag', `"${String(result.rowVersion)}"`)
      .json(result);
  }

  @Post('ports/:portId/retire')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async retirePortWithConnectivity(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) portId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
  ) {
    const result = await this.fiber.retirePortWithConnectivity(
      this.principal(request),
      tenantId,
      request.correlationId,
      portId,
      parseEtag(etag),
      key ?? '',
    );
    const port = result.port as { rowVersion: number };
    response.setHeader('ETag', `"${port.rowVersion}"`);
    return result;
  }

  @Post('ports/:portId/replace')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async replacePortWithConnectivity(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) portId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.replacePortWithConnectivity(
      this.principal(request),
      tenantId,
      request.correlationId,
      portId,
      parseEtag(etag),
      key ?? '',
      body,
    );
    const successor = result.successor as { portId: string; rowVersion: number };
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/ports/${successor.portId}`)
      .setHeader('ETag', `"${successor.rowVersion}"`)
      .json(result);
  }

  @Post('splitter-equipment/:equipmentId/retire')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async retireSplitterEquipmentWithConnectivity(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) equipmentId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
  ) {
    const result = await this.fiber.retireSplitterEquipmentWithConnectivity(
      this.principal(request),
      tenantId,
      request.correlationId,
      equipmentId,
      parseEtag(etag),
      key ?? '',
    );
    const equipment = result.equipment as { rowVersion: number };
    response.setHeader('ETag', `"${equipment.rowVersion}"`);
    return result;
  }

  @Post('splitter-equipment/:equipmentId/move')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async moveSplitterEquipmentWithConnectivity(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) equipmentId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const result = await this.fiber.moveSplitterEquipmentWithConnectivity(
      this.principal(request),
      tenantId,
      request.correlationId,
      equipmentId,
      parseEtag(etag),
      key ?? '',
      body,
    );
    const equipment = result.equipment as { rowVersion: number };
    response.setHeader('ETag', `"${equipment.rowVersion}"`);
    return result;
  }

  @Post('splitter-equipment/:equipmentId/replace')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async replaceSplitterEquipmentWithConnectivity(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) equipmentId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.fiber.replaceSplitterEquipmentWithConnectivity(
      this.principal(request),
      tenantId,
      request.correlationId,
      equipmentId,
      parseEtag(etag),
      key ?? '',
      body,
    );
    const successor = result.successor as { equipmentId: string; rowVersion: number };
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/equipment/${successor.equipmentId}`)
      .setHeader('ETag', `"${successor.rowVersion}"`)
      .json(result);
  }

  @Get('traces')
  trace(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.fiber.trace(this.principal(request), tenantId, new URLSearchParams(query));
  }

  @Patch('ports/:portId/attributes')
  @UseGuards(CsrfGuard)
  async updatePortAttributes(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) portId: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.fiber.updatePortAttributes(
      this.principal(request),
      tenantId,
      request.correlationId,
      portId,
      parseEtag(etag),
      key ?? '',
      body,
    );
    response.setHeader('ETag', `"${String(resource.rowVersion)}"`);
    return resource;
  }

  @Get('ports/:portId/occupancy')
  occupancy(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) portId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.fiber.getPortOccupancy(
      this.principal(request),
      tenantId,
      portId,
      new URLSearchParams(query),
    );
  }

  private principal(request: Request): string {
    if (!request.principalId) throw new NotFoundException('Resource not found');
    return request.principalId;
  }
}

function parseEtag(value: string | undefined): number {
  if (!value) throw new HttpException('If-Match is required', 428);
  const match = /^"([1-9]\d*)"$/.exec(value);
  if (!match) throw new BadRequestException('If-Match must contain a valid ETag');
  const version = Number(match[1]);
  if (!Number.isSafeInteger(version))
    throw new BadRequestException('If-Match must contain a valid ETag');
  return version;
}

function impactOperationBody(body: unknown): {
  operation: 'REPLACE_CABLE' | 'RETIRE_CABLE';
} {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.keys(body).some((key) => key !== 'operation')
  ) {
    throw new BadRequestException('Request contains unsupported fields');
  }
  const operation = (body as Record<string, unknown>).operation;
  if (operation !== 'REPLACE_CABLE' && operation !== 'RETIRE_CABLE') {
    throw new BadRequestException('operation must be REPLACE_CABLE or RETIRE_CABLE');
  }
  return { operation };
}

function impactPageReceiptBody(body: unknown): { pageDigest: string; pageReceipt: string } {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.keys(body).some((key) => !['pageDigest', 'pageReceipt'].includes(key))
  ) {
    throw new BadRequestException('Request contains unsupported fields');
  }
  const value = body as Record<string, unknown>;
  if (
    typeof value.pageDigest !== 'string' ||
    !/^[0-9a-f]{64}$/.test(value.pageDigest) ||
    typeof value.pageReceipt !== 'string' ||
    value.pageReceipt.length > 256
  ) {
    throw new BadRequestException('Page acknowledgement is invalid');
  }
  return { pageDigest: value.pageDigest, pageReceipt: value.pageReceipt };
}

function confirmImpactBody(body: unknown): void {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    Object.keys(body).length !== 1 ||
    (body as Record<string, unknown>).acknowledgeCompleteImpact !== true
  ) {
    throw new BadRequestException('Explicit complete-impact confirmation is required');
  }
}
