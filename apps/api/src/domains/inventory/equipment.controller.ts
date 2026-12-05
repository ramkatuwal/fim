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
import { EquipmentService } from './equipment.service.js';

@Controller('api/v1/tenants/:tenantId')
@UseGuards(SessionGuard)
export class EquipmentController {
  constructor(private readonly equipment: EquipmentService) {}

  @Get('equipment-types')
  async equipmentTypes(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
  ) {
    return { items: await this.equipment.listEquipmentTypes(this.principal(request), tenantId) };
  }

  @Get('equipment')
  async listEquipment(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.equipment.listEquipment(
      this.principal(request),
      tenantId,
      new URLSearchParams(query),
    );
  }

  @Post('equipment')
  @UseGuards(CsrfGuard)
  async createEquipment(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.equipment.createEquipment(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/equipment/${result.resource.equipmentId}`)
      .setHeader('ETag', `"${result.resource.rowVersion}"`)
      .json(result.resource);
  }

  @Get('equipment/:equipmentId')
  async getEquipment(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
  ) {
    const resource = await this.equipment.getEquipment(this.principal(request), tenantId, id);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Get('equipment/:equipmentId/installations')
  async listInstallations(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
  ) {
    return { items: await this.equipment.listInstallations(this.principal(request), tenantId, id) };
  }

  @Patch('equipment/:equipmentId')
  @UseGuards(CsrfGuard)
  async updateEquipment(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.equipment.updateEquipment(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      body,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('equipment/:equipmentId/installations')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async installEquipment(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.equipment.installEquipment(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      key ?? '',
      body,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('equipment/:equipmentId/removal')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async removeEquipment(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.equipment.removeEquipment(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      key ?? '',
      body,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('equipment/:equipmentId/lifecycle')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async equipmentLifecycle(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const status = strictBody(body, ['status']).status;
    const resource = await this.equipment.changeEquipmentLifecycle(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      key ?? '',
      status,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('equipment/:equipmentId/replacement')
  @UseGuards(CsrfGuard)
  async replaceEquipment(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const resource = await this.equipment.replaceEquipment(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/equipment/${resource.equipmentId}`)
      .setHeader('ETag', `"${resource.rowVersion}"`)
      .json(resource);
  }

  @Get('equipment/:equipmentId/ports')
  async listPorts(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) equipmentId: string,
  ) {
    return {
      items: await this.equipment.listPorts(this.principal(request), tenantId, equipmentId),
    };
  }

  @Post('equipment/:equipmentId/ports')
  @UseGuards(CsrfGuard)
  async createPort(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('equipmentId', ParseUUIDPipe) equipmentId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.equipment.createPort(
      this.principal(request),
      tenantId,
      request.correlationId,
      equipmentId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/ports/${result.resource.portId}`)
      .setHeader('ETag', `"${result.resource.rowVersion}"`)
      .json(result.resource);
  }

  @Get('ports/:portId')
  async getPort(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) id: string,
  ) {
    const resource = await this.equipment.getPort(this.principal(request), tenantId, id);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Patch('ports/:portId')
  @UseGuards(CsrfGuard)
  async updatePort(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.equipment.updatePort(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      body,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('ports/:portId/lifecycle')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async portLifecycle(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const status = strictBody(body, ['status']).status;
    const resource = await this.equipment.changePortLifecycle(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      key ?? '',
      status,
    );
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Post('ports/:portId/replacement')
  @UseGuards(CsrfGuard)
  async replacePort(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('portId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const resource = await this.equipment.replacePort(
      this.principal(request),
      tenantId,
      request.correlationId,
      id,
      parseEtag(etag),
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/ports/${resource.portId}`)
      .setHeader('ETag', `"${resource.rowVersion}"`)
      .json(resource);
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

function strictBody(body: unknown, fields: string[]): Record<string, unknown> {
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    Object.keys(body).some((key) => !fields.includes(key))
  ) {
    throw new BadRequestException('Request contains unsupported fields');
  }
  return body as Record<string, unknown>;
}
