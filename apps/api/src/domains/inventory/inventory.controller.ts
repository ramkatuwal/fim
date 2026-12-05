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
import { InventoryService } from './inventory.service.js';

@Controller('api/v1/tenants/:tenantId')
@UseGuards(SessionGuard)
export class InventoryController {
  constructor(private readonly inventory: InventoryService) {}

  @Get('places')
  async listPlaces(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Query() query: Record<string, string>,
  ) {
    const principalId = this.principal(request);
    return this.inventory.listPlaces(principalId, tenantId, new URLSearchParams(query));
  }

  @Post('places')
  @UseGuards(CsrfGuard)
  async createPlace(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.inventory.createPlace(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
    );
    const resource = result.resource;
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/places/${resource.placeId}`)
      .setHeader('ETag', `"${resource.rowVersion}"`)
      .json(resource);
  }

  @Get('places/:placeId')
  async getPlace(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('placeId', ParseUUIDPipe) id: string,
    @Res({ passthrough: true }) response: Response,
  ) {
    const resource = await this.inventory.getPlace(this.principal(request), tenantId, id);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Patch('places/:placeId')
  @UseGuards(CsrfGuard)
  async updatePlace(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('placeId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.inventory.updatePlace(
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

  @Post('places/:placeId/lifecycle')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async placeLifecycle(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('placeId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const status = strictBody(body, ['status']).status;
    const resource = await this.inventory.placeLifecycle(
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

  @Get('sites')
  async listSites(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Query() query: Record<string, string>,
  ) {
    return this.inventory.listSites(this.principal(request), tenantId, new URLSearchParams(query));
  }

  @Post('sites')
  @UseGuards(CsrfGuard)
  async createSite(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const result = await this.inventory.createSite(
      this.principal(request),
      tenantId,
      request.correlationId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/sites/${result.resource.siteId}`)
      .setHeader('ETag', `"${result.resource.rowVersion}"`)
      .json(result.resource);
  }

  @Get('sites/:siteId')
  async getSite(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) id: string,
    @Res({ passthrough: true }) response: Response,
  ) {
    const resource = await this.inventory.getSite(this.principal(request), tenantId, id);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Patch('sites/:siteId')
  @UseGuards(CsrfGuard)
  async updateSite(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.inventory.updateSite(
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

  @Post('sites/:siteId/lifecycle')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async siteLifecycle(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const status = strictBody(body, ['status']).status;
    const resource = await this.inventory.siteLifecycle(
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

  @Get('sites/:siteId/locations')
  async listLocations(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) siteId: string,
  ) {
    return { items: await this.inventory.listLocations(this.principal(request), tenantId, siteId) };
  }

  @Post('sites/:siteId/locations')
  @UseGuards(CsrfGuard)
  async createLocation(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) siteId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const resource = await this.inventory.createLocation(
      this.principal(request),
      tenantId,
      request.correlationId,
      siteId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/locations/${resource.locationId}`)
      .setHeader('ETag', `"${resource.rowVersion}"`)
      .json(resource);
  }

  @Get('locations/:locationId')
  async getLocation(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('locationId', ParseUUIDPipe) id: string,
  ) {
    const resource = await this.inventory.getLocation(this.principal(request), tenantId, id);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Patch('locations/:locationId')
  @UseGuards(CsrfGuard)
  async updateLocation(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('locationId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.inventory.updateLocation(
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

  @Post('locations/:locationId/move')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async moveLocation(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('locationId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.inventory.moveLocation(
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

  @Post('locations/:locationId/lifecycle')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async locationLifecycle(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('locationId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const status = strictBody(body, ['status']).status;
    const resource = await this.inventory.locationLifecycle(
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

  @Get('sites/:siteId/support-assets')
  async listSupportAssets(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) siteId: string,
  ) {
    return {
      items: await this.inventory.listSupportAssets(this.principal(request), tenantId, siteId),
    };
  }

  @Post('sites/:siteId/support-assets')
  @UseGuards(CsrfGuard)
  async createSupportAsset(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('siteId', ParseUUIDPipe) siteId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ): Promise<void> {
    const resource = await this.inventory.createSupportAsset(
      this.principal(request),
      tenantId,
      request.correlationId,
      siteId,
      key ?? '',
      body,
    );
    response
      .status(201)
      .setHeader(
        'Location',
        `/api/v1/tenants/${tenantId}/support-assets/${resource.supportAssetId}`,
      )
      .setHeader('ETag', `"${resource.rowVersion}"`)
      .json(resource);
  }

  @Get('support-assets/:supportAssetId')
  async getSupportAsset(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('supportAssetId', ParseUUIDPipe) id: string,
  ) {
    const resource = await this.inventory.getSupportAsset(this.principal(request), tenantId, id);
    response.setHeader('ETag', `"${resource.rowVersion}"`);
    return resource;
  }

  @Patch('support-assets/:supportAssetId')
  @UseGuards(CsrfGuard)
  async updateSupportAsset(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('supportAssetId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Body() body: unknown,
  ) {
    const resource = await this.inventory.updateSupportAsset(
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

  @Post('support-assets/:supportAssetId/lifecycle')
  @UseGuards(CsrfGuard)
  @HttpCode(200)
  async supportAssetLifecycle(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('supportAssetId', ParseUUIDPipe) id: string,
    @Headers('if-match') etag: string | undefined,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: unknown,
  ) {
    const status = strictBody(body, ['status']).status;
    const resource = await this.inventory.supportAssetLifecycle(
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
