import {
  BadRequestException,
  Controller,
  Get,
  Param,
  ParseUUIDPipe,
  Query,
  Req,
  UnprocessableEntityException,
  UseGuards,
} from '@nestjs/common';
import {
  ApiCookieAuth,
  ApiOperation,
  ApiParam,
  ApiQuery,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import type { Request } from 'express';
import {
  ApiErrorResponses,
  AuditCheckpointSchema,
  AuditEventsResponseSchema,
  AuditVerificationSchema,
} from '../../common/openapi.schemas.js';
import { SessionGuard } from '../../infrastructure/session.guard.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { AuditService } from './audit.service.js';

@Controller('api/v1')
@UseGuards(SessionGuard)
@ApiTags('Audit')
@ApiCookieAuth('session')
export class AuditController {
  constructor(private readonly audit: AuditService) {}

  @Get('tenants/:tenantId/audit/events')
  @ApiOperation({
    summary: 'List authorized tenant audit events using a signed continuation cursor.',
  })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiQuery({ name: 'cursor', required: false, type: String, maxLength: 2048 })
  @ApiQuery({
    name: 'limit',
    required: false,
    type: Number,
    minimum: 1,
    maximum: 100,
    example: 25,
  })
  @ApiQuery({ name: 'eventType', required: false, type: String, maxLength: 128 })
  @ApiResponse({ status: 200, type: AuditEventsResponseSchema })
  @ApiErrorResponses(400, 401, 404, 422, 429, 500, 503)
  tenantEvents(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Query('cursor') cursor?: string,
    @Query('limit') limit?: string,
    @Query('eventType') eventType?: string,
  ) {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    assertQueryKeys(request, ['cursor', 'limit', 'eventType']);
    return this.audit.listTenantEvents(
      request.principalId,
      tenantId,
      queryString(cursor, 'cursor'),
      parseInteger(queryString(limit, 'limit'), 25, 1, 100, 'limit'),
      normalizeEventType(queryString(eventType, 'eventType')),
    );
  }

  @Get('tenants/:tenantId/audit/verify')
  @ApiOperation({ summary: 'Verify the authorized tenant audit chain.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiResponse({ status: 200, type: AuditVerificationSchema })
  @ApiErrorResponses(400, 401, 404, 429, 500, 503)
  verifyTenant(@Req() request: Request, @Param('tenantId', ParseUUIDPipe) tenantId: string) {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    return this.audit.verifyTenantChain(request.principalId, tenantId);
  }

  @Get('tenants/:tenantId/audit/checkpoints')
  @ApiOperation({ summary: 'List authorized tenant audit checkpoints.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiResponse({ status: 200, type: AuditCheckpointSchema, isArray: true })
  @ApiErrorResponses(400, 401, 404, 429, 500, 503)
  tenantCheckpoints(@Req() request: Request, @Param('tenantId', ParseUUIDPipe) tenantId: string) {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    return this.audit.listTenantCheckpoints(request.principalId, tenantId);
  }

  @Get('platform/audit/events')
  @ApiOperation({
    summary: 'List authorized platform audit events using a signed continuation cursor.',
  })
  @ApiQuery({ name: 'cursor', required: false, type: String, maxLength: 2048 })
  @ApiQuery({
    name: 'limit',
    required: false,
    type: Number,
    minimum: 1,
    maximum: 100,
    example: 25,
  })
  @ApiQuery({ name: 'eventType', required: false, type: String, maxLength: 128 })
  @ApiResponse({ status: 200, type: AuditEventsResponseSchema })
  @ApiErrorResponses(401, 404, 422, 429, 500, 503)
  platformEvents(
    @Req() request: Request,
    @Query('cursor') cursor?: string,
    @Query('limit') limit?: string,
    @Query('eventType') eventType?: string,
  ) {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    assertQueryKeys(request, ['cursor', 'limit', 'eventType']);
    return this.audit.listPlatformEvents(
      request.principalId,
      queryString(cursor, 'cursor'),
      parseInteger(queryString(limit, 'limit'), 25, 1, 100, 'limit'),
      normalizeEventType(queryString(eventType, 'eventType')),
    );
  }

  @Get('platform/audit/verify')
  @ApiOperation({ summary: 'Verify the authorized platform audit chain.' })
  @ApiResponse({ status: 200, type: AuditVerificationSchema })
  @ApiErrorResponses(401, 404, 429, 500, 503)
  verifyPlatform(@Req() request: Request) {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    return this.audit.verifyPlatformChain(request.principalId);
  }

  @Get('platform/audit/checkpoints')
  @ApiOperation({ summary: 'List authorized platform audit checkpoints.' })
  @ApiResponse({ status: 200, type: AuditCheckpointSchema, isArray: true })
  @ApiErrorResponses(401, 404, 429, 500, 503)
  platformCheckpoints(@Req() request: Request) {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    return this.audit.listPlatformCheckpoints(request.principalId);
  }
}

function parseInteger(
  value: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
  name: string,
): number {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(value)) throw new UnprocessableEntityException(`${name} must be an integer`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new UnprocessableEntityException(`${name} is outside the supported range`);
  }
  return parsed;
}

function queryString(value: unknown, name: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') {
    throw new UnprocessableEntityException(`${name} must be supplied once as a string`);
  }
  return value;
}

function assertQueryKeys(request: Request, allowed: string[]): void {
  if (Object.keys(request.query).some((key) => !allowed.includes(key))) {
    throw new UnprocessableEntityException('The request contains an unsupported query field');
  }
}

function normalizeEventType(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const normalized = value.trim();
  if (!normalized || normalized.length > 128 || !/^[a-z][a-z0-9_.-]*$/.test(normalized)) {
    throw new UnprocessableEntityException('eventType is invalid');
  }
  return normalized;
}
