import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import type { Request } from 'express';
import { loadConfig } from '../../config.js';
import { CsrfGuard, SessionGuard } from '../session.guard.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { OutboxRecoveryService } from './outbox-recovery.service.js';

@Controller('api/v1')
@UseGuards(SessionGuard)
export class OutboxRecoveryController {
  constructor(private readonly recovery: OutboxRecoveryService) {}

  @Get('tenants/:tenantId/operations/outbox/events/:eventId')
  tenantDiagnose(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('eventId', ParseUUIDPipe) eventId: string,
  ) {
    return this.recovery.diagnose(this.actor(request), 'TENANT', tenantId, eventId);
  }

  @Get('platform/operations/outbox/events/:eventId')
  platformDiagnose(@Req() request: Request, @Param('eventId', ParseUUIDPipe) eventId: string) {
    return this.recovery.diagnose(this.actor(request), 'PLATFORM', loadPlatformScopeId(), eventId);
  }

  @Post('tenants/:tenantId/operations/outbox/events/:eventId/recovery-cases')
  @UseGuards(CsrfGuard)
  tenantRequest(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('eventId', ParseUUIDPipe) eventId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['action', 'reason', 'remediationReference']);
    if (body.action !== 'REPLAY')
      throw new BadRequestException('Only REPLAY recovery is supported');
    return this.recovery.request(
      this.actor(request),
      'TENANT',
      tenantId,
      eventId,
      this.text(body.reason, 'reason'),
      this.text(body.remediationReference, 'remediationReference'),
      key,
    );
  }

  @Post('platform/operations/outbox/events/:eventId/recovery-cases')
  @UseGuards(CsrfGuard)
  platformRequest(
    @Req() request: Request,
    @Param('eventId', ParseUUIDPipe) eventId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['action', 'reason', 'remediationReference']);
    if (body.action !== 'REPLAY')
      throw new BadRequestException('Only REPLAY recovery is supported');
    return this.recovery.request(
      this.actor(request),
      'PLATFORM',
      loadPlatformScopeId(),
      eventId,
      this.text(body.reason, 'reason'),
      this.text(body.remediationReference, 'remediationReference'),
      key,
    );
  }

  @Post('tenants/:tenantId/operations/outbox/events/:eventId/recovery-cases/:caseId/approve')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  tenantDecide(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('caseId', ParseUUIDPipe) caseId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['caseVersion', 'decision', 'reason']);
    return this.recovery.decide(
      this.actor(request),
      'TENANT',
      tenantId,
      caseId,
      this.version(body.caseVersion),
      this.decision(body.decision),
      this.text(body.reason, 'reason'),
      key,
    );
  }

  @Post('platform/operations/outbox/events/:eventId/recovery-cases/:caseId/approve')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  platformDecide(
    @Req() request: Request,
    @Param('caseId', ParseUUIDPipe) caseId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['caseVersion', 'decision', 'reason']);
    return this.recovery.decide(
      this.actor(request),
      'PLATFORM',
      loadPlatformScopeId(),
      caseId,
      this.version(body.caseVersion),
      this.decision(body.decision),
      this.text(body.reason, 'reason'),
      key,
    );
  }

  @Post('tenants/:tenantId/operations/outbox/events/:eventId/recovery-cases/:caseId/execute')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  tenantExecute(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('caseId', ParseUUIDPipe) caseId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['caseVersion']);
    return this.recovery.execute(
      this.actor(request),
      'TENANT',
      tenantId,
      caseId,
      this.version(body.caseVersion),
      key,
    );
  }

  @Post('platform/operations/outbox/events/:eventId/recovery-cases/:caseId/execute')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  platformExecute(
    @Req() request: Request,
    @Param('caseId', ParseUUIDPipe) caseId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['caseVersion']);
    return this.recovery.execute(
      this.actor(request),
      'PLATFORM',
      loadPlatformScopeId(),
      caseId,
      this.version(body.caseVersion),
      key,
    );
  }

  @Post('tenants/:tenantId/operations/outbox/events/:eventId/recovery-cases/:caseId/revoke')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  tenantRevoke(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('caseId', ParseUUIDPipe) caseId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['caseVersion', 'reason']);
    return this.recovery.revoke(
      this.actor(request),
      'TENANT',
      tenantId,
      caseId,
      this.version(body.caseVersion),
      this.text(body.reason, 'reason'),
      key,
    );
  }

  @Post('platform/operations/outbox/events/:eventId/recovery-cases/:caseId/revoke')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  platformRevoke(
    @Req() request: Request,
    @Param('caseId', ParseUUIDPipe) caseId: string,
    @Headers('idempotency-key') key: string | undefined,
    @Body() body: Record<string, unknown>,
  ) {
    this.assertKeys(body, ['caseVersion', 'reason']);
    return this.recovery.revoke(
      this.actor(request),
      'PLATFORM',
      loadPlatformScopeId(),
      caseId,
      this.version(body.caseVersion),
      this.text(body.reason, 'reason'),
      key,
    );
  }

  private actor(request: Request): string {
    if (!request.principalId) throw new BadRequestException('Principal is unavailable');
    return request.principalId;
  }

  private assertKeys(body: Record<string, unknown>, allowed: string[]) {
    if (!body || Object.keys(body).some((key) => !allowed.includes(key))) {
      throw new BadRequestException('The request contains an unsupported field');
    }
  }

  private text(value: unknown, name: string): string {
    if (typeof value !== 'string') throw new BadRequestException(`${name} is invalid`);
    return value;
  }

  private version(value: unknown): number {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
      throw new BadRequestException('caseVersion is invalid');
    }
    return value;
  }

  private decision(value: unknown): 'APPROVE' | 'REJECT' {
    if (value !== 'APPROVE' && value !== 'REJECT') {
      throw new BadRequestException('decision must be APPROVE or REJECT');
    }
    return value;
  }
}

function loadPlatformScopeId(): string {
  return loadConfig().platformScopeId;
}
