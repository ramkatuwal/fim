import { Controller, Get, NotFoundException, Req, UseGuards } from '@nestjs/common';
import { ApiCookieAuth, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request } from 'express';
import { ApiErrorResponses, PlatformStatusSchema } from '../../common/openapi.schemas.js';
import { SessionGuard } from '../../infrastructure/session.guard.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { PlatformService } from './platform.service.js';

@Controller('api/v1/platform')
@UseGuards(SessionGuard)
@ApiTags('Platform')
@ApiCookieAuth('session')
export class PlatformController {
  constructor(private readonly platform: PlatformService) {}

  @Get('status')
  @ApiOperation({
    summary: 'Read redacted operational status for an authorized platform operator.',
  })
  @ApiResponse({ status: 200, type: PlatformStatusSchema })
  @ApiErrorResponses(401, 404, 429, 500, 503)
  status(@Req() request: Request) {
    if (!request.principalId) throw new NotFoundException();
    return this.platform.readStatus(request.principalId);
  }
}
