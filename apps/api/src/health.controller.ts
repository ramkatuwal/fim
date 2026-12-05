import { Controller, Get, ServiceUnavailableException } from '@nestjs/common';
import { ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import { ApiErrorResponses, HealthResponseSchema } from './common/openapi.schemas.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from './infrastructure/database.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { OidcService } from './infrastructure/oidc.service.js';

@Controller('health')
@ApiTags('Health')
export class HealthController {
  constructor(
    private readonly database: DatabaseService,
    private readonly oidc: OidcService,
  ) {}

  @Get('live')
  @ApiOperation({ summary: 'Check process liveness.' })
  @ApiResponse({ status: 200, type: HealthResponseSchema })
  live(): { status: 'ok' } {
    return { status: 'ok' };
  }

  @Get('ready')
  @ApiOperation({ summary: 'Check API, database, and OIDC readiness.' })
  @ApiResponse({ status: 200, type: HealthResponseSchema })
  @ApiErrorResponses(503)
  async ready(): Promise<{ status: 'ok' }> {
    const [databaseReady, oidcReady] = await Promise.all([
      this.database.health(),
      this.oidc.isAvailable(),
    ]);
    if (!databaseReady || !oidcReady) {
      throw new ServiceUnavailableException('Service is not ready');
    }
    return { status: 'ok' };
  }
}
