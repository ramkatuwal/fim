import { Injectable } from '@nestjs/common';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from '../../infrastructure/database.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { AccessService } from '../access/access.service.js';

@Injectable()
export class PlatformService {
  constructor(
    private readonly database: DatabaseService,
    private readonly access: AccessService,
  ) {}

  async readStatus(principalId: string) {
    return this.access.withPlatformOperatorAccess(principalId, async (client) => {
      const result = await this.database.withRole(client, 'platform', () =>
        client.query<{
          active_worker_count: string;
          pending_count: string;
          leased_count: string;
          dead_letter_count: string;
        }>('SELECT * FROM infra.read_worker_status()'),
      );
      const status = result.rows[0];
      return {
        api: 'ready',
        database: 'ready',
        worker: Number(status.active_worker_count) > 0 ? 'ready' : 'unavailable',
        activeWorkerCount: Number(status.active_worker_count),
        outbox: {
          pendingCount: Number(status.pending_count),
          leasedCount: Number(status.leased_count),
          deadLetterCount: Number(status.dead_letter_count),
        },
        buildVersion: process.env.BUILD_VERSION ?? 'local',
      };
    });
  }
}
