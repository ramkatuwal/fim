import { randomUUID } from 'node:crypto';
import { Injectable, type OnModuleDestroy } from '@nestjs/common';
import { Pool, type PoolClient, type QueryResult, type QueryResultRow } from 'pg';
import { loadConfig } from '../config.js';

const domainRoles = {
  identity: 'fm_d01_runtime',
  access: 'fm_d02_runtime',
  geospatial: 'fm_d03_runtime',
  physical: 'fm_d04_runtime',
  fiber: 'fm_d05_runtime',
  audit: 'fm_d11_read_runtime',
  platform: 'fm_d12_runtime',
  outboxRecovery: 'fm_infra_recovery_runtime',
} as const;

export type DomainRole = keyof typeof domainRoles;
export type TransactionIsolation = 'READ COMMITTED' | 'REPEATABLE READ' | 'SERIALIZABLE';

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private readonly pool: Pool;

  constructor() {
    this.pool = new Pool({
      connectionString: loadConfig().databaseUrl,
      max: Number(process.env.DB_POOL_MAX ?? '10'),
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
      application_name: 'fibermap-api',
    });
    this.pool.on('error', () => undefined);
  }

  async query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    values: readonly unknown[] = [],
  ): Promise<QueryResult<T>> {
    return this.pool.query<T>(text, [...values]);
  }

  async transaction<T>(
    work: (client: PoolClient) => Promise<T>,
    isolationLevel: TransactionIsolation = 'READ COMMITTED',
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      if (isolationLevel !== 'READ COMMITTED') {
        await client.query(`SET TRANSACTION ISOLATION LEVEL ${isolationLevel}`);
      }
      const result = await work(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // The original transaction error is the actionable failure.
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async withRole<T>(client: PoolClient, role: DomainRole, work: () => Promise<T>): Promise<T> {
    const roleName = domainRoles[role];
    await client.query(`SET LOCAL ROLE ${roleName}`);
    // SET LOCAL ROLE is automatically reverted by the transaction's COMMIT/ROLLBACK.
    // Avoid issuing RESET ROLE in an aborted transaction, which would hide the originating error.
    return work();
  }

  async setRequestContext(
    client: PoolClient,
    principalId: string,
    tenantId?: string,
  ): Promise<void> {
    await client.query("SELECT set_config('app.principal_id', $1, true)", [principalId]);
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId ?? '']);
    await client.query("SELECT set_config('app.platform_scope_id', '', true)");
    await client.query("SELECT set_config('app.operation_id', $1, true)", [randomUUID()]);
  }

  async setPlatformRequestContext(
    client: PoolClient,
    principalId: string,
    platformScopeId: string,
  ) {
    await this.setRequestContext(client, principalId);
    await client.query("SELECT set_config('app.platform_scope_id', $1, true)", [platformScopeId]);
  }

  async health(): Promise<boolean> {
    try {
      await this.pool.query('SELECT 1');
      return true;
    } catch {
      return false;
    }
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }
}
