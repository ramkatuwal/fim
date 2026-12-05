import { Injectable, type OnModuleInit, UnauthorizedException } from '@nestjs/common';
import canonicalize from 'canonicalize';
import type { PoolClient } from 'pg';
import { loadConfig } from '../../config.js';
// Nest requires the provider class value as its reflected constructor injection token.
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from '../../infrastructure/database.service.js';

export interface PrincipalIdentity {
  readonly id: string;
  readonly displayName?: string;
}

@Injectable()
export class IdentityService implements OnModuleInit {
  constructor(private readonly database: DatabaseService) {}

  async onModuleInit(): Promise<void> {
    const { platformScopeId } = loadConfig();
    await this.database.transaction(async (client) => {
      await this.database.withRole(client, 'identity', async () => {
        await client.query('SELECT audit.initialize_platform_scope($1::uuid)', [platformScopeId]);
      });
    });
  }

  async resolveOidcPrincipal(
    issuer: string,
    subject: string,
    displayName: string | undefined,
    requestId: string,
  ): Promise<PrincipalIdentity> {
    if (!subject || Buffer.byteLength(subject, 'utf8') > 512) throw new UnauthorizedException();
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        const result = await client.query<{
          id: string;
          status: string;
          display_name: string | null;
        }>(
          `SELECT id, status, display_name FROM identity.principal
           WHERE issuer = $1 AND subject = $2 FOR UPDATE`,
          [issuer, subject],
        );
        let principal = result.rows[0];
        if (principal?.status === 'DISABLED')
          throw new UnauthorizedException('Principal is disabled');

        if (!principal) {
          const inserted = await client.query<{
            id: string;
            status: string;
            display_name: string | null;
          }>(
            `INSERT INTO identity.principal(issuer, subject, display_name)
             VALUES ($1, $2, $3) RETURNING id, status, display_name`,
            [issuer, subject, displayName?.slice(0, 200) ?? null],
          );
          principal = inserted.rows[0];
          const event = canonicalize({
            actorRef: `principal:${principal.id}`,
            eventType: 'principal.created',
            objectRef: `principal:${principal.id}`,
            requestId,
            schemaVersion: 1,
          });
          if (!event) throw new Error('Could not canonicalize principal audit event');
          await client.query(
            `SELECT * FROM audit.append_event(
              'PLATFORM', $1::uuid, 'principal.created', 1, $2, $3, $4, $5::bytea
            )`,
            [
              loadConfig().platformScopeId,
              `principal:${principal.id}`,
              `principal:${principal.id}`,
              requestId,
              Buffer.from(event, 'utf8'),
            ],
          );
        }

        if (principal.status !== 'ACTIVE') throw new UnauthorizedException('Principal is disabled');
        return { id: principal.id, displayName: principal.display_name ?? undefined };
      }),
    );
  }

  async readActivePrincipal(principalId: string): Promise<PrincipalIdentity | null> {
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        const result = await client.query<{
          id: string;
          status: string;
          display_name: string | null;
        }>('SELECT id, status, display_name FROM identity.principal WHERE id = $1::uuid', [
          principalId,
        ]);
        const row = result.rows[0];
        if (row?.status !== 'ACTIVE') return null;
        return { id: row.id, displayName: row.display_name ?? undefined };
      }),
    );
  }

  async isActiveInTransaction(client: PoolClient, principalId: string): Promise<boolean> {
    return this.database.withRole(client, 'identity', async () => {
      const result = await client.query<{ status: string }>(
        'SELECT status FROM identity.principal WHERE id = $1::uuid FOR SHARE',
        [principalId],
      );
      return result.rows[0]?.status === 'ACTIVE';
    });
  }
}
