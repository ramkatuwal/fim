import { Injectable, NotFoundException } from '@nestjs/common';
import type { PoolClient, QueryResultRow } from 'pg';
import { loadConfig } from '../../config.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from '../../infrastructure/database.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { AccessService } from '../access/access.service.js';
import { decodeAuditCursor, encodeAuditCursor } from './audit-cursor.js';

interface AuditEventRow extends QueryResultRow {
  event_id: string;
  sequence: string;
  occurred_at: Date;
  event_type: string;
  actor_ref: string;
  object_ref: string | null;
  request_id: string;
  canonical_event: string;
}

interface VerifyRow extends QueryResultRow {
  verified: boolean;
  last_verified_sequence: string;
  failure_sequence: string | null;
  failure_reason: string | null;
  head_sequence: string;
}

@Injectable()
export class AuditService {
  constructor(
    private readonly database: DatabaseService,
    private readonly access: AccessService,
  ) {}

  async listTenantEvents(
    principalId: string,
    tenantId: string,
    cursor: string | undefined,
    limit: number,
    eventType?: string,
  ) {
    return this.access.withTenantAuditAccess(principalId, tenantId, (client) =>
      this.listEvents(client, 'TENANT', tenantId, principalId, cursor, limit, eventType),
    );
  }

  async verifyTenantChain(principalId: string, tenantId: string) {
    return this.access.withTenantAuditAccess(principalId, tenantId, async (client) => {
      const result = await this.database.withRole(client, 'audit', () =>
        client.query<VerifyRow>("SELECT * FROM audit.verify_scope('TENANT', $1::uuid)", [tenantId]),
      );
      return this.toVerification(result.rows[0]);
    });
  }

  async listTenantCheckpoints(principalId: string, tenantId: string) {
    return this.access.withTenantAuditAccess(principalId, tenantId, (client) =>
      this.listCheckpoints(client, 'TENANT', tenantId),
    );
  }

  async listPlatformEvents(
    principalId: string,
    cursor: string | undefined,
    limit: number,
    eventType?: string,
  ) {
    const scopeId = loadConfig().platformScopeId;
    return this.access.withPlatformAuditAccess(principalId, (client) =>
      this.listEvents(client, 'PLATFORM', scopeId, principalId, cursor, limit, eventType),
    );
  }

  async verifyPlatformChain(principalId: string) {
    const scopeId = loadConfig().platformScopeId;
    return this.access.withPlatformAuditAccess(principalId, async (client) => {
      const result = await this.database.withRole(client, 'audit', () =>
        client.query<VerifyRow>("SELECT * FROM audit.verify_scope('PLATFORM', $1::uuid)", [
          scopeId,
        ]),
      );
      return this.toVerification(result.rows[0]);
    });
  }

  async listPlatformCheckpoints(principalId: string) {
    const scopeId = loadConfig().platformScopeId;
    return this.access.withPlatformAuditAccess(principalId, (client) =>
      this.listCheckpoints(client, 'PLATFORM', scopeId),
    );
  }

  private async listEvents(
    client: PoolClient,
    scopeKind: 'TENANT' | 'PLATFORM',
    scopeId: string,
    principalId: string,
    cursor: string | undefined,
    limit: number,
    eventType?: string,
  ) {
    const context = { scopeKind, scopeId, principalId, limit, eventType };
    const afterSequence = cursor
      ? decodeAuditCursor(cursor, context, loadConfig().oidcStateEncryptionKey)
      : '0';
    const result = await this.database.withRole(client, 'audit', () =>
      client.query<AuditEventRow>(
        `SELECT * FROM audit.list_events($1, $2::uuid, $3::uuid, $4::bigint, $5::integer, $6)`,
        [scopeKind, scopeId, principalId, afterSequence, limit, eventType ?? null],
      ),
    );
    const items = result.rows.map((row) => ({
      eventId: row.event_id,
      sequence: Number(row.sequence),
      occurredAt: row.occurred_at.toISOString(),
      eventType: row.event_type,
      actorRef: row.actor_ref,
      objectRef: row.object_ref,
      requestId: row.request_id,
      event: JSON.parse(row.canonical_event) as unknown,
    }));
    const lastSequence = result.rows.at(-1)?.sequence;
    return {
      items,
      nextCursor:
        result.rows.length === limit && lastSequence
          ? encodeAuditCursor(context, lastSequence, loadConfig().oidcStateEncryptionKey)
          : null,
    };
  }

  private async listCheckpoints(
    client: PoolClient,
    scopeKind: 'TENANT' | 'PLATFORM',
    scopeId: string,
  ) {
    const result = await this.database.withRole(client, 'audit', () =>
      client.query<{
        checkpoint_id: string;
        scope_kind: 'TENANT' | 'PLATFORM';
        scope_id: string;
        through_sequence: string;
        head_hash: Buffer;
        algorithm: string;
        key_id: string;
        signature: Buffer;
        created_at: Date;
        canonical_format_version: number;
      }>('SELECT * FROM audit.list_checkpoints($1, $2::uuid)', [scopeKind, scopeId]),
    );
    return result.rows.map((row) => ({
      checkpointId: row.checkpoint_id,
      scopeKind: row.scope_kind,
      scopeId: row.scope_id,
      throughSequence: Number(row.through_sequence),
      headHash: row.head_hash.toString('hex'),
      algorithm: row.algorithm,
      keyId: row.key_id,
      signature: row.signature.toString('base64'),
      createdAt: row.created_at.toISOString(),
      canonicalFormatVersion: row.canonical_format_version,
    }));
  }

  private toVerification(row: VerifyRow | undefined) {
    if (!row) throw new NotFoundException('Audit scope is unavailable');
    return {
      verified: row.verified,
      lastVerifiedSequence: Number(row.last_verified_sequence),
      failureSequence: row.failure_sequence === null ? null : Number(row.failure_sequence),
      failureReason: row.failure_reason,
      headSequence: Number(row.head_sequence),
    };
  }
}
