import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  PreconditionFailedException,
} from '@nestjs/common';
import type { PoolClient, QueryResultRow } from 'pg';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from '../database.service.js';

type ScopeKind = 'TENANT' | 'PLATFORM';
interface JsonRow extends QueryResultRow {
  result: Record<string, unknown>;
}

@Injectable()
export class OutboxRecoveryService {
  constructor(private readonly database: DatabaseService) {}

  diagnose(principalId: string, scopeKind: ScopeKind, scopeId: string, eventId: string) {
    return this.withScope(principalId, scopeKind, scopeId, (client) =>
      this.call(client, 'infra.diagnose_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid)', [
        scopeKind,
        scopeId,
        eventId,
        principalId,
      ]),
    );
  }

  async request(
    principalId: string,
    scopeKind: ScopeKind,
    scopeId: string,
    eventId: string,
    reason: string,
    remediationReference: string,
    idempotencyKey?: string,
  ) {
    const key = this.requireIdempotencyKey(idempotencyKey);
    const result = await this.withScope(principalId, scopeKind, scopeId, (client) =>
      this.call(client, 'infra.request_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        scopeKind,
        scopeId,
        eventId,
        principalId,
        reason,
        remediationReference,
        key,
      ]),
    );
    if (result.outcome === 'ESCALATED' && result.errorCode === 'RECOVERY_GENERATION_LIMIT') {
      throw new ConflictException({
        statusCode: 409,
        error: 'Conflict',
        code: 'RECOVERY_GENERATION_LIMIT',
        message: 'Recovery is exhausted; an infrastructure-operations escalation was recorded.',
        escalationId: result.escalationId,
        ownerRef: result.ownerRef,
        recoveryGeneration: result.recoveryGeneration,
        attempts: result.attempts,
      });
    }
    return result;
  }

  decide(
    principalId: string,
    scopeKind: ScopeKind,
    scopeId: string,
    caseId: string,
    caseVersion: number,
    decision: 'APPROVE' | 'REJECT',
    reason: string,
    idempotencyKey?: string,
  ) {
    const key = this.requireIdempotencyKey(idempotencyKey);
    return this.withScope(principalId, scopeKind, scopeId, (client) =>
      this.call(client, 'infra.decide_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8)', [
        scopeKind,
        scopeId,
        caseId,
        principalId,
        caseVersion,
        decision,
        reason,
        key,
      ]),
    );
  }

  execute(
    principalId: string,
    scopeKind: ScopeKind,
    scopeId: string,
    caseId: string,
    caseVersion: number,
    idempotencyKey?: string,
  ) {
    const key = this.requireIdempotencyKey(idempotencyKey);
    return this.withScope(principalId, scopeKind, scopeId, (client) =>
      this.call(client, 'infra.execute_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)', [
        scopeKind,
        scopeId,
        caseId,
        principalId,
        caseVersion,
        key,
      ]),
    );
  }

  revoke(
    principalId: string,
    scopeKind: ScopeKind,
    scopeId: string,
    caseId: string,
    caseVersion: number,
    reason: string,
    idempotencyKey?: string,
  ) {
    const key = this.requireIdempotencyKey(idempotencyKey);
    return this.withScope(principalId, scopeKind, scopeId, (client) =>
      this.call(client, 'infra.revoke_outbox_recovery($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7)', [
        scopeKind,
        scopeId,
        caseId,
        principalId,
        caseVersion,
        reason,
        key,
      ]),
    );
  }

  private async withScope<T>(
    principalId: string,
    scopeKind: ScopeKind,
    scopeId: string,
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    try {
      return await this.database.transaction(async (client) => {
        if (scopeKind === 'TENANT') {
          await this.database.setRequestContext(client, principalId, scopeId);
        } else {
          await this.database.setPlatformRequestContext(client, principalId, scopeId);
        }
        return this.database.withRole(client, 'outboxRecovery', () => work(client));
      });
    } catch (error) {
      const code =
        typeof error === 'object' && error !== null && 'code' in error
          ? String((error as { code: unknown }).code)
          : '';
      if (code === 'PT404' || code === '42501')
        throw new NotFoundException('Recovery resource is unavailable');
      if (code === 'PT409' || code === '55P03' || code === '23505') {
        throw new ConflictException('Recovery state conflicts with the request');
      }
      if (code === 'PT412') throw new PreconditionFailedException('Recovery version is stale');
      if (code === '22023') throw new BadRequestException('Recovery request is invalid');
      throw error;
    }
  }

  private async call(client: PoolClient, functionCall: string, values: unknown[]) {
    const result = await client.query<JsonRow>(`SELECT ${functionCall} AS result`, values);
    return result.rows[0]?.result;
  }

  private requireIdempotencyKey(key: string | undefined): string {
    if (!key || key.length > 128 || key.trim() !== key) {
      throw new BadRequestException(
        'Idempotency-Key is required and must be at most 128 characters',
      );
    }
    return key;
  }
}
