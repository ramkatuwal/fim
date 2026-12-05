import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { UnprocessableEntityException } from '@nestjs/common';

export type AuditScopeKind = 'TENANT' | 'PLATFORM';
export const AUDIT_CURSOR_TTL_SECONDS = 15 * 60;

export interface AuditCursorContext {
  readonly scopeKind: AuditScopeKind;
  readonly scopeId: string;
  readonly principalId: string;
  readonly limit: number;
  readonly eventType?: string;
}

interface AuditCursorPayload {
  readonly schema: 'fibermap.audit-cursor.v1';
  readonly scopeKind: AuditScopeKind;
  readonly scopeId: string;
  readonly principalId: string;
  readonly limit: number;
  readonly eventType: string | null;
  readonly order: 'sequence:asc';
  readonly afterSequence: string;
  readonly expiresAt: number;
}

function cursorKey(hexKey: string): Buffer {
  if (!/^[a-fA-F0-9]{64}$/.test(hexKey)) throw new Error('Audit cursor encryption key is invalid');
  return Buffer.from(hexKey, 'hex');
}

function invalidCursor(): never {
  throw new UnprocessableEntityException('Audit cursor is invalid for this request');
}

export function encodeAuditCursor(
  context: AuditCursorContext,
  afterSequence: string,
  hmacKey: string,
): string {
  if (!/^\d+$/.test(afterSequence) || BigInt(afterSequence) < 1n) {
    throw new Error('Audit cursor sequence is invalid');
  }
  const payload: AuditCursorPayload = {
    schema: 'fibermap.audit-cursor.v1',
    scopeKind: context.scopeKind,
    scopeId: context.scopeId,
    principalId: context.principalId,
    limit: context.limit,
    eventType: context.eventType ?? null,
    order: 'sequence:asc',
    afterSequence,
    expiresAt: Math.floor(Date.now() / 1000) + AUDIT_CURSOR_TTL_SECONDS,
  };
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', cursorKey(hmacKey), iv);
  cipher.setAAD(Buffer.from('fibermap-audit-cursor-v1', 'utf8'));
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final(),
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url');
}

export function decodeAuditCursor(
  cursor: string,
  expected: AuditCursorContext,
  hmacKey: string,
): string {
  if (cursor.length > 2048 || !/^[A-Za-z0-9_-]+$/.test(cursor)) {
    return invalidCursor();
  }
  let bytes: Buffer;
  let payload: unknown;
  try {
    bytes = Buffer.from(cursor, 'base64url');
    if (bytes.toString('base64url') !== cursor || bytes.length < 29) return invalidCursor();
    const decipher = createDecipheriv('aes-256-gcm', cursorKey(hmacKey), bytes.subarray(0, 12));
    decipher.setAAD(Buffer.from('fibermap-audit-cursor-v1', 'utf8'));
    decipher.setAuthTag(bytes.subarray(12, 28));
    const plaintext = Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]);
    payload = JSON.parse(plaintext.toString('utf8')) as unknown;
  } catch {
    return invalidCursor();
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return invalidCursor();
  const value = payload as Partial<AuditCursorPayload>;
  const afterSequence = value.afterSequence;
  if (
    value.schema !== 'fibermap.audit-cursor.v1' ||
    value.scopeKind !== expected.scopeKind ||
    value.scopeId !== expected.scopeId ||
    value.principalId !== expected.principalId ||
    value.limit !== expected.limit ||
    value.eventType !== (expected.eventType ?? null) ||
    value.order !== 'sequence:asc' ||
    typeof value.expiresAt !== 'number' ||
    !Number.isSafeInteger(value.expiresAt) ||
    value.expiresAt <= Math.floor(Date.now() / 1000) ||
    typeof afterSequence !== 'string' ||
    !/^\d+$/.test(afterSequence) ||
    BigInt(afterSequence) < 1n ||
    BigInt(afterSequence) > 9_223_372_036_854_775_807n
  ) {
    return invalidCursor();
  }
  return afterSequence;
}
