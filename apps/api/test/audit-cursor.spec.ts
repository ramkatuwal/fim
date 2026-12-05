import { afterEach, describe, expect, it, vi } from 'vitest';
import { decodeAuditCursor, encodeAuditCursor } from '../src/domains/audit/audit-cursor.js';

const key = '11'.repeat(32);
const context = {
  scopeKind: 'TENANT' as const,
  scopeId: '00000000-0000-4000-8000-000000000001',
  principalId: '00000000-0000-4000-8000-000000000002',
  limit: 25,
  eventType: 'workspace.updated',
};

describe('audit keyset cursor', () => {
  afterEach(() => vi.useRealTimers());

  it('round-trips the sequence and binds scope, principal, filter, limit, and order', () => {
    const cursor = encodeAuditCursor(context, '184467', key);
    expect(cursor).not.toContain(context.scopeId);
    expect(cursor).not.toContain(context.principalId);
    expect(decodeAuditCursor(cursor, context, key)).toBe('184467');
    expect(() =>
      decodeAuditCursor(cursor, { ...context, principalId: 'other-principal' }, key),
    ).toThrow();
    expect(() => decodeAuditCursor(cursor, { ...context, scopeId: 'other-tenant' }, key)).toThrow();
    expect(() => decodeAuditCursor(cursor, { ...context, limit: 24 }, key)).toThrow();
    expect(() =>
      decodeAuditCursor(cursor, { ...context, eventType: 'tenant.created' }, key),
    ).toThrow();
  });

  it('rejects tampering, malformed encodings, and signature changes', () => {
    const cursor = encodeAuditCursor(context, '7', key);
    const replacement = `${cursor.slice(0, 4)}${cursor[4] === 'A' ? 'B' : 'A'}${cursor.slice(5)}`;
    expect(() => decodeAuditCursor(replacement, context, key)).toThrow();
    expect(() => decodeAuditCursor(cursor, context, '22'.repeat(32))).toThrow();
    expect(() => decodeAuditCursor('not-a-cursor', context, key)).toThrow();
  });

  it('expires authenticated cursors after the documented 15-minute window', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-11-21T00:00:00.000Z'));
    const cursor = encodeAuditCursor(context, '7', key);
    vi.advanceTimersByTime(15 * 60 * 1000);
    expect(() => decodeAuditCursor(cursor, context, key)).toThrow();
  });
});
