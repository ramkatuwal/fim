import { describe, expect, it } from 'vitest';
import { RateLimitService } from '../src/infrastructure/rate-limit.service.js';

describe('RateLimitService', () => {
  it('allows the configured count and returns a bounded Retry-After until the window resets', () => {
    const limits = new RateLimitService();
    expect(limits.consume('principal-a', 2, 60_000, 1_000)).toBeUndefined();
    expect(limits.consume('principal-a', 2, 60_000, 1_001)).toBeUndefined();
    expect(limits.consume('principal-a', 2, 60_000, 1_500)).toBe('60');
    expect(limits.consume('principal-a', 2, 60_000, 61_000)).toBeUndefined();
  });

  it('keeps independent principals in independent windows', () => {
    const limits = new RateLimitService();
    expect(limits.consume('principal-a', 1, 60_000, 1_000)).toBeUndefined();
    expect(limits.consume('principal-b', 1, 60_000, 1_000)).toBeUndefined();
    expect(limits.consume('principal-a', 1, 60_000, 1_001)).toBe('60');
  });

  it('admits exactly the configured number under a burst of concurrent callers', () => {
    const limits = new RateLimitService();
    const decisions = Array.from({ length: 80 }, (_, index) =>
      limits.consume('principal-burst', 30, 60_000, 10_000 + index),
    );
    expect(decisions.filter((decision) => decision === undefined)).toHaveLength(30);
    expect(decisions.filter((decision) => decision !== undefined)).toHaveLength(50);
    expect(decisions[30]).toBe('60');
  });
});
