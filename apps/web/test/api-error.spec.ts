import { describe, expect, it } from 'vitest';
import { rateLimitMessage } from '../src/ui/api-error.js';

describe('rate-limit response handling', () => {
  it('shows the server retry interval without automatically retrying the request', () => {
    expect(rateLimitMessage({ status: 429, headers: new Headers({ 'Retry-After': '17' }) })).toBe(
      'Too many requests. Try again in 17 seconds.',
    );
  });

  it('provides a safe fallback when Retry-After is absent or malformed', () => {
    expect(rateLimitMessage({ status: 429, headers: new Headers() })).toBe(
      'Too many requests. Please wait before retrying.',
    );
    expect(rateLimitMessage({ status: 429, headers: new Headers({ 'Retry-After': '0' }) })).toBe(
      'Too many requests. Please wait before retrying.',
    );
  });

  it('does not alter other API error handling', () => {
    expect(rateLimitMessage({ status: 404, headers: new Headers({ 'Retry-After': '17' }) })).toBe(
      undefined,
    );
  });
});
