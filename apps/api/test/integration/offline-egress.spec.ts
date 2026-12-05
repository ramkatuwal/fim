import { describe, expect, it } from 'vitest';

describe('isolated integration network', () => {
  it('cannot establish outbound HTTPS connections', async () => {
    const outbound = fetch('https://example.com', {
      signal: AbortSignal.timeout(3000),
    }).then(
      () => true,
      () => false,
    );
    expect(await outbound).toBe(false);
  });
});
