import { describe, expect, it } from 'vitest';
import { parseTrustedProxyCidrs } from '../src/config.js';

describe('trusted proxy configuration', () => {
  it('accepts explicit IPv4 and IPv6 proxy addresses or networks', () => {
    expect(parseTrustedProxyCidrs('127.0.0.1,10.12.0.0/16,2001:db8::/48')).toEqual([
      '127.0.0.1',
      '10.12.0.0/16',
      '2001:db8::/48',
    ]);
    expect(parseTrustedProxyCidrs('')).toEqual([]);
  });

  it.each(['localhost', '0.0.0.0/0', '2001:db8::/129', '10.0.0.0/8,'])(
    'rejects unsafe or malformed proxy entry %s',
    (value) => {
      expect(() => parseTrustedProxyCidrs(value)).toThrow();
    },
  );
});
