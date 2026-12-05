import { describe, expect, it } from 'vitest';
import { resolveDeliveryActivation } from './activation.js';

describe('delivery activation configuration', () => {
  it('defaults a missing setting to disabled', () => {
    expect(resolveDeliveryActivation(undefined)).toEqual({ state: 'disabled' });
  });

  it('accepts only literal true to enable delivery', () => {
    expect(resolveDeliveryActivation('true')).toEqual({ state: 'enabled' });
  });

  it('treats explicit false as disabled', () => {
    expect(resolveDeliveryActivation('false')).toEqual({ state: 'disabled' });
  });

  it.each(['TRUE', 'True', '1', 'yes', ' true', 'true ', '', 'false\n'])(
    'fails closed for invalid value %j',
    (value) => {
      expect(resolveDeliveryActivation(value)).toEqual({
        state: 'invalid',
        reason: 'FIM_OUTBOX_DELIVERY_ENABLED must be exactly true or false',
      });
    },
  );
});
