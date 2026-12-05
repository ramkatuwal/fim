export type DeliveryActivation =
  | { state: 'enabled' }
  | { state: 'disabled' }
  | { state: 'invalid'; reason: string };

/** Fail closed: only the literal string "true" enables delivery. */
export function resolveDeliveryActivation(value: string | undefined): DeliveryActivation {
  if (value === 'true') return { state: 'enabled' };
  if (value === undefined || value === 'false') return { state: 'disabled' };
  return { state: 'invalid', reason: 'FIM_OUTBOX_DELIVERY_ENABLED must be exactly true or false' };
}
