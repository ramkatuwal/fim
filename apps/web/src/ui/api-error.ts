export interface ApiResponseMetadata {
  readonly status: number;
  readonly headers: { get(name: string): string | null };
}

export function rateLimitMessage(response: ApiResponseMetadata): string | undefined {
  if (response.status !== 429) return undefined;
  const retryAfter = response.headers.get('Retry-After');
  const seconds = retryAfter === null ? Number.NaN : Number(retryAfter);
  if (Number.isSafeInteger(seconds) && seconds > 0) {
    return `Too many requests. Try again in ${seconds} seconds.`;
  }
  return 'Too many requests. Please wait before retrying.';
}
