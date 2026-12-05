import { Global, Injectable, Module } from '@nestjs/common';

interface RateLimitWindow {
  count: number;
  resetAt: number;
}

@Injectable()
export class RateLimitService {
  private readonly windows = new Map<string, RateLimitWindow>();

  /** Returns a Retry-After value in seconds when the request exceeds its fixed window. */
  consume(key: string, limit: number, windowMs: number, now = Date.now()): string | undefined {
    let window = this.windows.get(key);
    if (!window || window.resetAt <= now) {
      window = { count: 0, resetAt: now + windowMs };
      this.windows.set(key, window);
    }
    if (window.count >= limit) {
      return String(Math.max(1, Math.ceil((window.resetAt - now) / 1000)));
    }
    window.count += 1;
    if (this.windows.size > 10_000) {
      for (const [existingKey, existingWindow] of this.windows) {
        if (existingWindow.resetAt <= now) this.windows.delete(existingKey);
      }
    }
    return undefined;
  }
}

@Global()
@Module({
  providers: [RateLimitService],
  exports: [RateLimitService],
})
export class RateLimitModule {}
