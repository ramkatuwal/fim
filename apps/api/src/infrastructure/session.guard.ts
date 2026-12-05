import { timingSafeEqual } from 'node:crypto';
import {
  type CanActivate,
  type ExecutionContext,
  HttpException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { parseCookie } from 'cookie';
import type { Request } from 'express';
import { loadConfig } from '../config.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { RateLimitService } from './rate-limit.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { SessionService } from './session.service.js';

export const SESSION_COOKIE = '__Host-fm_session';

@Injectable()
export class SessionGuard implements CanActivate {
  private readonly rateLimitsConfig = loadConfig();

  constructor(
    private readonly sessions: SessionService,
    private readonly rateLimits: RateLimitService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<Request>();
    const sessionId = parseCookie(request.headers.cookie ?? '')[SESSION_COOKIE];
    if (!sessionId) throw new UnauthorizedException();
    const session = await this.sessions.resolve(sessionId);
    if (!session) throw new UnauthorizedException();
    const totalRetryAfter = this.rateLimits.consume(
      `api:${session.principalId}`,
      this.rateLimitsConfig.rateLimitApiPerMinute,
      60_000,
    );
    if (totalRetryAfter !== undefined) {
      request.res?.setHeader('Retry-After', totalRetryAfter);
      throw new HttpException('Too many requests', 429);
    }
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) {
      const writeRetryAfter = this.rateLimits.consume(
        `write:${session.principalId}`,
        this.rateLimitsConfig.rateLimitWritePerMinute,
        60_000,
      );
      if (writeRetryAfter !== undefined) {
        request.res?.setHeader('Retry-After', writeRetryAfter);
        throw new HttpException('Too many requests', 429);
      }
    }
    request.principalId = session.principalId;
    request.csrfDigest = session.csrfDigest;
    request.csrfToken = session.csrfToken;
    return true;
  }
}

@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(private readonly sessions: SessionService) {}

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();
    const expectedOrigin = new URL(loadConfig().appBaseUrl).origin;
    if (request.get('origin') !== expectedOrigin || !request.csrfDigest) {
      throw new UnauthorizedException('CSRF validation failed');
    }
    const bodyToken =
      typeof request.body?.csrfToken === 'string' ? request.body.csrfToken : undefined;
    const token = request.get('x-csrf-token') ?? bodyToken;
    const expectedToken = request.csrfToken;
    const tokenMatches =
      typeof token === 'string' &&
      typeof expectedToken === 'string' &&
      token.length === expectedToken.length &&
      timingSafeEqual(Buffer.from(token), Buffer.from(expectedToken));
    if (
      !tokenMatches ||
      !this.sessions.verifyCsrf(token, {
        principalId: request.principalId ?? '',
        csrfDigest: request.csrfDigest,
        csrfToken: request.csrfToken ?? '',
      })
    ) {
      throw new UnauthorizedException('CSRF validation failed');
    }
    return true;
  }
}
