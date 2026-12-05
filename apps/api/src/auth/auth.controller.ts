import { timingSafeEqual } from 'node:crypto';
import { BadRequestException, Controller, Get, Post, Req, Res, UseGuards } from '@nestjs/common';
import {
  ApiBody,
  ApiConsumes,
  ApiCookieAuth,
  ApiHeader,
  ApiOperation,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import { parseCookie, stringifySetCookie } from 'cookie';
import type { Request, Response } from 'express';
import { ApiErrorResponses, CsrfTokenResponseSchema } from '../common/openapi.schemas.js';
import { loadConfig } from '../config.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { OidcService } from '../infrastructure/oidc.service.js';
import { CsrfGuard, SESSION_COOKIE, SessionGuard } from '../infrastructure/session.guard.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { SessionService } from '../infrastructure/session.service.js';

const OIDC_STATE_COOKIE = '__Host-fm_oidc_state';

function secureCookieOptions(maxAge: number) {
  return { httpOnly: true, secure: true, sameSite: 'lax' as const, path: '/', maxAge };
}

function setCookie(name: string, value: string, maxAge: number): string {
  return stringifySetCookie({ name, value, ...secureCookieOptions(maxAge) });
}

function stateMatches(cookieState: string | undefined, queryState: string | undefined): boolean {
  if (!cookieState || !queryState) return false;
  const a = Buffer.from(cookieState);
  const b = Buffer.from(queryState);
  return a.length === b.length && timingSafeEqual(a, b);
}

@Controller('auth')
@ApiTags('Authentication')
export class AuthController {
  constructor(
    private readonly oidc: OidcService,
    private readonly sessions: SessionService,
  ) {}

  @Get('login')
  @ApiOperation({ summary: 'Start the fixed-issuer OIDC authorization-code flow with PKCE.' })
  @ApiResponse({
    status: 302,
    description: 'Redirects to the configured OIDC authorization endpoint.',
  })
  @ApiErrorResponses(429, 500, 503)
  async login(@Res() response: Response): Promise<void> {
    const { state, authorizationUrl } = await this.oidc.beginLogin();
    response.setHeader('Set-Cookie', setCookie(OIDC_STATE_COOKIE, state, 300));
    response.redirect(302, authorizationUrl.toString());
  }

  @Get('callback')
  @ApiOperation({ summary: 'Complete the OIDC callback after protocol and signature validation.' })
  @ApiResponse({
    status: 303,
    description: 'Creates the BFF session and redirects to the application.',
  })
  @ApiErrorResponses(400, 401, 429, 500, 503)
  async callback(@Req() request: Request, @Res() response: Response): Promise<void> {
    const query = new URL(request.originalUrl, loadConfig().appBaseUrl).searchParams;
    const states = query.getAll('state');
    const code = query.getAll('code');
    const stateCookie = parseCookie(request.headers.cookie ?? '')[OIDC_STATE_COOKIE];
    const state = states.length === 1 ? states[0] : undefined;
    if (!state || !stateMatches(stateCookie, state) || code.length !== 1 || !code[0]) {
      response.setHeader('Set-Cookie', setCookie(OIDC_STATE_COOKIE, '', 0));
      throw new BadRequestException('The sign-in response is invalid');
    }

    const callbackUrl = new URL(loadConfig().oidcRedirectUri);
    callbackUrl.search = query.toString();
    try {
      const completed = await this.oidc.completeLogin(callbackUrl, state, request.correlationId);
      response.setHeader('Set-Cookie', [
        setCookie(OIDC_STATE_COOKIE, '', 0),
        setCookie(SESSION_COOKIE, completed.sessionId, 12 * 60 * 60),
      ]);
      response.redirect(303, '/');
    } catch (error) {
      response.setHeader('Set-Cookie', setCookie(OIDC_STATE_COOKIE, '', 0));
      throw error;
    }
  }

  @Post('logout')
  @UseGuards(SessionGuard, CsrfGuard)
  @ApiCookieAuth('session')
  @ApiOperation({ summary: 'Revoke the current BFF session and start OIDC logout.' })
  @ApiHeader({
    name: 'Origin',
    required: true,
    description: 'Must match the configured same-origin application URL.',
  })
  @ApiConsumes('application/x-www-form-urlencoded')
  @ApiBody({
    required: true,
    schema: {
      type: 'object',
      required: ['csrfToken'],
      properties: { csrfToken: { type: 'string' } },
      additionalProperties: false,
    },
  })
  @ApiResponse({
    status: 303,
    description: 'Revokes the session and redirects to the configured OIDC end-session endpoint.',
  })
  @ApiErrorResponses(400, 401, 413, 429, 500, 503)
  async logout(@Req() request: Request, @Res() response: Response): Promise<void> {
    const sessionId = parseCookie(request.headers.cookie ?? '')[SESSION_COOKIE];
    if (sessionId) await this.sessions.revoke(sessionId);
    const logoutUrl = await this.oidc.buildLogoutUrl();
    response.setHeader('Set-Cookie', setCookie(SESSION_COOKIE, '', 0));
    response.redirect(303, logoutUrl.toString());
  }
}

@Controller('api/v1')
@UseGuards(SessionGuard)
@ApiTags('Session')
@ApiCookieAuth('session')
export class SessionController {
  @Get('session/csrf')
  @ApiOperation({ summary: 'Return the synchronizer CSRF token for the current session.' })
  @ApiResponse({ status: 200, type: CsrfTokenResponseSchema })
  @ApiErrorResponses(401, 429, 500, 503)
  csrf(@Req() request: Request): { token: string } {
    return { token: request.csrfToken ?? '' };
  }
}
