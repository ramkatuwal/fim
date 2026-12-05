import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  Logger,
  NotFoundException,
  PreconditionFailedException,
  ServiceUnavailableException,
  UnauthorizedException,
  UnprocessableEntityException,
} from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import { ApiExceptionFilter } from '../src/common/api-exception.filter.js';

function capture(exception: unknown) {
  const response = {
    status: vi.fn().mockReturnThis(),
    json: vi.fn(),
  };
  const request = { correlationId: 'test-correlation-id', method: 'GET', path: '/test' };
  const host = {
    switchToHttp: () => ({
      getRequest: () => request,
      getResponse: () => response,
    }),
  };
  new ApiExceptionFilter().catch(exception, host as never);
  return response;
}

describe('API error envelope status mapping', () => {
  it.each([
    [400, new BadRequestException('malformed request')],
    [401, new UnauthorizedException('private detail')],
    [403, new ForbiddenException('private detail')],
    [404, new NotFoundException('private detail')],
    [409, new ConflictException('private detail')],
    [412, new PreconditionFailedException('private detail')],
    [413, new HttpException('private detail', 413)],
    [422, new UnprocessableEntityException('private detail')],
    [428, new HttpException('private detail', 428)],
    [429, new HttpException('private detail', 429)],
    [503, new ServiceUnavailableException('private detail')],
  ])('returns the redacted contract envelope for HTTP %i', (status, exception) => {
    const response = capture(exception);
    expect(response.status).toHaveBeenCalledWith(status);
    expect(response.json).toHaveBeenCalledWith({
      code: `HTTP_${status}`,
      message: status >= 500 ? 'The request could not be completed.' : 'The request was rejected.',
      correlationId: 'test-correlation-id',
    });
    expect(JSON.stringify(response.json.mock.calls)).not.toContain('private detail');
  });

  it('maps database constraint failures without returning SQL details', () => {
    const databaseError = Object.assign(new Error('permission denied on access.tenant'), {
      code: '23514',
    });
    const response = capture(databaseError);
    expect(response.status).toHaveBeenCalledWith(422);
    expect(response.json).toHaveBeenCalledWith({
      code: 'DATABASE_422',
      message: 'The request was rejected.',
      correlationId: 'test-correlation-id',
    });
    expect(JSON.stringify(response.json.mock.calls)).not.toContain('access.tenant');
  });

  it('never logs credentials, cookies, session identifiers, or raw exception text', () => {
    const logger = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    try {
      const response = {
        status: vi.fn().mockReturnThis(),
        json: vi.fn(),
      };
      const request = {
        correlationId: 'correlation-safe-id',
        method: 'GET',
        path: '/api/v1/me',
        headers: {
          authorization: 'Bearer super-secret-token',
          cookie: '__Host-fm_session=session-secret-value',
          'x-csrf-token': 'csrf-secret-value',
        },
      };
      const host = {
        switchToHttp: () => ({
          getRequest: () => request,
          getResponse: () => response,
        }),
      };
      new ApiExceptionFilter().catch(
        new Error('database password=super-secret-token session=session-secret-value'),
        host as never,
      );
      const logged = JSON.stringify(logger.mock.calls);
      expect(logged).not.toMatch(
        /super-secret-token|session-secret-value|csrf-secret-value|Bearer/,
      );
      expect(logged).toContain('correlation-safe-id');
    } finally {
      logger.mockRestore();
    }
  });

  it('redacts unexpected internal errors as a 500 envelope', () => {
    const response = capture(new Error('secret SQL and stack detail'));
    expect(response.status).toHaveBeenCalledWith(500);
    expect(response.json).toHaveBeenCalledWith({
      code: 'DATABASE_500',
      message: 'The request could not be completed.',
      correlationId: 'test-correlation-id',
    });
    expect(JSON.stringify(response.json.mock.calls)).not.toContain('secret SQL');
  });
});
