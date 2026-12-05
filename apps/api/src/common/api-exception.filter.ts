import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import type { Request, Response } from 'express';

@Catch()
export class ApiExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(ApiExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();
    const databaseCode =
      typeof exception === 'object' && exception !== null && 'code' in exception
        ? (exception as { code?: unknown }).code
        : undefined;
    const databaseStatus =
      databaseCode === '23505' || databaseCode === '23503'
        ? HttpStatus.CONFLICT
        : databaseCode === '23514' || databaseCode === '22P02'
          ? HttpStatus.UNPROCESSABLE_ENTITY
          : undefined;
    const status =
      exception instanceof HttpException
        ? exception.getStatus()
        : (databaseStatus ?? HttpStatus.INTERNAL_SERVER_ERROR);
    const exceptionResponse = exception instanceof HttpException ? exception.getResponse() : null;
    const applicationCode =
      typeof exceptionResponse === 'object' &&
      exceptionResponse !== null &&
      'code' in exceptionResponse &&
      typeof exceptionResponse.code === 'string' &&
      /^[A-Z][A-Z0-9_]{1,63}$/.test(exceptionResponse.code)
        ? exceptionResponse.code
        : null;
    const code =
      applicationCode ??
      (exception instanceof HttpException ? `HTTP_${status}` : `DATABASE_${status}`);
    if (status >= 500) {
      this.logger.error({
        code,
        correlationId: request.correlationId,
        method: request.method,
        path: request.path,
      });
    }
    const body: Record<string, unknown> = {
      code,
      message: status >= 500 ? 'The request could not be completed.' : 'The request was rejected.',
      correlationId: request.correlationId ?? 'unknown',
    };
    if (
      code === 'RECOVERY_GENERATION_LIMIT' &&
      typeof exceptionResponse === 'object' &&
      exceptionResponse !== null &&
      'escalationId' in exceptionResponse &&
      typeof exceptionResponse.escalationId === 'string' &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
        exceptionResponse.escalationId,
      ) &&
      'ownerRef' in exceptionResponse &&
      exceptionResponse.ownerRef === 'infrastructure-operations' &&
      'recoveryGeneration' in exceptionResponse &&
      exceptionResponse.recoveryGeneration === 3 &&
      'attempts' in exceptionResponse &&
      typeof exceptionResponse.attempts === 'number' &&
      Number.isSafeInteger(exceptionResponse.attempts) &&
      exceptionResponse.attempts >= 0
    ) {
      body.escalationId = exceptionResponse.escalationId;
      body.ownerRef = exceptionResponse.ownerRef;
      body.recoveryGeneration = exceptionResponse.recoveryGeneration;
      body.attempts = exceptionResponse.attempts;
    }
    response.status(status).json(body);
  }
}
