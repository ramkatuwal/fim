import 'reflect-metadata';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import type { ErrorRequestHandler, RequestHandler } from 'express';
import helmet from 'helmet';
import { AppModule } from './app.module.js';
import { ApiExceptionFilter } from './common/api-exception.filter.js';
import { correlationMiddleware } from './common/correlation.middleware.js';
import { loadConfig } from './config.js';
import { RateLimitService } from './infrastructure/rate-limit.service.js';

async function bootstrap(): Promise<void> {
  const config = loadConfig();
  const httpsOptions =
    config.tlsCertFile && config.tlsKeyFile
      ? {
          cert: readFileSync(config.tlsCertFile),
          key: readFileSync(config.tlsKeyFile),
        }
      : undefined;
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    logger: ['error', 'warn', 'log'],
    bodyParser: false,
    ...(httpsOptions ? { httpsOptions } : {}),
  });
  app.set('trust proxy', config.trustedProxyCidrs.length > 0 ? config.trustedProxyCidrs : false);
  const rateLimits = app.get(RateLimitService);
  const createCspNonce: RequestHandler = (_request, response, next) => {
    const nonce = randomBytes(18).toString('base64');
    response.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`,
    );
    next();
  };
  app.use(createCspNonce);
  app.use(
    helmet({
      contentSecurityPolicy: false,
      hsts: new URL(config.appBaseUrl).protocol === 'https:' ? undefined : false,
    }),
  );
  app.use(correlationMiddleware);
  app.useBodyParser('json', { limit: '1mb' });
  app.useBodyParser('urlencoded', { extended: false, limit: '1mb' });
  const bodyParserErrorHandler: ErrorRequestHandler = (error, request, response, next) => {
    const type =
      typeof error === 'object' &&
      error !== null &&
      'type' in error &&
      typeof error.type === 'string'
        ? error.type
        : undefined;
    if (!type?.startsWith('entity.')) return next(error);
    const status = type === 'entity.too.large' ? 413 : 400;
    return response.status(status).json({
      code: `HTTP_${status}`,
      message: 'The request was rejected.',
      correlationId: request.correlationId ?? 'unknown',
    });
  };
  app.use(bodyParserErrorHandler);
  const loginRateLimit: RequestHandler = (request, response, next) => {
    if (request.path !== '/auth/login' && request.path !== '/auth/callback') return next();
    const retryAfter = rateLimits.consume(
      `auth:${request.path}:${request.ip ?? 'unknown'}`,
      config.rateLimitAuthPerMinute,
      60_000,
    );
    if (retryAfter === undefined) return next();
    response.setHeader('Retry-After', retryAfter);
    return response.status(429).json({
      code: 'HTTP_429',
      message: 'The request was rejected.',
      correlationId: request.correlationId ?? 'unknown',
    });
  };
  app.use(loginRateLimit);
  app.useGlobalFilters(new ApiExceptionFilter());
  const openApiDocument = SwaggerModule.createDocument(
    app,
    new DocumentBuilder()
      .setTitle('FiberMap API')
      .setVersion('1.0.0')
      .setOpenAPIVersion('3.0.3')
      .addCookieAuth(
        '__Host-fm_session',
        { type: 'apiKey', in: 'cookie', name: '__Host-fm_session' },
        'session',
      )
      .build(),
  );
  const strictRequestSchemas = [
    'CreateTenantRequestSchema',
    'CreateOrganizationRequestSchema',
    'UpdateOrganizationRequestSchema',
    'CreateWorkspaceRequestSchema',
    'UpdateWorkspaceRequestSchema',
    'CreateMembershipRequestSchema',
    'UpdateMembershipRequestSchema',
    'ReplaceMembershipRolesRequestSchema',
  ];
  for (const schemaName of strictRequestSchemas) {
    const schema = openApiDocument.components?.schemas?.[schemaName];
    if (schema && !('$ref' in schema)) schema.additionalProperties = false;
  }
  const serveOpenApi: RequestHandler = (_request, response) => response.json(openApiDocument);
  app.use('/api-json', serveOpenApi);
  await app.listen(config.port, '0.0.0.0');
}

void bootstrap();
