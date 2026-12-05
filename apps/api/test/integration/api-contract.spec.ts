import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  assertConformsToOpenApiSchema,
  type OpenApiDocumentForAssertion,
  resolveOpenApiSchema,
} from '../openapi-schema-assertion.js';

const api = process.env.TEST_API_URL ?? 'http://localhost:3000';
const P00_CONTRACT_TAGS = new Set([
  'Access',
  'Authentication',
  'Audit',
  'Health',
  'Platform',
  'Session',
]);
const APPROVED_P02_ONLY_OPERATIONS = new Set(['POST /api/v1/platform/outbox-recovery-roles']);
const ROUTE_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head']);

async function controllerSourceFiles(root: string): Promise<string[]> {
  const entries = await readdir(root, { withFileTypes: true });
  const files = await Promise.all(
    entries.map(async (entry) => {
      const candidate = join(root, entry.name);
      if (entry.isDirectory()) return controllerSourceFiles(candidate);
      return entry.name.endsWith('.controller.ts') ? [candidate] : [];
    }),
  );
  return files.flat();
}

function normalizeControllerPath(prefix: string, methodPath: string): string {
  const joined = `/${prefix}/${methodPath}`.replace(/\/+/g, '/');
  const trimmed = joined.length > 1 ? joined.replace(/\/$/, '') : joined;
  return trimmed.replace(/:([A-Za-z0-9_]+)/g, '{$1}');
}

async function declaredControllerRoutes(): Promise<string[]> {
  const sourceRoot = existsSync(join(process.cwd(), 'src'))
    ? join(process.cwd(), 'src')
    : join(process.cwd(), 'apps/api/src');
  const files = await controllerSourceFiles(sourceRoot);
  const routes: string[] = [];
  for (const file of files.sort()) {
    const source = await readFile(file, 'utf8');
    const controllers = [...source.matchAll(/@Controller\(\s*['"]([^'"]*)['"]\s*\)/g)];
    for (let index = 0; index < controllers.length; index += 1) {
      const segment = source.slice(
        controllers[index]?.index ?? 0,
        controllers[index + 1]?.index ?? source.length,
      );
      const prefix = controllers[index]?.[1] ?? '';
      for (const match of segment.matchAll(
        /@(Get|Post|Put|Patch|Delete|Options|Head)\(\s*(?:['"]([^'"]*)['"])?\s*\)/g,
      )) {
        const verb = (match[1] ?? '').toUpperCase();
        const routePath = normalizeControllerPath(prefix, match[2] ?? '');
        routes.push(`${verb} ${routePath}`);
      }
    }
  }
  return routes.sort();
}

function documentedOperations(document: OpenApiDocumentForAssertion): string[] {
  return Object.entries(document.paths ?? {})
    .flatMap(([routePath, operations]) =>
      Object.keys(operations)
        .filter((verb) => ROUTE_VERBS.has(verb))
        .map((verb) => `${verb.toUpperCase()} ${routePath}`),
    )
    .sort();
}

interface OpenApiSchema {
  readonly $ref?: string;
  readonly type?: string;
  readonly nullable?: boolean;
  readonly format?: string;
  readonly enum?: unknown[];
  readonly required?: string[];
  readonly additionalProperties?: boolean | OpenApiSchema;
  readonly properties?: Record<string, OpenApiSchema>;
  readonly items?: OpenApiSchema;
}

function resolveSchema(schema: OpenApiSchema, document: OpenApiDocument): OpenApiSchema {
  if (!schema.$ref) return schema;
  const prefix = '#/components/schemas/';
  if (!schema.$ref.startsWith(prefix))
    throw new Error(`Unsupported OpenAPI reference ${schema.$ref}`);
  const resolved = document.components?.schemas?.[schema.$ref.slice(prefix.length)];
  if (!resolved) throw new Error(`Unresolved OpenAPI reference ${schema.$ref}`);
  return resolved;
}

function assertSchemaIsWellFormed(
  schemaValue: OpenApiSchema,
  document: OpenApiDocument,
  refs = new Set<string>(),
): void {
  if (schemaValue.$ref) {
    if (refs.has(schemaValue.$ref)) return;
    refs.add(schemaValue.$ref);
    assertSchemaIsWellFormed(resolveSchema(schemaValue, document), document, refs);
    return;
  }
  if (!schemaValue.type) throw new Error('OpenAPI JSON schema is missing type or $ref');
  if (schemaValue.type === 'object') {
    const properties = schemaValue.properties ?? {};
    for (const required of schemaValue.required ?? []) {
      if (!(required in properties))
        throw new Error(`Required OpenAPI property ${required} is undefined`);
    }
    for (const property of Object.values(properties)) {
      assertSchemaIsWellFormed(property, document, refs);
    }
    if (schemaValue.additionalProperties && typeof schemaValue.additionalProperties === 'object') {
      assertSchemaIsWellFormed(schemaValue.additionalProperties, document, refs);
    }
  } else if (schemaValue.type === 'array') {
    if (!schemaValue.items) throw new Error('OpenAPI array schema is missing items');
    assertSchemaIsWellFormed(schemaValue.items, document, refs);
  } else if (!['string', 'integer', 'number', 'boolean'].includes(schemaValue.type)) {
    throw new Error(`Unsupported OpenAPI JSON schema type ${schemaValue.type}`);
  }
}

interface OpenApiDocument {
  openapi?: string;
  paths?: Record<
    string,
    Record<
      string,
      {
        tags?: string[];
        operationId?: string;
        security?: Array<Record<string, string[]>>;
        parameters?: Array<{ name: string }>;
        requestBody?: { required?: boolean; content?: Record<string, { schema?: OpenApiSchema }> };
        responses?: Record<
          string,
          {
            headers?: Record<string, unknown>;
            content?: Record<string, { schema?: OpenApiSchema }>;
          }
        >;
      }
    >
  >;
  components?: {
    securitySchemes?: Record<string, { type?: string; in?: string; name?: string }>;
    schemas?: Record<string, OpenApiSchema>;
  };
}

describe('generated API contract', () => {
  it('serves the generated, drift-checked P00 API contract and security headers', async () => {
    const response = await fetch(`${api}/api-json`);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/application\/json/i);
    const document = (await response.json()) as OpenApiDocument;
    expect(document.openapi).toBe('3.0.3');
    expect(document.paths).toMatchObject({
      '/health/live': { get: expect.any(Object) },
      '/health/ready': { get: expect.any(Object) },
      '/auth/logout': { post: expect.any(Object) },
      '/api/v1/me': { get: expect.any(Object) },
      '/api/v1/tenants': { get: expect.any(Object), post: expect.any(Object) },
      '/api/v1/tenants/{tenantId}/organizations': {
        get: expect.any(Object),
        post: expect.any(Object),
      },
      '/api/v1/tenants/{tenantId}/organizations/{organizationId}': {
        patch: expect.any(Object),
      },
      '/api/v1/tenants/{tenantId}/memberships': {
        get: expect.any(Object),
        post: expect.any(Object),
      },
      '/api/v1/tenants/{tenantId}/memberships/{membershipId}': { patch: expect.any(Object) },
      '/api/v1/tenants/{tenantId}/memberships/{membershipId}/roles': { put: expect.any(Object) },
      '/api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces': {
        get: expect.any(Object),
        post: expect.any(Object),
      },
      '/api/v1/tenants/{tenantId}/audit/events': { get: expect.any(Object) },
      '/api/v1/tenants/{tenantId}/audit/verify': { get: expect.any(Object) },
      '/api/v1/platform/audit/events': { get: expect.any(Object) },
      '/api/v1/platform/status': { get: expect.any(Object) },
      '/api/v1/tenants/{tenantId}/workspaces/{workspaceId}': {
        get: expect.any(Object),
        patch: expect.any(Object),
      },
      '/auth/login': { get: expect.any(Object) },
      '/auth/callback': { get: expect.any(Object) },
    });

    const documentedP00Operations = Object.entries(document.paths ?? {})
      .flatMap(([path, operations]) =>
        Object.entries(operations)
          .filter(([, operation]) => operation.tags?.some((tag) => P00_CONTRACT_TAGS.has(tag)))
          .map(([method]) => `${method.toUpperCase()} ${path}`),
      )
      .sort();
    expect(documentedP00Operations).toEqual(
      [
        'GET /api/v1/me',
        'GET /api/v1/platform/audit/checkpoints',
        'GET /api/v1/platform/audit/events',
        'GET /api/v1/platform/audit/verify',
        'GET /api/v1/platform/status',
        'GET /api/v1/session/csrf',
        'GET /api/v1/tenants',
        'GET /api/v1/tenants/{tenantId}/audit/checkpoints',
        'GET /api/v1/tenants/{tenantId}/audit/events',
        'GET /api/v1/tenants/{tenantId}/audit/verify',
        'GET /api/v1/tenants/{tenantId}/memberships',
        'GET /api/v1/tenants/{tenantId}/organizations',
        'PATCH /api/v1/tenants/{tenantId}/organizations/{organizationId}',
        'GET /api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces',
        'GET /api/v1/tenants/{tenantId}/workspaces/{workspaceId}',
        'GET /auth/callback',
        'GET /auth/login',
        'GET /health/live',
        'GET /health/ready',
        'PATCH /api/v1/tenants/{tenantId}/memberships/{membershipId}',
        'PATCH /api/v1/tenants/{tenantId}/workspaces/{workspaceId}',
        'POST /api/v1/platform/outbox-recovery-roles',
        'POST /api/v1/tenants',
        'POST /api/v1/tenants/{tenantId}/memberships',
        'POST /api/v1/tenants/{tenantId}/organizations',
        'POST /api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces',
        'POST /auth/logout',
        'PUT /api/v1/tenants/{tenantId}/memberships/{membershipId}/roles',
      ].sort(),
    );
    for (const operations of Object.values(document.paths ?? {})) {
      for (const operation of Object.values(operations)) {
        if (!operation.tags?.some((tag) => P00_CONTRACT_TAGS.has(tag))) continue;
        expect(operation.operationId).toBeTruthy();
        expect(Object.keys(operation.responses ?? {}).length).toBeGreaterThan(0);
      }
    }

    expect(document.components?.securitySchemes?.session).toMatchObject({
      type: 'apiKey',
      in: 'cookie',
      name: '__Host-fm_session',
    });
    const workspaceCreate =
      document.paths?.['/api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces']
        ?.post;
    expect(workspaceCreate?.requestBody?.required).toBe(true);
    expect(workspaceCreate?.requestBody?.content?.['application/json']?.schema).toEqual({
      $ref: '#/components/schemas/CreateWorkspaceRequestSchema',
    });
    expect(workspaceCreate?.responses?.['201']?.content?.['application/json']?.schema).toEqual({
      $ref: '#/components/schemas/WorkspaceSchema',
    });
    expect(workspaceCreate?.responses?.['422']?.content?.['application/json']?.schema).toEqual({
      $ref: '#/components/schemas/ApiErrorEnvelopeSchema',
    });
    expect(workspaceCreate?.responses?.['429']?.headers).toHaveProperty('Retry-After');

    const requestSchema = document.components?.schemas?.CreateWorkspaceRequestSchema;
    expect(requestSchema?.required).toContain('name');
    expect(requestSchema?.additionalProperties).toBe(false);
    expect(requestSchema?.properties).toMatchObject({
      name: { type: 'string', minLength: 1, maxLength: 200 },
      description: { type: 'string', maxLength: 2000, nullable: true },
    });
    expect(document.components?.schemas?.WorkspaceSchema?.required).toEqual(
      expect.arrayContaining([
        'workspaceId',
        'tenantId',
        'organizationId',
        'name',
        'description',
        'status',
        'rowVersion',
        'createdAt',
        'updatedAt',
      ]),
    );

    const readiness = await fetch(`${api}/health/ready`);
    expect(readiness.status).toBe(200);
    expect(readiness.headers.get('content-security-policy')).toMatch(/script-src 'self' 'nonce-/);
    expect(readiness.headers.get('x-content-type-options')).toBe('nosniff');
    expect(readiness.headers.get('referrer-policy')).toBeTruthy();
    if (new URL(api).protocol === 'https:')
      expect(readiness.headers.get('strict-transport-security')).toBeTruthy();
  });

  it('declares complete, resolvable response/error schemas for every P00 JSON operation', async () => {
    const response = await fetch(`${api}/api-json`);
    expect(response.status).toBe(200);
    const document = (await response.json()) as OpenApiDocument;
    const apiErrorRef = '#/components/schemas/ApiErrorEnvelopeSchema';
    let checkedOperations = 0;
    let checkedJsonResponses = 0;

    for (const [path, operations] of Object.entries(document.paths ?? {})) {
      for (const [method, operation] of Object.entries(operations)) {
        if (!operation.tags?.some((tag) => P00_CONTRACT_TAGS.has(tag))) continue;
        const operationId = `${method.toUpperCase()} ${path}`;
        if (APPROVED_P02_ONLY_OPERATIONS.has(operationId)) continue;
        checkedOperations += 1;
        expect(operation.operationId, operationId).toBeTruthy();

        for (const [contentType, media] of Object.entries(operation.requestBody?.content ?? {})) {
          if (!media.schema)
            throw new Error(`${operationId} ${contentType} request schema is missing`);
          assertSchemaIsWellFormed(media.schema, document);
        }
        const requestJson = operation.requestBody?.content?.['application/json']?.schema;
        const isBodyMutation = ['post', 'put', 'patch'].includes(method.toLowerCase());
        if (isBodyMutation) {
          expect(operation.responses, `${operationId} documents malformed requests`).toHaveProperty(
            '400',
          );
          expect(operation.responses, `${operationId} documents payload limits`).toHaveProperty(
            '413',
          );
          if (requestJson) expect(operation.responses).toHaveProperty('422');
          if (
            operation.parameters?.some(
              (parameter) => parameter.name.toLowerCase() === 'idempotency-key',
            )
          ) {
            expect(operation.responses).toHaveProperty('409');
          }
          if (
            operation.parameters?.some((parameter) => parameter.name.toLowerCase() === 'if-match')
          ) {
            expect(operation.responses).toHaveProperty('412');
            expect(operation.responses).toHaveProperty('428');
          }
        }

        if (!operation.tags.includes('Health')) {
          expect(operation.responses, `${operationId} documents rate limiting`).toHaveProperty(
            '429',
          );
          expect(operation.responses?.['429']?.headers).toHaveProperty('Retry-After');
          expect(
            operation.responses,
            `${operationId} documents internal error redaction`,
          ).toHaveProperty('500');
          expect(
            operation.responses,
            `${operationId} documents availability errors`,
          ).toHaveProperty('503');
          if (!(operation.tags.includes('Authentication') && operationId === 'GET /auth/login')) {
            expect(
              operation.responses,
              `${operationId} documents authentication errors`,
            ).toHaveProperty('401');
          }
        }

        for (const [status, responseSpec] of Object.entries(operation.responses ?? {})) {
          const schema = responseSpec.content?.['application/json']?.schema;
          if (!schema) continue;
          checkedJsonResponses += 1;
          assertSchemaIsWellFormed(schema, document);
          if (Number(status) >= 400) {
            expect(schema.$ref, `${operationId} HTTP ${status} error envelope`).toBe(apiErrorRef);
          }
        }
      }
    }

    expect(checkedOperations).toBeGreaterThanOrEqual(25);
    expect(checkedJsonResponses).toBeGreaterThanOrEqual(100);
  });

  it('keeps request/response schema references resolvable and closed for P00 workspace routes', async () => {
    const documentResponse = await fetch(`${api}/api-json`);
    const document = (await documentResponse.json()) as OpenApiDocument;
    const requestSchema = resolveOpenApiSchema(
      document.paths?.['/api/v1/tenants/{tenantId}/organizations/{organizationId}/workspaces']?.post
        ?.requestBody?.content?.['application/json']?.schema,
      document,
    );
    const responseSchema = resolveOpenApiSchema(
      document.paths?.['/api/v1/tenants/{tenantId}/workspaces/{workspaceId}']?.get?.responses?.[
        '200'
      ]?.content?.['application/json']?.schema,
      document,
    );
    expect(requestSchema.required).toContain('name');
    expect(requestSchema.additionalProperties).toBe(false);
    expect(responseSchema.required).toEqual(
      expect.arrayContaining(['workspaceId', 'tenantId', 'organizationId', 'rowVersion']),
    );
    expect(responseSchema.properties).toMatchObject({
      workspaceId: { type: 'string', format: 'uuid' },
      rowVersion: { type: 'integer', minimum: 1 },
      createdAt: { type: 'string', format: 'date-time' },
    });
  });

  it('documents every registered controller operation and no phantom operation', async () => {
    const document = (await (await fetch(`${api}/api-json`)).json()) as OpenApiDocument;
    const declared = await declaredControllerRoutes();
    expect(declared.length).toBeGreaterThanOrEqual(100);
    expect(declared).toEqual(documentedOperations(document));
  });

  it('binds every P00 operation with a documented, schema-valid unauthenticated outcome', async () => {
    const document = (await (await fetch(`${api}/api-json`)).json()) as OpenApiDocument;
    const p00Operations = Object.entries(document.paths ?? {}).flatMap(([routePath, operations]) =>
      Object.entries(operations)
        .filter(([, operation]) => operation.tags?.some((tag) => P00_CONTRACT_TAGS.has(tag)))
        .map(([verb]) => ({ verb: verb.toUpperCase(), routePath })),
    );
    expect(p00Operations.length).toBeGreaterThanOrEqual(25);

    const checked: string[] = [];
    for (const { verb, routePath } of p00Operations) {
      const operationId = `${verb} ${routePath}`;
      if (APPROVED_P02_ONLY_OPERATIONS.has(operationId)) continue;
      const requestPath = routePath.replace(/\{[^}]+\}/g, '00000000-0000-4000-8000-000000000000');
      const response = await fetch(`${api}${requestPath}`, { method: verb, redirect: 'manual' });
      const accepted =
        routePath === '/auth/login'
          ? [302, 429]
          : routePath === '/auth/callback'
            ? [400, 429]
            : routePath.startsWith('/health/')
              ? [200]
              : [401];
      expect(accepted, operationId).toContain(response.status);
      const operation = document.paths?.[routePath]?.[verb.toLowerCase()];
      expect(operation?.responses, operationId).toHaveProperty(String(response.status));
      const schema =
        operation?.responses?.[String(response.status)]?.content?.['application/json']?.schema;
      if (schema) {
        assertConformsToOpenApiSchema(
          await response.json(),
          schema,
          document as unknown as OpenApiDocumentForAssertion,
        );
      }
      checked.push(operationId);
    }
    expect(checked).toHaveLength(p00Operations.length - 1);
  });
});
