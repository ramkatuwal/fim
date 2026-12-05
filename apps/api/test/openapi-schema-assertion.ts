import { expect } from 'vitest';

export interface OpenApiSchemaForAssertion {
  readonly $ref?: string;
  readonly type?: string;
  readonly format?: string;
  readonly pattern?: string;
  readonly nullable?: boolean;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly uniqueItems?: boolean;
  readonly enum?: unknown[];
  readonly required?: string[];
  readonly additionalProperties?: boolean | OpenApiSchemaForAssertion;
  readonly properties?: Record<string, OpenApiSchemaForAssertion>;
  readonly items?: OpenApiSchemaForAssertion;
}

export interface OpenApiDocumentForAssertion {
  readonly paths?: Record<string, Record<string, OpenApiOperationForAssertion>>;
  readonly components?: {
    readonly schemas?: Record<string, OpenApiSchemaForAssertion>;
  };
}

export interface OpenApiOperationForAssertion {
  readonly requestBody?: {
    readonly content?: Record<string, { readonly schema?: OpenApiSchemaForAssertion }>;
  };
  readonly responses?: Record<
    string,
    { readonly content?: Record<string, { readonly schema?: OpenApiSchemaForAssertion }> }
  >;
}

export function resolveOpenApiSchema(
  schema: OpenApiSchemaForAssertion | undefined,
  document: OpenApiDocumentForAssertion,
): OpenApiSchemaForAssertion {
  if (!schema) throw new Error('OpenAPI operation is missing a schema');
  if (!schema.$ref) return schema;
  const prefix = '#/components/schemas/';
  if (!schema.$ref.startsWith(prefix))
    throw new Error(`Unsupported schema reference ${schema.$ref}`);
  const resolved = document.components?.schemas?.[schema.$ref.slice(prefix.length)];
  if (!resolved) throw new Error(`Unresolved schema reference ${schema.$ref}`);
  return resolved;
}

export function resolveOpenApiRequestSchema(
  document: OpenApiDocumentForAssertion,
  path: string,
  method: string,
  contentType = 'application/json',
): OpenApiSchemaForAssertion {
  return resolveOpenApiSchema(
    document.paths?.[path]?.[method.toLowerCase()]?.requestBody?.content?.[contentType]?.schema,
    document,
  );
}

export function resolveOpenApiResponseSchema(
  document: OpenApiDocumentForAssertion,
  path: string,
  method: string,
  status: number,
  contentType = 'application/json',
): OpenApiSchemaForAssertion {
  return resolveOpenApiSchema(
    document.paths?.[path]?.[method.toLowerCase()]?.responses?.[String(status)]?.content?.[
      contentType
    ]?.schema,
    document,
  );
}

export function assertConformsToOpenApiSchema(
  value: unknown,
  schemaValue: OpenApiSchemaForAssertion,
  document: OpenApiDocumentForAssertion,
): void {
  const schema = resolveOpenApiSchema(schemaValue, document);
  if (value === null) {
    expect(schema.nullable).toBe(true);
    return;
  }
  if (schema.enum) expect(schema.enum).toContain(value);
  if (schema.type === 'object') {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      throw new Error('Expected JSON object for OpenAPI object schema');
    }
    const object = value as Record<string, unknown>;
    for (const field of schema.required ?? []) expect(object).toHaveProperty(field);
    if (schema.additionalProperties === false) {
      expect(Object.keys(object).every((key) => key in (schema.properties ?? {}))).toBe(true);
    }
    for (const [field, propertySchema] of Object.entries(schema.properties ?? {})) {
      if (field in object) assertConformsToOpenApiSchema(object[field], propertySchema, document);
    }
    return;
  }
  if (schema.type === 'array') {
    expect(Array.isArray(value)).toBe(true);
    const items = value as unknown[];
    if (schema.minItems !== undefined) expect(items.length).toBeGreaterThanOrEqual(schema.minItems);
    if (schema.maxItems !== undefined) expect(items.length).toBeLessThanOrEqual(schema.maxItems);
    if (schema.uniqueItems)
      expect(new Set(items.map((item) => JSON.stringify(item))).size).toBe(items.length);
    for (const item of value as unknown[]) {
      if (schema.items) assertConformsToOpenApiSchema(item, schema.items, document);
    }
    return;
  }
  if (schema.type === 'string') {
    expect(typeof value).toBe('string');
    const stringValue = value as string;
    if (schema.minLength !== undefined)
      expect(stringValue.length).toBeGreaterThanOrEqual(schema.minLength);
    if (schema.maxLength !== undefined)
      expect(stringValue.length).toBeLessThanOrEqual(schema.maxLength);
    if (schema.pattern) expect(stringValue).toMatch(new RegExp(schema.pattern));
    if (schema.format === 'uuid')
      expect(stringValue).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
      );
    if (schema.format === 'date-time') expect(Number.isFinite(Date.parse(stringValue))).toBe(true);
  }
  if (schema.type === 'integer') {
    expect(Number.isInteger(value)).toBe(true);
    if (schema.minimum !== undefined)
      expect(value as number).toBeGreaterThanOrEqual(schema.minimum);
    if (schema.maximum !== undefined) expect(value as number).toBeLessThanOrEqual(schema.maximum);
  }
  if (schema.type === 'number') {
    expect(typeof value).toBe('number');
    if (schema.minimum !== undefined)
      expect(value as number).toBeGreaterThanOrEqual(schema.minimum);
    if (schema.maximum !== undefined) expect(value as number).toBeLessThanOrEqual(schema.maximum);
  }
  if (schema.type === 'boolean') expect(typeof value).toBe('boolean');
}
