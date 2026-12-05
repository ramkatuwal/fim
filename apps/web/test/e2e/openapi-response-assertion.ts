export interface OpenApiSchemaForBrowserAssertion {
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
  readonly additionalProperties?: boolean | OpenApiSchemaForBrowserAssertion;
  readonly properties?: Record<string, OpenApiSchemaForBrowserAssertion>;
  readonly items?: OpenApiSchemaForBrowserAssertion;
}

export interface OpenApiDocumentForBrowserAssertion {
  readonly paths?: Record<
    string,
    Record<
      string,
      {
        readonly tags?: string[];
        readonly responses?: Record<
          string,
          {
            readonly content?: Record<
              string,
              { readonly schema?: OpenApiSchemaForBrowserAssertion }
            >;
          }
        >;
      }
    >
  >;
  readonly components?: { readonly schemas?: Record<string, OpenApiSchemaForBrowserAssertion> };
}

export interface MatchedOpenApiOperation {
  readonly path: string;
  readonly method: string;
  readonly tags: string[];
  readonly responses: NonNullable<
    OpenApiDocumentForBrowserAssertion['paths']
  >[string][string]['responses'];
}

export function matchOpenApiOperation(
  document: OpenApiDocumentForBrowserAssertion,
  pathname: string,
  method: string,
): MatchedOpenApiOperation | undefined {
  const candidates = Object.entries(document.paths ?? {}).sort(
    ([left], [right]) => right.length - left.length,
  );
  for (const [path, operations] of candidates) {
    const expression = path
      .split('/')
      .map((part) =>
        part.startsWith('{') && part.endsWith('}')
          ? '[^/]+'
          : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
      )
      .join('/');
    if (!new RegExp(`^${expression}/?$`).test(pathname)) continue;
    const operation = operations[method.toLowerCase()];
    if (!operation) continue;
    return {
      path,
      method: method.toLowerCase(),
      tags: operation.tags ?? [],
      responses: operation.responses,
    };
  }
  return undefined;
}

export function assertOpenApiResponseConforms(
  value: unknown,
  schemaValue: OpenApiSchemaForBrowserAssertion,
  document: OpenApiDocumentForBrowserAssertion,
  context: string,
): void {
  const schema = resolveSchema(schemaValue, document, context);
  if (value === null) {
    if (schema.nullable !== true) throw new Error(`${context}: unexpected null`);
    return;
  }
  if (schema.enum && !schema.enum.some((item) => JSON.stringify(item) === JSON.stringify(value))) {
    throw new Error(`${context}: value is outside the declared enum`);
  }
  if (schema.type === 'object') {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      throw new Error(`${context}: expected an object`);
    }
    const object = value as Record<string, unknown>;
    for (const required of schema.required ?? []) {
      if (!(required in object))
        throw new Error(`${context}: required field ${required} is missing`);
    }
    const properties = schema.properties ?? {};
    if (schema.additionalProperties === false) {
      const extra = Object.keys(object).filter((key) => !(key in properties));
      if (extra.length > 0) throw new Error(`${context}: unexpected fields ${extra.join(', ')}`);
    }
    for (const [name, propertySchema] of Object.entries(properties)) {
      if (name in object)
        assertOpenApiResponseConforms(object[name], propertySchema, document, `${context}.${name}`);
    }
    if (typeof schema.additionalProperties === 'object') {
      for (const [name, property] of Object.entries(object)) {
        if (!(name in properties)) {
          assertOpenApiResponseConforms(
            property,
            schema.additionalProperties,
            document,
            `${context}.${name}`,
          );
        }
      }
    }
    return;
  }
  if (schema.type === 'array') {
    if (!Array.isArray(value)) throw new Error(`${context}: expected an array`);
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      throw new Error(`${context}: array is shorter than minItems`);
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      throw new Error(`${context}: array is longer than maxItems`);
    }
    if (
      schema.uniqueItems &&
      new Set(value.map((item) => JSON.stringify(item))).size !== value.length
    ) {
      throw new Error(`${context}: array items are not unique`);
    }
    if (!schema.items) throw new Error(`${context}: array schema is missing items`);
    value.forEach((item, index) => {
      assertOpenApiResponseConforms(
        item,
        schema.items as OpenApiSchemaForBrowserAssertion,
        document,
        `${context}[${index}]`,
      );
    });
    return;
  }
  if (schema.type === 'string') {
    if (typeof value !== 'string') throw new Error(`${context}: expected a string`);
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      throw new Error(`${context}: string is shorter than minLength`);
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      throw new Error(`${context}: string is longer than maxLength`);
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      throw new Error(`${context}: string does not match its pattern`);
    }
    if (
      schema.format === 'uuid' &&
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
    ) {
      throw new Error(`${context}: invalid UUID`);
    }
    if (schema.format === 'date-time' && !Number.isFinite(Date.parse(value))) {
      throw new Error(`${context}: invalid date-time`);
    }
    return;
  }
  if (schema.type === 'integer' || schema.type === 'number') {
    if (typeof value !== 'number' || (schema.type === 'integer' && !Number.isInteger(value))) {
      throw new Error(`${context}: expected a ${schema.type}`);
    }
    if (schema.minimum !== undefined && value < schema.minimum) {
      throw new Error(`${context}: number is below minimum`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      throw new Error(`${context}: number is above maximum`);
    }
    return;
  }
  if (schema.type === 'boolean' && typeof value !== 'boolean') {
    throw new Error(`${context}: expected a boolean`);
  }
  if (!['boolean', 'string', 'integer', 'number'].includes(schema.type ?? '')) {
    throw new Error(`${context}: unsupported or missing schema type ${schema.type ?? '<missing>'}`);
  }
}

function resolveSchema(
  schema: OpenApiSchemaForBrowserAssertion,
  document: OpenApiDocumentForBrowserAssertion,
  context: string,
): OpenApiSchemaForBrowserAssertion {
  if (!schema.$ref) return schema;
  const prefix = '#/components/schemas/';
  if (!schema.$ref.startsWith(prefix))
    throw new Error(`${context}: unsupported schema ref ${schema.$ref}`);
  const resolved = document.components?.schemas?.[schema.$ref.slice(prefix.length)];
  if (!resolved) throw new Error(`${context}: unresolved schema ref ${schema.$ref}`);
  return resolved;
}
