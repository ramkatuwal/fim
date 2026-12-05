import { applyDecorators } from '@nestjs/common';
import { ApiHeader, ApiProperty, ApiPropertyOptional, ApiResponse } from '@nestjs/swagger';

export class ApiErrorEnvelopeSchema {
  @ApiProperty({ example: 'HTTP_422', pattern: '^[A-Z][A-Z0-9_]{1,63}$' })
  code!: string;

  @ApiProperty({ example: 'The request was rejected.' })
  message!: string;

  @ApiProperty({ minLength: 1, maxLength: 96, pattern: '^[A-Za-z0-9._:-]+$' })
  correlationId!: string;

  @ApiPropertyOptional({
    type: 'object',
    additionalProperties: { type: 'array', items: { type: 'string' } },
  })
  fieldErrors?: Record<string, string[]>;
}

export class TenantSummarySchema {
  @ApiProperty({ format: 'uuid' })
  tenantId!: string;

  @ApiProperty()
  slug!: string;

  @ApiProperty()
  displayName!: string;

  @ApiProperty({
    type: [String],
    items: {
      type: 'string',
      enum: [
        'tenant_owner',
        'tenant_admin',
        'tenant_editor',
        'tenant_viewer',
        'audit_reader',
        'tenant_outbox_recovery_requester',
        'tenant_outbox_recovery_approver',
      ],
    },
  })
  roleKeys!: string[];
}

export class MeResponseSchema {
  @ApiProperty({ format: 'uuid' })
  principalId!: string;

  @ApiPropertyOptional()
  displayName?: string;

  @ApiProperty({ type: [String] })
  platformRoleKeys!: string[];

  @ApiProperty({ type: () => [TenantSummarySchema] })
  tenants!: TenantSummarySchema[];
}

export class TenantListResponseSchema {
  @ApiProperty({ type: () => [TenantSummarySchema] })
  items!: TenantSummarySchema[];
}

export class CreateTenantRequestSchema {
  @ApiProperty({ minLength: 3, maxLength: 63, pattern: '^[a-z0-9]+(?:-[a-z0-9]+)*$' })
  slug!: string;

  @ApiProperty({ minLength: 1, maxLength: 200 })
  displayName!: string;

  @ApiProperty({ format: 'uuid' })
  initialOwnerPrincipalId!: string;
}

export class TenantResponseSchema {
  @ApiProperty({ format: 'uuid' })
  tenantId!: string;

  @ApiProperty()
  slug!: string;

  @ApiProperty()
  displayName!: string;

  @ApiProperty({ enum: ['ACTIVE', 'SUSPENDED', 'ARCHIVED'] })
  status!: string;

  @ApiProperty({ format: 'uuid' })
  initialOwnerMembershipId!: string;

  @ApiProperty({ minimum: 1, type: 'integer' })
  rowVersion!: number;
}

export class CreateOrganizationRequestSchema {
  @ApiProperty({ minLength: 1, maxLength: 200 })
  name!: string;
}

export class OrganizationSchema {
  @ApiProperty({ format: 'uuid' })
  organizationId!: string;

  @ApiProperty({ format: 'uuid' })
  tenantId!: string;

  @ApiProperty()
  name!: string;

  @ApiProperty({ enum: ['ACTIVE', 'ARCHIVED'] })
  status!: string;

  @ApiProperty({ minimum: 1, type: 'integer' })
  rowVersion!: number;
}

export class UpdateOrganizationRequestSchema {
  @ApiProperty({ minLength: 1, maxLength: 200 })
  name!: string;
}

export class OrganizationListResponseSchema {
  @ApiProperty({ type: () => [OrganizationSchema] })
  items!: OrganizationSchema[];
}

export class CreateWorkspaceRequestSchema {
  @ApiProperty({ minLength: 1, maxLength: 200 })
  name!: string;

  @ApiPropertyOptional({ type: String, maxLength: 2000, nullable: true })
  description?: string | null;
}

export class UpdateWorkspaceRequestSchema {
  @ApiPropertyOptional({ minLength: 1, maxLength: 200 })
  name?: string;

  @ApiPropertyOptional({ type: String, maxLength: 2000, nullable: true })
  description?: string | null;
}

export class WorkspaceSchema {
  @ApiProperty({ format: 'uuid' })
  workspaceId!: string;

  @ApiProperty({ format: 'uuid' })
  tenantId!: string;

  @ApiProperty({ format: 'uuid' })
  organizationId!: string;

  @ApiProperty()
  name!: string;

  @ApiProperty({ type: String, nullable: true })
  description!: string | null;

  @ApiProperty({ enum: ['ACTIVE', 'ARCHIVED'] })
  status!: string;

  @ApiProperty({ minimum: 1, type: 'integer' })
  rowVersion!: number;

  @ApiProperty({ format: 'date-time' })
  createdAt!: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt!: string;
}

export class WorkspaceListResponseSchema {
  @ApiProperty({ type: () => [WorkspaceSchema] })
  items!: WorkspaceSchema[];
}

export class CreateMembershipRequestSchema {
  @ApiProperty({ format: 'uuid' })
  principalId!: string;

  @ApiPropertyOptional({
    type: [String],
    minItems: 1,
    uniqueItems: true,
    items: {
      type: 'string',
      enum: [
        'tenant_owner',
        'tenant_admin',
        'tenant_editor',
        'tenant_viewer',
        'audit_reader',
        'tenant_outbox_recovery_requester',
        'tenant_outbox_recovery_approver',
      ],
    },
  })
  roleKeys?: string[];
}

export class UpdateMembershipRequestSchema {
  @ApiProperty({ enum: ['ACTIVE', 'SUSPENDED', 'REVOKED'] })
  status!: string;
}

export class ReplaceMembershipRolesRequestSchema {
  @ApiProperty({
    type: [String],
    minItems: 1,
    uniqueItems: true,
    items: {
      type: 'string',
      enum: [
        'tenant_owner',
        'tenant_admin',
        'tenant_editor',
        'tenant_viewer',
        'audit_reader',
        'tenant_outbox_recovery_requester',
        'tenant_outbox_recovery_approver',
      ],
    },
  })
  roleKeys!: string[];
}

export class MembershipSchema {
  @ApiProperty({ format: 'uuid' })
  membershipId!: string;

  @ApiProperty({ format: 'uuid' })
  tenantId!: string;

  @ApiProperty({ format: 'uuid' })
  principalId!: string;

  @ApiProperty({ enum: ['ACTIVE', 'SUSPENDED', 'REVOKED'] })
  status!: string;

  @ApiProperty({ type: [String] })
  roleKeys!: string[];

  @ApiProperty({ minimum: 1, type: 'integer' })
  rowVersion!: number;
}

export class MembershipListResponseSchema {
  @ApiProperty({ type: () => [MembershipSchema] })
  items!: MembershipSchema[];
}

export class AuditEventSchema {
  @ApiProperty({ format: 'uuid' })
  eventId!: string;

  @ApiProperty({ minimum: 1, type: 'integer' })
  sequence!: number;

  @ApiProperty({ format: 'date-time' })
  occurredAt!: string;

  @ApiProperty()
  eventType!: string;

  @ApiProperty()
  actorRef!: string;

  @ApiProperty({ type: String, nullable: true })
  objectRef!: string | null;

  @ApiProperty()
  requestId!: string;

  @ApiProperty({ type: 'object', additionalProperties: true })
  event!: Record<string, unknown>;
}

export class AuditEventsResponseSchema {
  @ApiProperty({ type: () => [AuditEventSchema] })
  items!: AuditEventSchema[];

  @ApiProperty({
    type: String,
    nullable: true,
    description:
      'Authenticated encrypted continuation token bound to scope, principal, filter, limit, and ordering; expires after 15 minutes.',
  })
  nextCursor!: string | null;
}

export class AuditVerificationSchema {
  @ApiProperty()
  verified!: boolean;

  @ApiProperty({ minimum: 0, type: 'integer' })
  lastVerifiedSequence!: number;

  @ApiProperty({ type: Number, minimum: 1, nullable: true })
  failureSequence!: number | null;

  @ApiProperty({ type: String, nullable: true })
  failureReason!: string | null;

  @ApiProperty({ minimum: 0, type: 'integer' })
  headSequence!: number;
}

export class AuditCheckpointSchema {
  @ApiProperty({ format: 'uuid' })
  checkpointId!: string;

  @ApiProperty({ enum: ['TENANT', 'PLATFORM'] })
  scopeKind!: string;

  @ApiProperty({ format: 'uuid' })
  scopeId!: string;

  @ApiProperty({ minimum: 1, type: 'integer' })
  throughSequence!: number;

  @ApiProperty({ pattern: '^[a-f0-9]{64}$' })
  headHash!: string;

  @ApiProperty({ example: 'Ed25519' })
  algorithm!: string;

  @ApiProperty()
  keyId!: string;

  @ApiProperty({ format: 'byte' })
  signature!: string;

  @ApiProperty({ format: 'date-time' })
  createdAt!: string;

  @ApiProperty({ minimum: 1, type: 'integer' })
  canonicalFormatVersion!: number;
}

export class CsrfTokenResponseSchema {
  @ApiProperty()
  token!: string;
}

export class HealthResponseSchema {
  @ApiProperty({ enum: ['ok'] })
  status!: 'ok';
}

export class PlatformStatusSchema {
  @ApiProperty({ enum: ['ready', 'unavailable'] })
  api!: string;

  @ApiProperty({ enum: ['ready', 'unavailable'] })
  database!: string;

  @ApiProperty({ enum: ['ready', 'unavailable'] })
  worker!: string;

  @ApiProperty({ minimum: 0, type: 'integer' })
  activeWorkerCount!: number;

  @ApiProperty({
    type: 'object',
    required: ['pendingCount', 'leasedCount', 'deadLetterCount'],
    properties: {
      pendingCount: { type: 'integer', minimum: 0 },
      leasedCount: { type: 'integer', minimum: 0 },
      deadLetterCount: { type: 'integer', minimum: 0 },
    },
  })
  outbox!: { pendingCount: number; leasedCount: number; deadLetterCount: number };

  @ApiProperty()
  buildVersion!: string;
}

export function ApiErrorResponses(...statuses: number[]) {
  const descriptions: Record<number, string> = {
    400: 'Malformed protocol or request syntax.',
    401: 'Authentication is required or the session is invalid.',
    403: 'The authenticated principal is not permitted to perform this operation.',
    404: 'The resource is unavailable in the authorized scope.',
    409: 'A business or idempotency conflict occurred.',
    412: 'The supplied resource version is stale.',
    413: 'The request payload exceeds the configured limit.',
    422: 'Request data failed validation.',
    428: 'A required If-Match precondition is missing.',
    429: 'A configured rate limit was exceeded; Retry-After is returned.',
    500: 'The request could not be completed; internal details are redacted.',
    503: 'The service is unavailable or not ready.',
  };
  return applyDecorators(
    ...statuses.map((status) =>
      ApiResponse({
        status,
        description: descriptions[status],
        type: ApiErrorEnvelopeSchema,
        headers: {
          'X-Correlation-ID': {
            description: 'Correlation identifier for this request.',
            schema: { type: 'string' },
          },
          ...(status === 429
            ? {
                'Retry-After': {
                  description: 'Seconds until the active rate-limit window resets.',
                  schema: { type: 'integer', minimum: 1 },
                },
              }
            : {}),
        },
      }),
    ),
  );
}

export function ApiCsrfHeaders() {
  return applyDecorators(
    ApiHeader({
      name: 'Origin',
      required: true,
      description: 'Must match the configured same-origin application URL.',
    }),
    ApiHeader({
      name: 'X-CSRF-Token',
      required: true,
      description: 'Session-bound synchronizer token.',
    }),
  );
}
