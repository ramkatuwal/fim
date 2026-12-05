import { randomUUID } from 'node:crypto';
import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  HttpException,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Put,
  Req,
  Res,
  UnprocessableEntityException,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBody,
  ApiCookieAuth,
  ApiHeader,
  ApiOperation,
  ApiParam,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import type { Request, Response } from 'express';
import {
  ApiCsrfHeaders,
  ApiErrorResponses,
  CreateMembershipRequestSchema,
  CreateOrganizationRequestSchema,
  CreateTenantRequestSchema,
  CreateWorkspaceRequestSchema,
  MembershipListResponseSchema,
  MembershipSchema,
  MeResponseSchema,
  OrganizationListResponseSchema,
  OrganizationSchema,
  ReplaceMembershipRolesRequestSchema,
  TenantListResponseSchema,
  TenantResponseSchema,
  UpdateMembershipRequestSchema,
  UpdateOrganizationRequestSchema,
  UpdateWorkspaceRequestSchema,
  WorkspaceListResponseSchema,
  WorkspaceSchema,
} from '../../common/openapi.schemas.js';
import { CsrfGuard, SessionGuard } from '../../infrastructure/session.guard.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { IdentityService } from '../identity/identity.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { AccessService } from './access.service.js';

@Controller('api/v1')
@UseGuards(SessionGuard)
@ApiTags('Access')
@ApiCookieAuth('session')
export class AccessController {
  constructor(
    private readonly access: AccessService,
    private readonly identity: IdentityService,
  ) {}

  @Post('platform/outbox-recovery-roles')
  @HttpCode(200)
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Grant or revoke a narrowly scoped platform outbox-recovery role.' })
  @ApiBody({
    schema: {
      type: 'object',
      required: ['targetPrincipalId', 'roleKey', 'grant'],
      properties: {
        targetPrincipalId: { type: 'string', format: 'uuid' },
        roleKey: {
          type: 'string',
          enum: ['platform_outbox_recovery_requester', 'platform_outbox_recovery_approver'],
        },
        grant: { type: 'boolean' },
      },
      additionalProperties: false,
    },
  })
  @ApiResponse({
    status: 200,
    schema: {
      type: 'object',
      required: ['changed', 'principalId', 'roleKey'],
      properties: {
        changed: { type: 'boolean' },
        principalId: { type: 'string', format: 'uuid' },
        roleKey: { type: 'string' },
      },
      additionalProperties: false,
    },
  })
  @ApiErrorResponses(400, 401, 404, 413, 422, 429, 500, 503)
  async setPlatformOutboxRecoveryRole(
    @Req() request: Request,
    @Body() body: Record<string, unknown>,
  ) {
    if (!request.principalId) throw new NotFoundException();
    if (
      !body ||
      Object.keys(body).some((key) => !['targetPrincipalId', 'roleKey', 'grant'].includes(key)) ||
      typeof body.targetPrincipalId !== 'string' ||
      !/^[0-9a-f-]{36}$/i.test(body.targetPrincipalId) ||
      (body.roleKey !== 'platform_outbox_recovery_requester' &&
        body.roleKey !== 'platform_outbox_recovery_approver') ||
      typeof body.grant !== 'boolean'
    ) {
      throw new UnprocessableEntityException('Platform recovery-role request is invalid');
    }
    const changed = await this.access.setPlatformOutboxRecoveryRole(
      request.principalId,
      body.targetPrincipalId,
      body.roleKey,
      body.grant,
      request.correlationId ?? randomUUID(),
    );
    return { changed, principalId: body.targetPrincipalId, roleKey: body.roleKey };
  }

  @Get('me')
  @ApiOperation({
    summary: 'Read the authenticated principal profile and authorized tenant choices.',
  })
  @ApiResponse({ status: 200, type: MeResponseSchema })
  @ApiErrorResponses(401, 404, 429, 500, 503)
  async me(@Req() request: Request): Promise<{
    principalId: string;
    displayName?: string;
    platformRoleKeys: string[];
    tenants: Array<{
      tenantId: string;
      slug: string;
      displayName: string;
      roleKeys: string[];
    }>;
  }> {
    const principalId = request.principalId;
    if (!principalId) throw new NotFoundException();
    const principal = await this.identity.readActivePrincipal(principalId);
    if (!principal) throw new NotFoundException();
    const [tenants, platformRoleKeys] = await Promise.all([
      this.access.listMyTenants(principalId),
      this.access.listMyPlatformRoleKeys(principalId),
    ]);
    return {
      principalId,
      displayName: principal.displayName,
      platformRoleKeys,
      tenants: tenants.map((tenant) => ({
        tenantId: tenant.tenant_id,
        slug: tenant.slug,
        displayName: tenant.display_name,
        roleKeys: tenant.role_keys,
      })),
    };
  }

  @Post('tenants')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Provision a tenant with an existing active initial owner.' })
  @ApiBody({ type: CreateTenantRequestSchema })
  @ApiHeader({
    name: 'Idempotency-Key',
    required: true,
    schema: { type: 'string', minLength: 8, maxLength: 128 },
  })
  @ApiResponse({
    status: 201,
    type: TenantResponseSchema,
    headers: {
      Location: { schema: { type: 'string' }, description: 'Created tenant resource URL.' },
      ETag: { schema: { type: 'string' }, description: 'Strong row-version ETag.' },
    },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 413, 422, 429, 500, 503)
  async createTenant(
    @Req() request: Request,
    @Res() response: Response,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() body: {
      slug?: unknown;
      displayName?: unknown;
      initialOwnerPrincipalId?: unknown;
    },
  ): Promise<void> {
    if (!request.principalId) throw new NotFoundException();
    if (
      !body ||
      Object.keys(body).some(
        (key) => !['slug', 'displayName', 'initialOwnerPrincipalId'].includes(key),
      ) ||
      typeof body.initialOwnerPrincipalId !== 'string' ||
      !/^[0-9a-f-]{36}$/i.test(body.initialOwnerPrincipalId)
    ) {
      throw new UnprocessableEntityException('Tenant provisioning request is invalid');
    }
    const result = await this.access.createTenantWithOwner(
      request.principalId,
      body.slug,
      body.displayName,
      body.initialOwnerPrincipalId,
      idempotencyKey,
      request.correlationId,
    );
    const tenant = result.resource;
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenant.tenant_id}`)
      .setHeader('ETag', `"${tenant.row_version}"`)
      .json({
        tenantId: tenant.tenant_id,
        slug: tenant.slug,
        displayName: tenant.display_name,
        status: tenant.status,
        initialOwnerMembershipId: tenant.initial_owner_membership_id,
        rowVersion: Number(tenant.row_version),
      });
  }

  @Get('tenants')
  @ApiOperation({
    summary: 'List only tenants where the authenticated principal has active access.',
  })
  @ApiResponse({ status: 200, type: TenantListResponseSchema })
  @ApiErrorResponses(401, 429, 500, 503)
  async tenants(@Req() request: Request) {
    if (!request.principalId) throw new NotFoundException();
    const tenants = await this.access.listMyTenants(request.principalId);
    return {
      items: tenants.map((tenant) => ({
        tenantId: tenant.tenant_id,
        slug: tenant.slug,
        displayName: tenant.display_name,
        roleKeys: tenant.role_keys,
      })),
    };
  }

  @Get('tenants/:tenantId/organizations')
  @ApiOperation({ summary: 'List organizations in the authorized tenant.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiResponse({ status: 200, type: OrganizationListResponseSchema })
  @ApiErrorResponses(400, 401, 404, 429, 500, 503)
  async organizations(@Req() request: Request, @Param('tenantId', ParseUUIDPipe) tenantId: string) {
    if (!request.principalId) throw new NotFoundException();
    const organizations = await this.access.listOrganizations(request.principalId, tenantId);
    return {
      items: organizations.map((organization) => ({
        organizationId: organization.organization_id,
        tenantId: organization.tenant_id,
        name: organization.name,
        status: organization.status,
        rowVersion: Number(organization.row_version),
      })),
    };
  }

  @Post('tenants/:tenantId/organizations')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Create an organization in the authorized tenant.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiBody({ type: CreateOrganizationRequestSchema })
  @ApiHeader({
    name: 'Idempotency-Key',
    required: true,
    schema: { type: 'string', minLength: 8, maxLength: 128 },
  })
  @ApiResponse({
    status: 201,
    type: OrganizationSchema,
    headers: {
      Location: { schema: { type: 'string' } },
      ETag: { schema: { type: 'string' } },
    },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 413, 422, 429, 500, 503)
  async createOrganization(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() body: { name?: unknown },
  ): Promise<void> {
    if (!request.principalId) throw new NotFoundException();
    if (!body || Object.keys(body).some((key) => key !== 'name')) {
      throw new UnprocessableEntityException('The request contains an unsupported field');
    }
    const result = await this.access.createOrganization(
      request.principalId,
      tenantId,
      body?.name,
      idempotencyKey,
      request.correlationId,
    );
    const organization = result.resource;
    response
      .status(201)
      .setHeader(
        'Location',
        `/api/v1/tenants/${tenantId}/organizations/${organization.organization_id}`,
      )
      .setHeader('ETag', `"${organization.row_version}"`)
      .json({
        organizationId: organization.organization_id,
        tenantId: organization.tenant_id,
        name: organization.name,
        status: organization.status,
        rowVersion: Number(organization.row_version),
      });
  }

  @Get('tenants/:tenantId/memberships')
  @ApiOperation({ summary: 'List memberships in the authorized tenant.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiResponse({ status: 200, type: MembershipListResponseSchema })
  @ApiErrorResponses(400, 401, 404, 429, 500, 503)
  async memberships(@Req() request: Request, @Param('tenantId', ParseUUIDPipe) tenantId: string) {
    if (!request.principalId) throw new NotFoundException();
    const memberships = await this.access.listMemberships(request.principalId, tenantId);
    return {
      items: memberships.map((membership) => ({
        membershipId: membership.membership_id,
        tenantId: membership.tenant_id,
        principalId: membership.principal_id,
        status: membership.status,
        roleKeys: membership.role_keys,
        rowVersion: Number(membership.row_version),
      })),
    };
  }

  @Post('tenants/:tenantId/memberships')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Add an existing active principal to the authorized tenant.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiBody({ type: CreateMembershipRequestSchema })
  @ApiHeader({
    name: 'Idempotency-Key',
    required: true,
    schema: { type: 'string', minLength: 8, maxLength: 128 },
  })
  @ApiResponse({
    status: 201,
    type: MembershipSchema,
    headers: {
      Location: { schema: { type: 'string' } },
      ETag: { schema: { type: 'string' } },
    },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 413, 422, 429, 500, 503)
  async createMembership(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() body: { principalId?: unknown; roleKeys?: unknown },
  ): Promise<void> {
    if (!request.principalId) throw new NotFoundException();
    if (
      !body ||
      Object.keys(body).some((key) => !['principalId', 'roleKeys'].includes(key)) ||
      typeof body.principalId !== 'string' ||
      !/^[0-9a-f-]{36}$/i.test(body.principalId)
    ) {
      throw new UnprocessableEntityException('Membership request is invalid');
    }
    const result = await this.access.createMembership(
      request.principalId,
      tenantId,
      body.principalId,
      body.roleKeys,
      idempotencyKey,
      request.correlationId,
    );
    const membership = result.resource;
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/memberships/${membership.membership_id}`)
      .setHeader('ETag', `"${membership.row_version}"`)
      .json({
        membershipId: membership.membership_id,
        tenantId: membership.tenant_id,
        principalId: membership.principal_id,
        status: membership.status,
        roleKeys: membership.role_keys,
        rowVersion: Number(membership.row_version),
      });
  }

  @Patch('tenants/:tenantId/memberships/:membershipId')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Change membership lifecycle status using a strong ETag precondition.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'membershipId', format: 'uuid' })
  @ApiHeader({
    name: 'If-Match',
    required: true,
    schema: { type: 'string', pattern: '^"[1-9][0-9]*"$' },
  })
  @ApiBody({ type: UpdateMembershipRequestSchema })
  @ApiResponse({
    status: 200,
    type: MembershipSchema,
    headers: { ETag: { schema: { type: 'string' } } },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 412, 413, 422, 428, 429, 500, 503)
  async updateMembershipStatus(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('membershipId', ParseUUIDPipe) membershipId: string,
    @Headers('if-match') ifMatch: string | undefined,
    @Body() body: { status?: unknown },
  ): Promise<void> {
    if (!ifMatch) throw new HttpException('If-Match is required', 428);
    const version = this.parseIfMatch(ifMatch);
    if (!body || Object.keys(body).some((key) => key !== 'status')) {
      throw new UnprocessableEntityException('The request contains an unsupported field');
    }
    if (!request.principalId) throw new NotFoundException();
    const membership = await this.access.updateMembershipStatus(
      request.principalId,
      tenantId,
      membershipId,
      version,
      body.status,
      request.correlationId,
    );
    response.setHeader('ETag', `"${membership.row_version}"`).json({
      membershipId: membership.membership_id,
      tenantId: membership.tenant_id,
      principalId: membership.principal_id,
      status: membership.status,
      roleKeys: membership.role_keys,
      rowVersion: Number(membership.row_version),
    });
  }

  @Patch('tenants/:tenantId/organizations/:organizationId')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Update organization metadata using a strong ETag precondition.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'organizationId', format: 'uuid' })
  @ApiHeader({
    name: 'If-Match',
    required: true,
    schema: { type: 'string', pattern: '^"[1-9][0-9]*"$' },
  })
  @ApiBody({ type: UpdateOrganizationRequestSchema })
  @ApiResponse({
    status: 200,
    type: OrganizationSchema,
    headers: { ETag: { schema: { type: 'string' } } },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 412, 413, 422, 428, 429, 500, 503)
  async updateOrganization(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('organizationId', ParseUUIDPipe) organizationId: string,
    @Headers('if-match') ifMatch: string | undefined,
    @Body() body: { name?: unknown },
  ): Promise<void> {
    if (!ifMatch) throw new HttpException('If-Match is required', 428);
    const match = /^"([1-9][0-9]*)"$/.exec(ifMatch);
    if (!match) throw new BadRequestException('If-Match is invalid');
    if (!body || Object.keys(body).some((key) => key !== 'name')) {
      throw new UnprocessableEntityException('The request contains an unsupported field');
    }
    if (!request.principalId) throw new NotFoundException();
    const organization = await this.access.updateOrganization(
      request.principalId,
      tenantId,
      organizationId,
      Number(match[1]),
      body.name,
      request.correlationId,
    );
    response.setHeader('ETag', `"${organization.row_version}"`).json({
      organizationId: organization.organization_id,
      tenantId: organization.tenant_id,
      name: organization.name,
      status: organization.status,
      rowVersion: Number(organization.row_version),
    });
  }

  @Put('tenants/:tenantId/memberships/:membershipId/roles')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Replace membership roles under the fixed D02 role matrix.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'membershipId', format: 'uuid' })
  @ApiHeader({
    name: 'If-Match',
    required: true,
    schema: { type: 'string', pattern: '^"[1-9][0-9]*"$' },
  })
  @ApiBody({ type: ReplaceMembershipRolesRequestSchema })
  @ApiResponse({
    status: 200,
    type: MembershipSchema,
    headers: { ETag: { schema: { type: 'string' } } },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 412, 413, 422, 428, 429, 500, 503)
  async replaceMembershipRoles(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('membershipId', ParseUUIDPipe) membershipId: string,
    @Headers('if-match') ifMatch: string | undefined,
    @Body() body: { roleKeys?: unknown },
  ): Promise<void> {
    if (!ifMatch) throw new HttpException('If-Match is required', 428);
    const version = this.parseIfMatch(ifMatch);
    if (!body || Object.keys(body).some((key) => key !== 'roleKeys')) {
      throw new UnprocessableEntityException('The request contains an unsupported field');
    }
    if (!request.principalId) throw new NotFoundException();
    const membership = await this.access.replaceMembershipRoles(
      request.principalId,
      tenantId,
      membershipId,
      version,
      body.roleKeys,
      request.correlationId,
    );
    response.setHeader('ETag', `"${membership.row_version}"`).json({
      membershipId: membership.membership_id,
      tenantId: membership.tenant_id,
      principalId: membership.principal_id,
      status: membership.status,
      roleKeys: membership.role_keys,
      rowVersion: Number(membership.row_version),
    });
  }

  @Get('tenants/:tenantId/organizations/:organizationId/workspaces')
  @ApiOperation({ summary: 'List workspaces in the authorized organization.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'organizationId', format: 'uuid' })
  @ApiResponse({ status: 200, type: WorkspaceListResponseSchema })
  @ApiErrorResponses(400, 401, 404, 429, 500, 503)
  async workspaces(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('organizationId', ParseUUIDPipe) organizationId: string,
  ) {
    if (!request.principalId) throw new NotFoundException();
    const workspaces = await this.access.listWorkspaces(
      request.principalId,
      tenantId,
      organizationId,
    );
    return {
      items: workspaces.map((workspace) => ({
        workspaceId: workspace.workspace_id,
        tenantId: workspace.tenant_id,
        organizationId: workspace.organization_id,
        name: workspace.name,
        description: workspace.description,
        status: workspace.status,
        rowVersion: Number(workspace.row_version),
        createdAt: workspace.created_at,
        updatedAt: workspace.updated_at,
      })),
    };
  }

  @Get('tenants/:tenantId/workspaces/:workspaceId')
  @ApiOperation({ summary: 'Read one authorized workspace.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'workspaceId', format: 'uuid' })
  @ApiResponse({ status: 200, type: WorkspaceSchema })
  @ApiErrorResponses(400, 401, 404, 429, 500, 503)
  async workspace(
    @Req() request: Request,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('workspaceId', ParseUUIDPipe) workspaceId: string,
  ) {
    if (!request.principalId) throw new NotFoundException();
    const resource = await this.access.readWorkspace(request.principalId, tenantId, workspaceId);
    return {
      workspaceId: resource.workspace_id,
      tenantId: resource.tenant_id,
      organizationId: resource.organization_id,
      name: resource.name,
      description: resource.description,
      status: resource.status,
      rowVersion: Number(resource.row_version),
      createdAt: resource.created_at,
      updatedAt: resource.updated_at,
    };
  }

  @Patch('tenants/:tenantId/workspaces/:workspaceId')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Update workspace metadata using a strong ETag precondition.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'workspaceId', format: 'uuid' })
  @ApiHeader({
    name: 'If-Match',
    required: true,
    schema: { type: 'string', pattern: '^"[1-9][0-9]*"$' },
  })
  @ApiBody({ type: UpdateWorkspaceRequestSchema })
  @ApiResponse({
    status: 200,
    type: WorkspaceSchema,
    headers: { ETag: { schema: { type: 'string' } } },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 412, 413, 422, 428, 429, 500, 503)
  async updateWorkspace(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('workspaceId', ParseUUIDPipe) workspaceId: string,
    @Headers('if-match') ifMatch: string | undefined,
    @Body() body: { name?: unknown; description?: unknown },
  ): Promise<void> {
    if (!ifMatch) throw new HttpException('If-Match is required', 428);
    const match = /^"([1-9][0-9]*)"$/.exec(ifMatch);
    if (!match) throw new BadRequestException('If-Match is invalid');
    if (Object.keys(body ?? {}).some((key) => !['name', 'description'].includes(key))) {
      throw new UnprocessableEntityException('The request contains an unsupported field');
    }
    if (!request.principalId) throw new NotFoundException();
    const resource = await this.access.updateWorkspace(
      request.principalId,
      tenantId,
      workspaceId,
      Number(match[1]),
      body?.name,
      body?.description,
      request.correlationId,
    );
    response.setHeader('ETag', `"${resource.row_version}"`).json({
      workspaceId: resource.workspace_id,
      tenantId: resource.tenant_id,
      organizationId: resource.organization_id,
      name: resource.name,
      description: resource.description,
      status: resource.status,
      rowVersion: Number(resource.row_version),
      createdAt: resource.created_at,
      updatedAt: resource.updated_at,
    });
  }

  @Post('tenants/:tenantId/organizations/:organizationId/workspaces')
  @UseGuards(CsrfGuard)
  @ApiCsrfHeaders()
  @ApiOperation({ summary: 'Create an organization workspace with idempotent replay.' })
  @ApiParam({ name: 'tenantId', format: 'uuid' })
  @ApiParam({ name: 'organizationId', format: 'uuid' })
  @ApiBody({ type: CreateWorkspaceRequestSchema })
  @ApiHeader({
    name: 'Idempotency-Key',
    required: true,
    schema: { type: 'string', minLength: 8, maxLength: 128 },
  })
  @ApiResponse({
    status: 201,
    type: WorkspaceSchema,
    headers: {
      Location: { schema: { type: 'string' } },
      ETag: { schema: { type: 'string' } },
    },
  })
  @ApiErrorResponses(400, 401, 403, 404, 409, 413, 422, 429, 500, 503)
  async createWorkspace(
    @Req() request: Request,
    @Res() response: Response,
    @Param('tenantId', ParseUUIDPipe) tenantId: string,
    @Param('organizationId', ParseUUIDPipe) organizationId: string,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() body: { name?: unknown; description?: unknown },
  ): Promise<void> {
    if (!request.principalId) throw new NotFoundException();
    if (!body || Object.keys(body).some((key) => !['name', 'description'].includes(key))) {
      throw new UnprocessableEntityException('The request contains an unsupported field');
    }
    const result = await this.access.createWorkspace(
      request.principalId,
      tenantId,
      organizationId,
      body?.name,
      body?.description,
      idempotencyKey,
      request.correlationId,
    );
    const workspace = result.resource;
    response
      .status(201)
      .setHeader('Location', `/api/v1/tenants/${tenantId}/workspaces/${workspace.workspace_id}`)
      .setHeader('ETag', `"${workspace.row_version}"`)
      .json({
        workspaceId: workspace.workspace_id,
        tenantId: workspace.tenant_id,
        organizationId: workspace.organization_id,
        name: workspace.name,
        description: workspace.description,
        status: workspace.status,
        rowVersion: Number(workspace.row_version),
        createdAt: workspace.created_at,
        updatedAt: workspace.updated_at,
      });
  }

  private parseIfMatch(header: string): number {
    const match = /^"([1-9][0-9]*)"$/.exec(header);
    if (!match) throw new BadRequestException('If-Match is invalid');
    const version = Number(match[1]);
    if (!Number.isSafeInteger(version)) throw new BadRequestException('If-Match is invalid');
    return version;
  }
}
