import { createHash, randomUUID } from 'node:crypto';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  PreconditionFailedException,
  UnprocessableEntityException,
} from '@nestjs/common';
import canonicalize from 'canonicalize';
import type { PoolClient, QueryResultRow } from 'pg';
import { loadConfig } from '../../config.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from '../../infrastructure/database.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { IdentityService } from '../identity/identity.service.js';

interface TenantRow extends QueryResultRow {
  tenant_id: string;
  slug: string;
  display_name: string;
  role_keys: string[];
}

interface TenantProvisionRow extends QueryResultRow {
  tenant_id: string;
  slug: string;
  display_name: string;
  status: string;
  initial_owner_membership_id: string;
  row_version: string;
}

interface OrganizationRow extends QueryResultRow {
  organization_id: string;
  tenant_id: string;
  name: string;
  status: string;
  row_version: string;
}

interface WorkspaceRow extends QueryResultRow {
  workspace_id: string;
  tenant_id: string;
  organization_id: string;
  name: string;
  description: string | null;
  status: string;
  row_version: string;
  created_at: Date;
  updated_at: Date;
}

interface MembershipRow extends QueryResultRow {
  membership_id: string;
  tenant_id: string;
  principal_id: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
  row_version: string;
  created_at: Date;
  updated_at: Date;
  role_keys: string[];
}

@Injectable()
export class AccessService {
  constructor(
    private readonly database: DatabaseService,
    private readonly identity: IdentityService,
  ) {}

  async listMyTenants(principalId: string): Promise<TenantRow[]> {
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'access', async () => {
        await this.database.setRequestContext(client, principalId);
        const result = await client.query<TenantRow>(
          `SELECT t.id AS tenant_id, t.slug, t.display_name,
                  COALESCE(array_agg(DISTINCT mr.role_key) FILTER (WHERE mr.role_key IS NOT NULL), '{}') AS role_keys
           FROM access.tenant AS t
           JOIN access.membership AS m ON m.tenant_id = t.id
           LEFT JOIN access.membership_role AS mr
             ON mr.tenant_id = m.tenant_id AND mr.membership_id = m.id AND mr.revoked_at IS NULL
           WHERE m.principal_id = $1::uuid AND m.status = 'ACTIVE' AND t.status = 'ACTIVE'
           GROUP BY t.id, t.slug, t.display_name
           ORDER BY t.display_name, t.id`,
          [principalId],
        );
        return result.rows;
      }),
    );
  }

  async setPlatformOutboxRecoveryRole(
    actorId: string,
    targetPrincipalId: string,
    roleKey: 'platform_outbox_recovery_requester' | 'platform_outbox_recovery_approver',
    grant: boolean,
    requestId: string,
  ): Promise<boolean> {
    return this.withPlatformOperatorAccess(actorId, async (client) => {
      const result = await client.query<{ changed: boolean }>(
        `SELECT access.set_platform_outbox_recovery_role(
          $1::uuid,$2::uuid,$3::uuid,$4,$5::boolean,$6
        ) AS changed`,
        [loadConfig().platformScopeId, actorId, targetPrincipalId, roleKey, grant, requestId],
      );
      return result.rows[0]?.changed ?? false;
    });
  }

  async listMyPlatformRoleKeys(principalId: string): Promise<string[]> {
    const scopeId = loadConfig().platformScopeId;
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'access', async () => {
        await this.database.setRequestContext(client, principalId);
        const result = await client.query<{ role_key: string }>(
          'SELECT role_key FROM access.list_my_platform_roles($1::uuid, $2::uuid)',
          [scopeId, principalId],
        );
        return result.rows.map((row) => row.role_key);
      }),
    );
  }

  async createTenantWithOwner(
    principalId: string,
    rawSlug: unknown,
    rawDisplayName: unknown,
    initialOwnerPrincipalId: string,
    idempotencyKey: string | undefined,
    requestId: string,
  ): Promise<{ resource: TenantProvisionRow; replayed: boolean }> {
    const slug = this.normalizeSlug(rawSlug);
    const displayName = this.normalizeName(rawDisplayName);
    const scopeId = loadConfig().platformScopeId;
    const key = this.validateIdempotencyKey(idempotencyKey);
    const route = '/api/v1/tenants';
    const bodyHash = this.hashBody({ slug, displayName, initialOwnerPrincipalId });

    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'access', async () => {
        await this.database.setRequestContext(client, principalId);
        const replay = await this.reserveIdempotency(
          client,
          'PLATFORM',
          scopeId,
          principalId,
          route,
          key,
          bodyHash,
        );
        if (replay) {
          const existing = await client.query<TenantProvisionRow>(
            `SELECT * FROM access.read_tenant_provision_result(
              $1::uuid, $2::uuid, $3::uuid
            )`,
            [principalId, scopeId, replay.resourceRef],
          );
          if (!existing.rows[0])
            throw new ConflictException('The provisioned tenant is unavailable');
          return { resource: existing.rows[0], replayed: true };
        }

        const provisioned = await client.query<{
          created_tenant_id: string;
          owner_membership_id: string;
        }>(
          `SELECT * FROM access.create_tenant_with_owner(
            $1::uuid, $2::uuid, $3, $4, $5, $6::uuid
          )`,
          [principalId, scopeId, slug, slug, displayName, initialOwnerPrincipalId],
        );
        const created: TenantProvisionRow = {
          tenant_id: provisioned.rows[0].created_tenant_id,
          slug,
          display_name: displayName,
          status: 'ACTIVE',
          initial_owner_membership_id: provisioned.rows[0].owner_membership_id,
          row_version: '1',
        };
        await this.appendCriticalEvent(client, {
          scopeKind: 'PLATFORM',
          scopeId,
          principalId,
          requestId,
          eventType: 'platform.tenant.provisioned',
          objectRef: created.tenant_id,
          changedFields: ['slug', 'displayName', 'initialOwnerPrincipalId'],
        });
        await this.appendCriticalEvent(client, {
          scopeKind: 'TENANT',
          scopeId: created.tenant_id,
          principalId,
          requestId,
          eventType: 'tenant.created',
          objectRef: created.tenant_id,
          changedFields: ['slug', 'displayName'],
        });
        await this.enqueue(client, {
          scopeKind: 'TENANT',
          scopeId: created.tenant_id,
          aggregateRef: created.tenant_id,
          aggregateVersion: Number(created.row_version),
          eventType: 'tenant.created',
          payload: {
            tenantId: created.tenant_id,
            slug,
            displayName,
            initialOwnerMembershipId: created.initial_owner_membership_id,
          },
        });
        await this.completeIdempotency(
          client,
          'PLATFORM',
          scopeId,
          principalId,
          route,
          key,
          201,
          created.tenant_id,
        );
        return { resource: created, replayed: false };
      }),
    );
  }

  async listOrganizations(principalId: string, tenantId: string): Promise<OrganizationRow[]> {
    return this.withTenantAccess(principalId, tenantId, ['workspace.read'], async (client) => {
      const result = await client.query<OrganizationRow>(
        `SELECT id AS organization_id, tenant_id, name, status, row_version
         FROM access.organization WHERE tenant_id = $1::uuid ORDER BY name, id`,
        [tenantId],
      );
      return result.rows;
    });
  }

  async listMemberships(principalId: string, tenantId: string): Promise<MembershipRow[]> {
    return this.withTenantAccess(principalId, tenantId, ['membership.read'], async (client) => {
      const result = await client.query<MembershipRow>(
        `SELECT m.id AS membership_id, m.tenant_id, m.principal_id, m.status,
                m.row_version, m.created_at, m.updated_at,
                COALESCE(array_agg(DISTINCT mr.role_key) FILTER (WHERE mr.role_key IS NOT NULL), '{}') AS role_keys
         FROM access.membership AS m
         LEFT JOIN access.membership_role AS mr
           ON mr.tenant_id = m.tenant_id AND mr.membership_id = m.id AND mr.revoked_at IS NULL
         WHERE m.tenant_id = $1::uuid
         GROUP BY m.tenant_id, m.id
         ORDER BY m.created_at, m.id`,
        [tenantId],
      );
      return result.rows;
    });
  }

  async withTenantAuditAccess<T>(
    principalId: string,
    tenantId: string,
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    return this.withTenantAccess(principalId, tenantId, ['audit.tenant.read'], work);
  }

  async withPlatformAuditAccess<T>(
    principalId: string,
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const scopeId = loadConfig().platformScopeId;
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'access', async () => {
        await this.database.setRequestContext(client, principalId);
        const result = await client.query<{ role_key: string }>(
          'SELECT role_key FROM access.list_my_platform_roles($1::uuid, $2::uuid)',
          [scopeId, principalId],
        );
        if (!result.rows.some((row) => row.role_key === 'platform_audit_reader')) {
          throw new NotFoundException('Resource not found');
        }
        return work(client);
      }),
    );
  }

  async withPlatformOperatorAccess<T>(
    principalId: string,
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const scopeId = loadConfig().platformScopeId;
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'access', async () => {
        await this.database.setPlatformRequestContext(client, principalId, scopeId);
        const result = await client.query<{ role_key: string }>(
          'SELECT role_key FROM access.list_my_platform_roles($1::uuid, $2::uuid)',
          [scopeId, principalId],
        );
        if (!result.rows.some((row) => row.role_key === 'platform_operator')) {
          throw new NotFoundException('Resource not found');
        }
        return work(client);
      }),
    );
  }

  async createMembership(
    actorId: string,
    tenantId: string,
    targetPrincipalId: string,
    rawRoleKeys: unknown,
    idempotencyKey: string | undefined,
    requestId: string,
  ): Promise<{ resource: MembershipRow; replayed: boolean }> {
    const roleKeys = this.normalizeRoleKeys(rawRoleKeys);
    const route = `/api/v1/tenants/${tenantId}/memberships`;
    const key = this.validateIdempotencyKey(idempotencyKey);
    const bodyHash = this.hashBody({ targetPrincipalId, roleKeys });
    return this.withTenantAccess(
      actorId,
      tenantId,
      ['membership.manage'],
      async (client, actorRoleKeys) => {
        if (actorId === targetPrincipalId) {
          throw new ConflictException('An actor cannot grant roles to their own membership');
        }
        this.assertRoleGrantAllowed(actorRoleKeys, roleKeys);
        const replay = await this.reserveIdempotency(
          client,
          'TENANT',
          tenantId,
          actorId,
          route,
          key,
          bodyHash,
        );
        if (replay) {
          const resource = await this.getMembership(client, tenantId, replay.resourceRef);
          return { resource, replayed: true };
        }

        let created: { membership_id: string } | undefined;
        try {
          created = await this.database.withRole(client, 'access', async () => {
            const result = await client.query<{ membership_id: string; row_version: string }>(
              `SELECT * FROM access.create_membership_with_roles(
                $1::uuid,$2::uuid,$3::uuid,$4::text[],$5
              )`,
              [actorId, tenantId, targetPrincipalId, roleKeys, requestId],
            );
            return result.rows[0];
          });
        } catch (error) {
          throw this.mapMembershipMutationError(error);
        }
        const membershipId = created?.membership_id;
        if (!membershipId) throw new ConflictException('Membership creation did not complete');
        await this.completeIdempotency(
          client,
          'TENANT',
          tenantId,
          actorId,
          route,
          key,
          201,
          membershipId,
        );
        return {
          resource: await this.getMembership(client, tenantId, membershipId),
          replayed: false,
        };
      },
    );
  }

  async updateMembershipStatus(
    actorId: string,
    tenantId: string,
    membershipId: string,
    expectedVersion: number,
    status: unknown,
    requestId: string,
  ): Promise<MembershipRow> {
    if (!['ACTIVE', 'SUSPENDED', 'REVOKED'].includes(String(status))) {
      throw new UnprocessableEntityException('Membership status is invalid');
    }
    return this.withTenantAccess(actorId, tenantId, ['membership.manage'], async (client) => {
      try {
        await this.database.withRole(client, 'access', () =>
          client.query(
            `SELECT * FROM access.update_membership_status_controlled(
                $1::uuid,$2::uuid,$3::uuid,$4::bigint,$5,$6
              )`,
            [actorId, tenantId, membershipId, expectedVersion, String(status), requestId],
          ),
        );
      } catch (error) {
        throw this.mapMembershipMutationError(error);
      }
      return this.getMembership(client, tenantId, membershipId);
    });
  }

  async replaceMembershipRoles(
    actorId: string,
    tenantId: string,
    membershipId: string,
    expectedVersion: number,
    rawRoleKeys: unknown,
    requestId: string,
  ): Promise<MembershipRow> {
    const roleKeys = this.normalizeRoleKeys(rawRoleKeys);
    return this.withTenantAccess(
      actorId,
      tenantId,
      ['membership.manage'],
      async (client, actorRoleKeys) => {
        this.assertRoleGrantAllowed(actorRoleKeys, roleKeys);
        try {
          await this.database.withRole(client, 'access', () =>
            client.query(
              `SELECT * FROM access.replace_membership_roles_controlled(
                $1::uuid,$2::uuid,$3::uuid,$4::bigint,$5::text[],$6
              )`,
              [actorId, tenantId, membershipId, expectedVersion, roleKeys, requestId],
            ),
          );
        } catch (error) {
          throw this.mapMembershipMutationError(error);
        }
        return this.getMembership(client, tenantId, membershipId);
      },
    );
  }

  async createOrganization(
    principalId: string,
    tenantId: string,
    rawName: unknown,
    idempotencyKey: string | undefined,
    requestId: string,
  ): Promise<{ resource: OrganizationRow; replayed: boolean }> {
    const name = this.normalizeName(rawName);
    const route = `/api/v1/tenants/${tenantId}/organizations`;
    const key = this.validateIdempotencyKey(idempotencyKey);
    const bodyHash = this.hashBody({ name });

    return this.withTenantAccess(principalId, tenantId, ['organization.create'], async (client) => {
      const replay = await this.reserveIdempotency(
        client,
        'TENANT',
        tenantId,
        principalId,
        route,
        key,
        bodyHash,
      );
      if (replay) {
        const resource = await this.getOrganization(client, tenantId, replay.resourceRef);
        return { resource, replayed: true };
      }

      const created = await client.query<OrganizationRow>(
        `INSERT INTO access.organization(tenant_id, name, name_key)
         VALUES ($1::uuid, $2, $3)
         RETURNING id AS organization_id, tenant_id, name, status, row_version`,
        [tenantId, name, name],
      );
      const organization = created.rows[0];
      await this.appendCriticalEvent(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        principalId,
        requestId,
        eventType: 'organization.created',
        objectRef: organization.organization_id,
        changedFields: ['name'],
      });
      await this.enqueue(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        aggregateRef: organization.organization_id,
        aggregateVersion: Number(organization.row_version),
        eventType: 'organization.created',
        payload: { organizationId: organization.organization_id, name },
      });
      await this.completeIdempotency(
        client,
        'TENANT',
        tenantId,
        principalId,
        route,
        key,
        201,
        organization.organization_id,
      );
      return { resource: organization, replayed: false };
    });
  }

  async updateOrganization(
    principalId: string,
    tenantId: string,
    organizationId: string,
    expectedVersion: number,
    rawName: unknown,
    requestId: string,
  ): Promise<OrganizationRow> {
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
      throw new BadRequestException('If-Match must contain a valid ETag');
    }
    const name = this.normalizeName(rawName);
    return this.withTenantAccess(principalId, tenantId, ['organization.update'], async (client) => {
      const current = await client.query<OrganizationRow>(
        `SELECT id AS organization_id, tenant_id, name, status, row_version
           FROM access.organization
          WHERE tenant_id = $1::uuid AND id = $2::uuid
          FOR UPDATE`,
        [tenantId, organizationId],
      );
      const existing = current.rows[0];
      if (!existing) throw new NotFoundException('Resource not found');
      if (Number(existing.row_version) !== expectedVersion) {
        throw new PreconditionFailedException('The resource has changed; reload and retry');
      }

      const updated = await client.query<OrganizationRow>(
        `UPDATE access.organization
            SET name = $3, name_key = $4, row_version = row_version + 1, updated_at = now()
          WHERE tenant_id = $1::uuid AND id = $2::uuid
          RETURNING id AS organization_id, tenant_id, name, status, row_version`,
        [tenantId, organizationId, name, name],
      );
      const resource = updated.rows[0];
      await this.appendCriticalEvent(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        principalId,
        requestId,
        eventType: 'organization.updated',
        objectRef: organizationId,
        changedFields: ['name'],
      });
      await this.enqueue(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        aggregateRef: organizationId,
        aggregateVersion: Number(resource.row_version),
        eventType: 'organization.updated',
        payload: { organizationId, name },
      });
      return resource;
    });
  }

  async listWorkspaces(
    principalId: string,
    tenantId: string,
    organizationId: string,
  ): Promise<WorkspaceRow[]> {
    return this.withTenantAccess(principalId, tenantId, ['workspace.read'], async (client) => {
      const organization = await client.query(
        'SELECT 1 FROM access.organization WHERE tenant_id = $1::uuid AND id = $2::uuid',
        [tenantId, organizationId],
      );
      if (!organization.rowCount) throw new NotFoundException('Resource not found');
      const result = await client.query<WorkspaceRow>(
        `SELECT id AS workspace_id, tenant_id, organization_id, name, description, status,
                row_version, created_at, updated_at
         FROM access.workspace WHERE tenant_id = $1::uuid AND organization_id = $2::uuid
         ORDER BY name, id`,
        [tenantId, organizationId],
      );
      return result.rows;
    });
  }

  async readWorkspace(
    principalId: string,
    tenantId: string,
    workspaceId: string,
  ): Promise<WorkspaceRow> {
    return this.withTenantAccess(principalId, tenantId, ['workspace.read'], async (client) => {
      const result = await client.query<WorkspaceRow>(
        `SELECT id AS workspace_id, tenant_id, organization_id, name, description, status,
                row_version, created_at, updated_at
         FROM access.workspace WHERE tenant_id = $1::uuid AND id = $2::uuid`,
        [tenantId, workspaceId],
      );
      const workspace = result.rows[0];
      if (!workspace) throw new NotFoundException('Resource not found');
      return workspace;
    });
  }

  async createWorkspace(
    principalId: string,
    tenantId: string,
    organizationId: string,
    rawName: unknown,
    rawDescription: unknown,
    idempotencyKey: string | undefined,
    requestId: string,
  ): Promise<{ resource: WorkspaceRow; replayed: boolean }> {
    const name = this.normalizeName(rawName);
    const description = this.normalizeDescription(rawDescription);
    const route = `/api/v1/tenants/${tenantId}/organizations/${organizationId}/workspaces`;
    const key = this.validateIdempotencyKey(idempotencyKey);
    const bodyHash = this.hashBody({ name, description });

    return this.withTenantAccess(principalId, tenantId, ['workspace.create'], async (client) => {
      const organization = await client.query(
        'SELECT 1 FROM access.organization WHERE tenant_id = $1::uuid AND id = $2::uuid',
        [tenantId, organizationId],
      );
      if (!organization.rowCount) throw new NotFoundException('Resource not found');

      const replay = await this.reserveIdempotency(
        client,
        'TENANT',
        tenantId,
        principalId,
        route,
        key,
        bodyHash,
      );
      if (replay) {
        const resource = await this.getWorkspace(
          client,
          tenantId,
          organizationId,
          replay.resourceRef,
        );
        return { resource, replayed: true };
      }

      const created = await client.query<WorkspaceRow>(
        `INSERT INTO access.workspace(tenant_id, organization_id, name, name_key, description)
         VALUES ($1::uuid, $2::uuid, $3, $4, $5)
         RETURNING id AS workspace_id, tenant_id, organization_id, name, description, status,
                   row_version, created_at, updated_at`,
        [tenantId, organizationId, name, name, description],
      );
      const workspace = created.rows[0];
      await this.appendCriticalEvent(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        principalId,
        requestId,
        eventType: 'workspace.created',
        objectRef: workspace.workspace_id,
        changedFields: ['name', 'description'],
      });
      await this.enqueue(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        aggregateRef: workspace.workspace_id,
        aggregateVersion: Number(workspace.row_version),
        eventType: 'workspace.created',
        payload: {
          workspaceId: workspace.workspace_id,
          organizationId,
          name,
          description,
        },
      });
      await this.completeIdempotency(
        client,
        'TENANT',
        tenantId,
        principalId,
        route,
        key,
        201,
        workspace.workspace_id,
      );
      return { resource: workspace, replayed: false };
    });
  }

  async updateWorkspace(
    principalId: string,
    tenantId: string,
    workspaceId: string,
    expectedVersion: number,
    rawName: unknown,
    rawDescription: unknown,
    requestId: string,
  ): Promise<WorkspaceRow> {
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
      throw new BadRequestException('If-Match must contain a valid ETag');
    }
    const changes: Record<string, unknown> = {};
    if (rawName !== undefined) changes.name = this.normalizeName(rawName);
    if (rawDescription !== undefined)
      changes.description = this.normalizeDescription(rawDescription);
    if (!Object.keys(changes).length) throw new BadRequestException('A nonempty patch is required');

    return this.withTenantAccess(principalId, tenantId, ['workspace.update'], async (client) => {
      const current = await client.query<WorkspaceRow>(
        `SELECT id AS workspace_id, tenant_id, organization_id, name, description, status,
                row_version, created_at, updated_at
         FROM access.workspace WHERE tenant_id = $1::uuid AND id = $2::uuid FOR UPDATE`,
        [tenantId, workspaceId],
      );
      const existing = current.rows[0];
      if (!existing) throw new NotFoundException('Resource not found');
      if (Number(existing.row_version) !== expectedVersion) {
        throw new PreconditionFailedException('The resource has changed; reload and retry');
      }

      const nextName = (changes.name as string | undefined) ?? existing.name;
      const nextDescription =
        (changes.description as string | null | undefined) ??
        (Object.hasOwn(changes, 'description') ? null : existing.description);
      const updated = await client.query<WorkspaceRow>(
        `UPDATE access.workspace
         SET name = $3, name_key = $4, description = $5,
             row_version = row_version + 1, updated_at = now()
         WHERE tenant_id = $1::uuid AND id = $2::uuid
         RETURNING id AS workspace_id, tenant_id, organization_id, name, description, status,
                   row_version, created_at, updated_at`,
        [tenantId, workspaceId, nextName, nextName, nextDescription],
      );
      const resource = updated.rows[0];
      await this.appendCriticalEvent(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        principalId,
        requestId,
        eventType: 'workspace.updated',
        objectRef: workspaceId,
        changedFields: Object.keys(changes),
      });
      await this.enqueue(client, {
        scopeKind: 'TENANT',
        scopeId: tenantId,
        aggregateRef: workspaceId,
        aggregateVersion: Number(resource.row_version),
        eventType: 'workspace.updated',
        payload: {
          workspaceId,
          changedFields: Object.keys(changes),
          rowVersion: Number(resource.row_version),
        },
      });
      return resource;
    });
  }

  private async withTenantAccess<T>(
    principalId: string,
    tenantId: string,
    permissions: string[],
    work: (client: PoolClient, actorRoleKeys: string[]) => Promise<T>,
  ): Promise<T> {
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'access', async () => {
        await this.database.setRequestContext(client, principalId, tenantId);
        for (const permission of permissions) {
          const authorization = await client.query<{ authorized: boolean }>(
            'SELECT access.authorize_tenant_permission($1::uuid, $2::uuid, $3) AS authorized',
            [tenantId, principalId, permission],
          );
          if (!authorization.rows[0]?.authorized) {
            throw new NotFoundException('Resource not found');
          }
        }

        const membership = await client.query<{ role_keys: string[] }>(
          `SELECT COALESCE(array_agg(DISTINCT mr.role_key) FILTER (WHERE mr.role_key IS NOT NULL), '{}') AS role_keys
           FROM access.membership AS m
           LEFT JOIN access.membership_role AS mr
             ON mr.tenant_id = m.tenant_id AND mr.membership_id = m.id AND mr.revoked_at IS NULL
           WHERE m.tenant_id = $1::uuid AND m.principal_id = $2::uuid AND m.status = 'ACTIVE'
           GROUP BY m.id`,
          [tenantId, principalId],
        );
        const roleKeys = membership.rows[0]?.role_keys ?? [];
        if (roleKeys.length === 0) throw new NotFoundException('Resource not found');

        if (!(await this.identity.isActiveInTransaction(client, principalId))) {
          throw new NotFoundException('Resource not found');
        }

        return this.database.withRole(client, 'access', async () => {
          const tenant = await client.query(
            "SELECT 1 FROM access.tenant WHERE id = $1::uuid AND status = 'ACTIVE'",
            [tenantId],
          );
          if (!tenant.rowCount) throw new NotFoundException('Resource not found');
          return work(client, roleKeys);
        });
      }),
    );
  }

  private normalizeRoleKeys(value: unknown): string[] {
    const allowed = new Set([
      'tenant_owner',
      'tenant_admin',
      'tenant_editor',
      'tenant_viewer',
      'audit_reader',
      'tenant_outbox_recovery_requester',
      'tenant_outbox_recovery_approver',
    ]);
    if (
      !Array.isArray(value) ||
      value.length === 0 ||
      value.some((role) => typeof role !== 'string' || !allowed.has(role))
    ) {
      throw new UnprocessableEntityException(
        'Role keys must be a nonempty list of fixed tenant roles',
      );
    }
    const distinct = [...new Set(value as string[])].sort();
    if (distinct.length !== value.length)
      throw new UnprocessableEntityException('Role keys must be unique');
    return distinct;
  }

  private assertRoleGrantAllowed(actorRoleKeys: string[], targetRoleKeys: string[]): void {
    const isOwner = actorRoleKeys.includes('tenant_owner');
    const allowed = isOwner
      ? new Set([
          'tenant_owner',
          'tenant_admin',
          'tenant_editor',
          'tenant_viewer',
          'audit_reader',
          'tenant_outbox_recovery_requester',
          'tenant_outbox_recovery_approver',
        ])
      : new Set(['tenant_editor', 'tenant_viewer', 'audit_reader']);
    if (targetRoleKeys.some((role) => !allowed.has(role))) {
      throw new NotFoundException('Resource not found');
    }
  }

  private mapMembershipMutationError(error: unknown): Error {
    const code =
      typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      typeof error.code === 'string'
        ? error.code
        : '';
    if (code === '42501' || code === 'P0002') return new NotFoundException('Resource not found');
    if (code === 'PT412' || code === '40001') {
      return new PreconditionFailedException('The membership has changed; reload and retry');
    }
    if (code === '23505') return new ConflictException('The membership or role already exists');
    if (code === '23514')
      return new ConflictException('The membership invariant prevents this change');
    if (code === '22023')
      return new UnprocessableEntityException('The membership request is invalid');
    return error instanceof Error ? error : new Error('Membership operation failed');
  }

  private async getMembership(
    client: PoolClient,
    tenantId: string,
    membershipId: string,
  ): Promise<MembershipRow> {
    const result = await client.query<MembershipRow>(
      `SELECT m.id AS membership_id, m.tenant_id, m.principal_id, m.status,
              m.row_version, m.created_at, m.updated_at,
              COALESCE(array_agg(DISTINCT mr.role_key) FILTER (WHERE mr.role_key IS NOT NULL), '{}') AS role_keys
       FROM access.membership AS m
       LEFT JOIN access.membership_role AS mr
         ON mr.tenant_id = m.tenant_id AND mr.membership_id = m.id AND mr.revoked_at IS NULL
       WHERE m.tenant_id = $1::uuid AND m.id = $2::uuid
       GROUP BY m.tenant_id, m.id`,
      [tenantId, membershipId],
    );
    const membership = result.rows[0];
    if (!membership) throw new NotFoundException('Resource not found');
    return membership;
  }

  private normalizeName(value: unknown): string {
    if (typeof value !== 'string') throw new UnprocessableEntityException('A name is required');
    const normalized = value.trim().normalize('NFC');
    if (!normalized || normalized.length > 200)
      throw new UnprocessableEntityException('Name is invalid');
    return normalized;
  }

  private normalizeSlug(value: unknown): string {
    if (typeof value !== 'string')
      throw new UnprocessableEntityException('A tenant slug is required');
    const slug = value.trim().toLowerCase();
    if (slug.length < 3 || slug.length > 63 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
      throw new UnprocessableEntityException('Tenant slug is invalid');
    }
    return slug;
  }

  private normalizeDescription(value: unknown): string | null {
    if (value === undefined || value === null) return null;
    if (typeof value !== 'string') throw new UnprocessableEntityException('Description is invalid');
    const normalized = value.trim().normalize('NFC');
    if (normalized.length > 2000) throw new UnprocessableEntityException('Description is too long');
    return normalized || null;
  }

  private validateIdempotencyKey(key: string | undefined): string {
    if (!key || key.length < 8 || key.length > 128 || !/^[A-Za-z0-9._~-]+$/.test(key)) {
      throw new BadRequestException('A valid Idempotency-Key is required');
    }
    return key;
  }

  private hashBody(value: unknown): Buffer {
    const json = canonicalize(value);
    if (!json) throw new UnprocessableEntityException('Request body is invalid');
    return createHash('sha256').update(json, 'utf8').digest();
  }

  private async reserveIdempotency(
    client: PoolClient,
    scopeKind: 'TENANT' | 'PLATFORM',
    scopeId: string,
    principalId: string,
    route: string,
    key: string,
    bodyHash: Buffer,
  ): Promise<{ resourceRef: string } | null> {
    const result = await client.query<{ reserved: boolean }>(
      `SELECT infra.reserve_idempotency($1, $2::uuid, $3::uuid, $4, $5, $6, $7) AS reserved`,
      [
        scopeKind,
        scopeId,
        principalId,
        route,
        key,
        bodyHash,
        new Date(Date.now() + 24 * 60 * 60 * 1000),
      ],
    );
    if (result.rows[0]?.reserved) return null;

    const existing = await client.query<{
      request_hash: Buffer;
      response_status: number | null;
      resource_ref: string | null;
    }>(`SELECT * FROM infra.read_idempotency($1, $2::uuid, $3::uuid, $4, $5)`, [
      scopeKind,
      scopeId,
      principalId,
      route,
      key,
    ]);
    const row = existing.rows[0];
    if (!row) throw new ConflictException('The idempotency record is unavailable');
    if (!row.request_hash.equals(bodyHash)) {
      throw new ConflictException('The Idempotency-Key was already used with a different request');
    }
    if (row.response_status !== 201 || !row.resource_ref) {
      throw new ConflictException('The original request is still being processed');
    }
    return { resourceRef: row.resource_ref };
  }

  private async completeIdempotency(
    client: PoolClient,
    scopeKind: 'TENANT' | 'PLATFORM',
    scopeId: string,
    principalId: string,
    route: string,
    key: string,
    status: number,
    resourceRef: string,
  ): Promise<void> {
    await client.query(
      `SELECT infra.complete_idempotency($1, $2::uuid, $3::uuid, $4, $5, $6, $7::uuid)`,
      [scopeKind, scopeId, principalId, route, key, status, resourceRef],
    );
  }

  private async appendCriticalEvent(
    client: PoolClient,
    event: {
      scopeKind: 'TENANT' | 'PLATFORM';
      scopeId: string;
      principalId: string;
      requestId: string;
      eventType: string;
      objectRef: string;
      changedFields: string[];
    },
  ): Promise<void> {
    const payload = canonicalize({
      actorRef: event.principalId,
      changedFields: event.changedFields,
      eventType: event.eventType,
      objectRef: event.objectRef,
      requestId: event.requestId,
      schemaVersion: 1,
    });
    if (!payload) throw new Error('Could not canonicalize critical audit event');
    await client.query(
      `SELECT * FROM audit.append_event(
        $1, $2::uuid, $3, 1, $4, $5, $6, $7::bytea
      )`,
      [
        event.scopeKind,
        event.scopeId,
        event.eventType,
        event.principalId,
        event.objectRef,
        event.requestId,
        Buffer.from(payload, 'utf8'),
      ],
    );
  }

  private async enqueue(
    client: PoolClient,
    event: {
      scopeKind: 'TENANT' | 'PLATFORM';
      scopeId: string;
      aggregateRef: string;
      aggregateVersion: number;
      eventType: string;
      payload: Record<string, unknown>;
    },
  ): Promise<void> {
    const eventId = randomUUID();
    const canonicalPayload = canonicalize({
      eventId,
      eventType: event.eventType,
      payload: event.payload,
      schemaVersion: 1,
    });
    if (!canonicalPayload) throw new Error('Could not canonicalize outbox event');
    await client.query(
      `SELECT infra.enqueue_outbox_event(
        $1::uuid, 'D02', $2::uuid, $3, $4, 1, $5, $6::uuid, $7::bytea
      )`,
      [
        eventId,
        event.aggregateRef,
        event.aggregateVersion,
        event.eventType,
        event.scopeKind,
        event.scopeId,
        Buffer.from(canonicalPayload, 'utf8'),
      ],
    );
  }

  private async getOrganization(
    client: PoolClient,
    tenantId: string,
    organizationId: string,
  ): Promise<OrganizationRow> {
    const result = await client.query<OrganizationRow>(
      `SELECT id AS organization_id, tenant_id, name, status, row_version
       FROM access.organization WHERE tenant_id = $1::uuid AND id = $2::uuid`,
      [tenantId, organizationId],
    );
    const resource = result.rows[0];
    if (!resource) throw new ConflictException('The created resource is no longer accessible');
    return resource;
  }

  private async getWorkspace(
    client: PoolClient,
    tenantId: string,
    organizationId: string,
    workspaceId: string,
  ): Promise<WorkspaceRow> {
    const result = await client.query<WorkspaceRow>(
      `SELECT id AS workspace_id, tenant_id, organization_id, name, description, status,
              row_version, created_at, updated_at
       FROM access.workspace
       WHERE tenant_id = $1::uuid AND organization_id = $2::uuid AND id = $3::uuid`,
      [tenantId, organizationId, workspaceId],
    );
    const resource = result.rows[0];
    if (!resource) throw new ConflictException('The created resource is no longer accessible');
    return resource;
  }
}
