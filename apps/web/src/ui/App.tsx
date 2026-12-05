import type { Page } from '@fibermap/contracts';
import type { FormEvent, JSX } from 'react';
import { useEffect, useState } from 'react';
import { rateLimitMessage } from './api-error.js';
import { EquipmentPanel } from './EquipmentPanel.js';
import { FiberPanel } from './FiberPanel.js';
import { InventoryPanel } from './InventoryPanel.js';

interface MeResponse {
  principalId: string;
  displayName?: string;
  platformRoleKeys: string[];
  tenants: Array<{ tenantId: string; slug: string; displayName: string; roleKeys: string[] }>;
}

interface Workspace {
  workspaceId: string;
  tenantId: string;
  organizationId: string;
  name: string;
  description?: string;
  status: string;
  rowVersion: number;
  createdAt: string;
  updatedAt: string;
}

interface Organization {
  organizationId: string;
  tenantId: string;
  name: string;
  status: string;
  rowVersion: number;
}

interface Membership {
  membershipId: string;
  tenantId: string;
  principalId: string;
  status: string;
  roleKeys: string[];
  rowVersion: number;
}

interface AuditEvent {
  eventId: string;
  sequence: number;
  occurredAt: string;
  eventType: string;
  actorRef: string;
  objectRef: string | null;
  requestId: string;
  event: unknown;
}

interface AuditEventsPage {
  items: AuditEvent[];
  nextCursor: string | null;
}

interface AuditVerification {
  verified: boolean;
  lastVerifiedSequence: number;
  failureSequence: number | null;
  failureReason: string | null;
  headSequence: number;
}

interface PlatformStatus {
  api: string;
  database: string;
  worker: string;
  activeWorkerCount: number;
  outbox: { pendingCount: number; leasedCount: number; deadLetterCount: number };
  buildVersion: string;
}

async function request<T>(
  path: string,
  init: RequestInit = {},
): Promise<{ data: T; etag?: string }> {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) headers.set('Content-Type', 'application/json');
  const response = await fetch(path, { ...init, headers, credentials: 'same-origin' });
  if (!response.ok) {
    const rateLimitError = rateLimitMessage(response);
    if (rateLimitError) throw new Error(rateLimitError);
    if (response.status === 401) throw new Error('You are signed out. Please sign in again.');
    if (response.status === 403 || response.status === 404)
      throw new Error('This operation is not permitted.');
    const body = (await response.json().catch(() => ({}))) as { message?: string };
    throw new Error(body.message ?? `Request failed (${response.status}).`);
  }
  const data = (response.status === 204 ? undefined : await response.json()) as T;
  return { data, etag: response.headers.get('ETag') ?? undefined };
}

export function App(): JSX.Element {
  const [me, setMe] = useState<MeResponse | null>(null);
  const [tenantId, setTenantId] = useState(
    new URLSearchParams(location.search).get('tenant') ?? '',
  );
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [memberships, setMemberships] = useState<Membership[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [auditNextCursor, setAuditNextCursor] = useState<string | null>(null);
  const [auditPageLoading, setAuditPageLoading] = useState(false);
  const [platformAuditEvents, setPlatformAuditEvents] = useState<AuditEvent[]>([]);
  const [platformAuditNextCursor, setPlatformAuditNextCursor] = useState<string | null>(null);
  const [platformAuditPageLoading, setPlatformAuditPageLoading] = useState(false);
  const [auditVerification, setAuditVerification] = useState<AuditVerification | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [platformStatus, setPlatformStatus] = useState<PlatformStatus | null>(null);
  const [organizationId, setOrganizationId] = useState('');
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [workspaceLoading, setWorkspaceLoading] = useState(false);
  const [workspacesLoadedFor, setWorkspacesLoadedFor] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [editingOrganizationName, setEditingOrganizationName] = useState('');
  const [tenantSlug, setTenantSlug] = useState('');
  const [tenantName, setTenantName] = useState('');
  const [memberPrincipalId, setMemberPrincipalId] = useState('');
  const [memberRoleKeys, setMemberRoleKeys] = useState<string[]>(['tenant_viewer']);
  const [csrf, setCsrf] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void request<MeResponse>('/api/v1/me')
      .then(({ data }) => setMe(data))
      .catch(() => setMe(null));
    void request<{ token: string }>('/api/v1/session/csrf')
      .then(({ data }) => setCsrf(data.token))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!tenantId) return;
    const query = `tenant=${encodeURIComponent(tenantId)}`;
    history.replaceState(null, '', `/?${query}`);
    void request<Page<Organization>>(`/api/v1/tenants/${tenantId}/organizations?limit=100`)
      .then(({ data }) => {
        setOrganizations(data.items);
        setOrganizationId(data.items[0]?.organizationId ?? '');
        setEditingOrganizationName(data.items[0]?.name ?? '');
      })
      .catch((cause: Error) => setError(cause.message));
  }, [tenantId]);

  useEffect(() => {
    if (!tenantId || !organizationId) {
      setWorkspaces([]);
      setWorkspacesLoadedFor('');
      setWorkspaceLoading(false);
      return;
    }
    const controller = new AbortController();
    const requestKey = `${tenantId}:${organizationId}`;
    setWorkspaces([]);
    setWorkspacesLoadedFor('');
    setWorkspaceLoading(true);
    void request<Page<Workspace>>(
      `/api/v1/tenants/${tenantId}/organizations/${organizationId}/workspaces?limit=100`,
      { signal: controller.signal },
    )
      .then(({ data }) => {
        if (!controller.signal.aborted) {
          setWorkspaces(data.items);
          setWorkspacesLoadedFor(requestKey);
        }
      })
      .catch((cause: Error) => {
        if (!controller.signal.aborted) setError(cause.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setWorkspaceLoading(false);
      });
    return () => controller.abort();
  }, [tenantId, organizationId]);

  async function createWorkspace(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!tenantId || !organizationId || !name.trim()) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Workspace>(
        `/api/v1/tenants/${tenantId}/organizations/${organizationId}/workspaces`,
        {
          method: 'POST',
          headers: { 'Idempotency-Key': crypto.randomUUID(), 'X-CSRF-Token': csrf },
          body: JSON.stringify({ name: name.trim(), description: description.trim() || undefined }),
        },
      );
      setWorkspaces((current) => [result.data, ...current]);
      setName('');
      setDescription('');
      setNotice('Workspace created and audit recorded.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Workspace could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function createTenant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!me || !tenantSlug.trim() || !tenantName.trim()) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<{
        tenantId: string;
        slug: string;
        displayName: string;
        initialOwnerMembershipId: string;
      }>('/api/v1/tenants', {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID(), 'X-CSRF-Token': csrf },
        body: JSON.stringify({
          slug: tenantSlug.trim(),
          displayName: tenantName.trim(),
          initialOwnerPrincipalId: me.principalId,
        }),
      });
      const refreshed = await request<MeResponse>('/api/v1/me');
      setMe(refreshed.data);
      setTenantId(result.data.tenantId);
      setTenantSlug('');
      setTenantName('');
      setNotice('Tenant provisioned with an initial owner and audit record.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Tenant could not be provisioned.');
    } finally {
      setBusy(false);
    }
  }

  async function createOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!tenantId || !organizationName.trim()) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Organization>(`/api/v1/tenants/${tenantId}/organizations`, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID(), 'X-CSRF-Token': csrf },
        body: JSON.stringify({ name: organizationName.trim() }),
      });
      setOrganizations((current) => [result.data, ...current]);
      setOrganizationId(result.data.organizationId);
      setEditingOrganizationName(result.data.name);
      setOrganizationName('');
      setNotice('Organization created and audited.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Organization could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function updateOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const selectedOrganization = organizations.find(
      (organization) => organization.organizationId === organizationId,
    );
    if (!tenantId || !selectedOrganization || !editingOrganizationName.trim()) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Organization>(
        `/api/v1/tenants/${tenantId}/organizations/${selectedOrganization.organizationId}`,
        {
          method: 'PATCH',
          headers: {
            'If-Match': `"${selectedOrganization.rowVersion}"`,
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({ name: editingOrganizationName.trim() }),
        },
      );
      setOrganizations((current) =>
        current.map((organization) =>
          organization.organizationId === result.data.organizationId ? result.data : organization,
        ),
      );
      setEditingOrganizationName(result.data.name);
      setNotice('Organization updated and audit recorded.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Organization could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  async function createMembership(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const owner = me?.tenants
      .find((tenant) => tenant.tenantId === tenantId)
      ?.roleKeys.includes('tenant_owner');
    const allowedRoles = owner
      ? ['tenant_admin', 'tenant_editor', 'tenant_viewer', 'audit_reader', 'tenant_owner']
      : ['tenant_editor', 'tenant_viewer', 'audit_reader'];
    const roleKeys = memberRoleKeys.filter((role) => allowedRoles.includes(role));
    if (!tenantId || !memberPrincipalId.trim() || roleKeys.length === 0) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Membership>(`/api/v1/tenants/${tenantId}/memberships`, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID(), 'X-CSRF-Token': csrf },
        body: JSON.stringify({ principalId: memberPrincipalId.trim(), roleKeys }),
      });
      setMemberships((current) => [result.data, ...current]);
      setMemberPrincipalId('');
      setNotice('Membership created and audited.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Membership could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function replaceMemberRoles(event: FormEvent<HTMLFormElement>, membership: Membership) {
    event.preventDefault();
    if (!tenantId) return;
    const roleKeys = new FormData(event.currentTarget).getAll('roleKey').map(String);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Membership>(
        `/api/v1/tenants/${tenantId}/memberships/${membership.membershipId}/roles`,
        {
          method: 'PUT',
          headers: {
            'If-Match': `"${membership.rowVersion}"`,
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({ roleKeys }),
        },
      );
      setMemberships((current) =>
        current.map((item) => (item.membershipId === membership.membershipId ? result.data : item)),
      );
      setNotice('Membership roles updated and audited.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Membership roles could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  async function revokeMembership(membership: Membership) {
    if (!tenantId) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Membership>(
        `/api/v1/tenants/${tenantId}/memberships/${membership.membershipId}`,
        {
          method: 'PATCH',
          headers: {
            'If-Match': `"${membership.rowVersion}"`,
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({ status: 'REVOKED' }),
        },
      );
      setMemberships((current) =>
        current.map((item) => (item.membershipId === membership.membershipId ? result.data : item)),
      );
      setNotice('Membership revoked and audited.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Membership could not be revoked.');
    } finally {
      setBusy(false);
    }
  }

  async function updateWorkspace(event: FormEvent<HTMLFormElement>, workspace: Workspace) {
    event.preventDefault();
    if (!tenantId) return;
    const formData = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request<Workspace>(
        `/api/v1/tenants/${tenantId}/workspaces/${workspace.workspaceId}`,
        {
          method: 'PATCH',
          headers: {
            'If-Match': `"${workspace.rowVersion}"`,
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({
            name: String(formData.get('name') ?? ''),
            description: String(formData.get('description') ?? ''),
          }),
        },
      );
      setWorkspaces((current) =>
        current.map((item) => (item.workspaceId === workspace.workspaceId ? result.data : item)),
      );
      setNotice('Workspace updated and audited.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Workspace could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  const selectedTenant = me?.tenants.find((tenant) => tenant.tenantId === tenantId);
  const canEditWorkspace = selectedTenant?.roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin', 'tenant_editor'].includes(role),
  );
  const canManageOrganizations = selectedTenant?.roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin'].includes(role),
  );
  const canManageMemberships = canManageOrganizations;
  const canReadAudit = selectedTenant?.roleKeys.includes('audit_reader') ?? false;
  const assignableRoles = selectedTenant?.roleKeys.includes('tenant_owner')
    ? ['tenant_admin', 'tenant_editor', 'tenant_viewer', 'audit_reader', 'tenant_owner']
    : ['tenant_editor', 'tenant_viewer', 'audit_reader'];
  const workspaceListReady =
    Boolean(tenantId && organizationId) &&
    workspacesLoadedFor === `${tenantId}:${organizationId}` &&
    !workspaceLoading;

  useEffect(() => {
    if (!tenantId || !canManageMemberships) {
      setMemberships([]);
      return;
    }
    void request<Page<Membership>>(`/api/v1/tenants/${tenantId}/memberships?limit=100`)
      .then(({ data }) => setMemberships(data.items))
      .catch((cause: Error) => setError(cause.message));
  }, [tenantId, canManageMemberships]);

  useEffect(() => {
    if (!tenantId || !canReadAudit) {
      setAuditEvents([]);
      setAuditNextCursor(null);
      setAuditVerification(null);
      setAuditLoading(false);
      return;
    }
    setAuditLoading(true);
    void Promise.all([
      request<AuditEventsPage>(`/api/v1/tenants/${tenantId}/audit/events?limit=100`),
      request<AuditVerification>(`/api/v1/tenants/${tenantId}/audit/verify`),
    ])
      .then(([events, verification]) => {
        setAuditEvents(events.data.items);
        setAuditNextCursor(events.data.nextCursor);
        setAuditVerification(verification.data);
      })
      .catch((cause: Error) => setError(cause.message))
      .finally(() => setAuditLoading(false));
  }, [tenantId, canReadAudit]);

  useEffect(() => {
    if (me?.platformRoleKeys.includes('platform_audit_reader')) {
      void request<AuditEventsPage>('/api/v1/platform/audit/events?limit=100')
        .then(({ data }) => {
          setPlatformAuditEvents(data.items);
          setPlatformAuditNextCursor(data.nextCursor);
        })
        .catch((cause: Error) => setError(cause.message));
    } else {
      setPlatformAuditEvents([]);
      setPlatformAuditNextCursor(null);
    }
  }, [me]);

  async function loadMoreAudit(): Promise<void> {
    if (!tenantId || !auditNextCursor || auditPageLoading) return;
    setAuditPageLoading(true);
    try {
      const { data } = await request<AuditEventsPage>(
        `/api/v1/tenants/${tenantId}/audit/events?limit=100&cursor=${encodeURIComponent(auditNextCursor)}`,
      );
      setAuditEvents((current) => [...current, ...data.items]);
      setAuditNextCursor(data.nextCursor);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not load the next audit page.');
    } finally {
      setAuditPageLoading(false);
    }
  }

  async function loadMorePlatformAudit(): Promise<void> {
    if (!platformAuditNextCursor || platformAuditPageLoading) return;
    setPlatformAuditPageLoading(true);
    try {
      const { data } = await request<AuditEventsPage>(
        `/api/v1/platform/audit/events?limit=100&cursor=${encodeURIComponent(platformAuditNextCursor)}`,
      );
      setPlatformAuditEvents((current) => [...current, ...data.items]);
      setPlatformAuditNextCursor(data.nextCursor);
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : 'Could not load the next platform audit page.',
      );
    } finally {
      setPlatformAuditPageLoading(false);
    }
  }

  useEffect(() => {
    if (!me?.platformRoleKeys.includes('platform_operator')) {
      setPlatformStatus(null);
      return;
    }
    void request<PlatformStatus>('/api/v1/platform/status')
      .then(({ data }) => setPlatformStatus(data))
      .catch((cause: Error) => setError(cause.message));
  }, [me]);

  if (!me) {
    return (
      <main className="shell">
        <header className="hero">
          <p className="eyebrow">Fiber Infrastructure Management</p>
          <h1>FiberMap</h1>
          <p>Secure foundation for tenant-scoped infrastructure operations.</p>
          <a className="button" href="/auth/login">
            Sign in
          </a>
        </header>
        {error && (
          <p className="notice error" role="alert">
            {error}
          </p>
        )}
      </main>
    );
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">FiberMap</p>
          <h1>Engineering workspace</h1>
        </div>
        <form action="/auth/logout" method="post">
          <input type="hidden" name="csrfToken" value={csrf} />
          <button className="button secondary" type="submit">
            Sign out
          </button>
        </form>
      </header>

      <section className="card" aria-labelledby="tenant-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Signed in as {me.displayName ?? me.principalId}</p>
            <h2 id="tenant-heading">Choose a tenant</h2>
          </div>
          <label className="field compact">
            <span>Authorized tenant</span>
            <select value={tenantId} onChange={(event) => setTenantId(event.target.value)}>
              <option value="">Select tenant</option>
              {me.tenants.map((tenant) => (
                <option key={tenant.tenantId} value={tenant.tenantId}>
                  {tenant.displayName}
                </option>
              ))}
            </select>
          </label>
        </div>
      </section>

      {me.platformRoleKeys.includes('platform_operator') && (
        <section className="card" aria-labelledby="platform-heading">
          <p className="eyebrow">Platform administration</p>
          <h2 id="platform-heading">Provision a tenant</h2>
          <form className="stack" onSubmit={(event) => void createTenant(event)}>
            <label className="field">
              <span>Tenant slug</span>
              <input
                maxLength={63}
                pattern="[a-z0-9]+(-[a-z0-9]+)*"
                required
                value={tenantSlug}
                onChange={(event) => setTenantSlug(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Tenant display name</span>
              <input
                maxLength={200}
                required
                value={tenantName}
                onChange={(event) => setTenantName(event.target.value)}
              />
            </label>
            <button className="button" type="submit" disabled={busy}>
              {busy ? 'Provisioning…' : 'Create tenant for my account'}
            </button>
          </form>
        </section>
      )}

      {me.platformRoleKeys.includes('platform_operator') && (
        <section className="card" aria-labelledby="platform-status-heading">
          <p className="eyebrow">D12 operational view</p>
          <h2 id="platform-status-heading">Platform status</h2>
          {platformStatus ? (
            <dl className="status-grid">
              <div>
                <dt>API</dt>
                <dd>{platformStatus.api}</dd>
              </div>
              <div>
                <dt>Database</dt>
                <dd>{platformStatus.database}</dd>
              </div>
              <div>
                <dt>Worker</dt>
                <dd>{platformStatus.worker}</dd>
              </div>
              <div>
                <dt>Active workers</dt>
                <dd>{platformStatus.activeWorkerCount}</dd>
              </div>
              <div>
                <dt>Pending events</dt>
                <dd>{platformStatus.outbox.pendingCount}</dd>
              </div>
              <div>
                <dt>Leased events</dt>
                <dd>{platformStatus.outbox.leasedCount}</dd>
              </div>
              <div>
                <dt>Dead letters</dt>
                <dd>{platformStatus.outbox.deadLetterCount}</dd>
              </div>
              <div>
                <dt>Build</dt>
                <dd>{platformStatus.buildVersion}</dd>
              </div>
            </dl>
          ) : (
            <p className="muted" role="status">
              Loading platform status…
            </p>
          )}
        </section>
      )}

      {tenantId && (
        <section className="grid">
          <article className="card">
            <p className="eyebrow">Tenant workspace</p>
            <h2>Organizations</h2>
            <label className="field">
              <span>Organization</span>
              <select
                value={organizationId}
                onChange={(event) => {
                  const selectedId = event.target.value;
                  setOrganizationId(selectedId);
                  setEditingOrganizationName(
                    organizations.find((organization) => organization.organizationId === selectedId)
                      ?.name ?? '',
                  );
                }}
              >
                <option value="">Select organization</option>
                {organizations.map((organization) => (
                  <option key={organization.organizationId} value={organization.organizationId}>
                    {organization.name}
                  </option>
                ))}
              </select>
            </label>
            {organizations.length === 0 && <p className="muted">No organizations are available.</p>}
            {canManageOrganizations && (
              <form className="stack" onSubmit={(event) => void createOrganization(event)}>
                <label className="field">
                  <span>New organization</span>
                  <input
                    maxLength={200}
                    required
                    value={organizationName}
                    onChange={(event) => setOrganizationName(event.target.value)}
                  />
                </label>
                <button className="button secondary" type="submit" disabled={busy}>
                  Create organization
                </button>
              </form>
            )}
            {canManageOrganizations && organizationId && (
              <form className="stack" onSubmit={(event) => void updateOrganization(event)}>
                <label className="field">
                  <span>Organization name</span>
                  <input
                    maxLength={200}
                    required
                    value={editingOrganizationName}
                    onChange={(event) => setEditingOrganizationName(event.target.value)}
                  />
                </label>
                <button className="button secondary" type="submit" disabled={busy}>
                  Save organization
                </button>
              </form>
            )}
          </article>

          {canEditWorkspace && (
            <article className="card">
              <p className="eyebrow">D02-owned metadata</p>
              <h2>Create workspace</h2>
              <form className="stack" onSubmit={(event) => void createWorkspace(event)}>
                <label className="field">
                  <span>Name</span>
                  <input
                    maxLength={120}
                    required
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                  />
                </label>
                <label className="field">
                  <span>Description (optional)</span>
                  <textarea
                    maxLength={2000}
                    rows={3}
                    value={description}
                    onChange={(event) => setDescription(event.target.value)}
                  />
                </label>
                <button className="button" type="submit" disabled={busy || !workspaceListReady}>
                  {busy ? 'Saving…' : 'Create workspace'}
                </button>
              </form>
            </article>
          )}
        </section>
      )}

      {tenantId && selectedTenant && (
        <InventoryPanel tenantId={tenantId} roleKeys={selectedTenant.roleKeys} csrf={csrf} />
      )}
      {tenantId && selectedTenant && (
        <EquipmentPanel tenantId={tenantId} roleKeys={selectedTenant.roleKeys} csrf={csrf} />
      )}
      {tenantId && selectedTenant && (
        <FiberPanel tenantId={tenantId} roleKeys={selectedTenant.roleKeys} csrf={csrf} />
      )}
      {tenantId && canReadAudit && (
        <section className="card" aria-labelledby="audit-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">D11 immutable evidence</p>
              <h2 id="audit-heading">Tenant audit</h2>
            </div>
            <span className={auditVerification?.verified ? 'status' : 'status warning'}>
              {auditLoading
                ? 'checking chain…'
                : auditVerification?.verified
                  ? `verified through ${auditVerification.lastVerifiedSequence}`
                  : 'verification unavailable'}
            </span>
          </div>
          {auditVerification?.failureReason && (
            <p className="notice error" role="alert">
              Chain verification failed at event {auditVerification.failureSequence}:{' '}
              {auditVerification.failureReason}
            </p>
          )}
          {auditLoading ? (
            <p className="muted" role="status">
              Loading audit history…
            </p>
          ) : auditEvents.length === 0 ? (
            <p className="muted">No audit events are available.</p>
          ) : (
            <ol className="audit-list">
              {auditEvents.map((event) => (
                <li key={event.eventId}>
                  <div className="section-heading">
                    <strong>{event.eventType}</strong>
                    <time dateTime={event.occurredAt}>
                      {new Date(event.occurredAt).toLocaleString()}
                    </time>
                  </div>
                  <p className="muted">
                    #{event.sequence} · {event.actorRef} · {event.objectRef ?? 'scope event'}
                  </p>
                  <details>
                    <summary>Event details</summary>
                    <pre>{JSON.stringify(event.event, null, 2)}</pre>
                  </details>
                </li>
              ))}
            </ol>
          )}
          {auditNextCursor && (
            <button type="button" disabled={auditPageLoading} onClick={() => void loadMoreAudit()}>
              {auditPageLoading ? 'Loading audit events…' : 'Load more audit events'}
            </button>
          )}
        </section>
      )}

      {me.platformRoleKeys.includes('platform_audit_reader') && (
        <section className="card" aria-labelledby="platform-audit-heading">
          <p className="eyebrow">Deployment audit scope</p>
          <h2 id="platform-audit-heading">Platform audit</h2>
          {platformAuditEvents.length === 0 ? (
            <p className="muted">No platform audit events are available.</p>
          ) : (
            <ol className="audit-list">
              {platformAuditEvents.map((event) => (
                <li key={event.eventId}>
                  <div className="section-heading">
                    <strong>{event.eventType}</strong>
                    <time dateTime={event.occurredAt}>
                      {new Date(event.occurredAt).toLocaleString()}
                    </time>
                  </div>
                  <p className="muted">
                    #{event.sequence} · {event.actorRef} · {event.objectRef ?? 'scope event'}
                  </p>
                </li>
              ))}
            </ol>
          )}
          {platformAuditNextCursor && (
            <button
              type="button"
              disabled={platformAuditPageLoading}
              onClick={() => void loadMorePlatformAudit()}
            >
              {platformAuditPageLoading
                ? 'Loading platform audit events…'
                : 'Load more platform audit events'}
            </button>
          )}
        </section>
      )}

      {tenantId && canManageMemberships && (
        <section className="card" aria-labelledby="membership-heading">
          <p className="eyebrow">D02 fixed-role access</p>
          <h2 id="membership-heading">Memberships</h2>
          <form className="stack" onSubmit={(event) => void createMembership(event)}>
            <label className="field">
              <span>Existing principal UUID</span>
              <input
                required
                pattern="[0-9a-fA-F-]{36}"
                value={memberPrincipalId}
                onChange={(event) => setMemberPrincipalId(event.target.value)}
              />
            </label>
            <fieldset className="role-picker">
              <legend>Fixed roles</legend>
              {assignableRoles.map((role) => (
                <label key={role}>
                  <input
                    type="checkbox"
                    checked={memberRoleKeys.includes(role)}
                    onChange={(event) =>
                      setMemberRoleKeys((current) =>
                        event.target.checked
                          ? [...new Set([...current, role])]
                          : current.filter((item) => item !== role),
                      )
                    }
                  />
                  {role.replaceAll('_', ' ')}
                </label>
              ))}
            </fieldset>
            <button className="button secondary" type="submit" disabled={busy}>
              Add existing member
            </button>
          </form>
          <ul className="membership-list">
            {memberships.map((membership) => {
              const actorIsOwner = selectedTenant?.roleKeys.includes('tenant_owner') ?? false;
              const mayManageOwner = actorIsOwner || !membership.roleKeys.includes('tenant_owner');
              return (
                <li className="member-card" key={membership.membershipId}>
                  <div>
                    <strong>{membership.principalId}</strong>
                    <p className="muted">{membership.status.toLowerCase()}</p>
                  </div>
                  {membership.status === 'ACTIVE' && mayManageOwner && (
                    <form
                      className="member-roles"
                      onSubmit={(event) => void replaceMemberRoles(event, membership)}
                    >
                      {assignableRoles.map((role) => (
                        <label key={role}>
                          <input
                            type="checkbox"
                            name="roleKey"
                            value={role}
                            defaultChecked={membership.roleKeys.includes(role)}
                          />
                          {role.replaceAll('_', ' ')}
                        </label>
                      ))}
                      <button className="button secondary" type="submit" disabled={busy}>
                        Save roles
                      </button>
                    </form>
                  )}
                  {membership.status === 'ACTIVE' &&
                    membership.principalId !== me.principalId &&
                    mayManageOwner && (
                      <button
                        className="button secondary"
                        type="button"
                        disabled={busy}
                        onClick={() => void revokeMembership(membership)}
                      >
                        Revoke member
                      </button>
                    )}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {tenantId && (
        <section className="card" aria-labelledby="workspace-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Authorized records only</p>
              <h2 id="workspace-heading">Workspaces</h2>
            </div>
            <span className="count">{workspaces.length} shown</span>
          </div>
          {workspaces.length === 0 ? (
            <p className="muted">No workspaces in this organization yet.</p>
          ) : (
            <ul className="workspace-list">
              {workspaces.map((workspace) => (
                <li key={workspace.workspaceId}>
                  {canEditWorkspace ? (
                    <form
                      className="workspace-edit"
                      onSubmit={(event) => void updateWorkspace(event, workspace)}
                    >
                      <label className="field">
                        <span>Workspace name</span>
                        <input name="name" maxLength={200} required defaultValue={workspace.name} />
                      </label>
                      <label className="field">
                        <span>Description</span>
                        <textarea
                          name="description"
                          maxLength={2000}
                          rows={2}
                          defaultValue={workspace.description ?? ''}
                        />
                      </label>
                      <div className="section-heading">
                        <span className="status">{workspace.status.toLowerCase()}</span>
                        <button className="button secondary" type="submit" disabled={busy}>
                          Save workspace
                        </button>
                      </div>
                    </form>
                  ) : (
                    <div>
                      <strong>{workspace.name}</strong>
                      <p>{workspace.description || 'No description'}</p>
                      <span className="status">{workspace.status.toLowerCase()}</span>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
      {notice && (
        <p className="notice success" role="status">
          {notice}
        </p>
      )}
      {error && (
        <p className="notice error" role="alert">
          {error}
        </p>
      )}
      <footer>
        Tenant IDs in the URL are scope requests; the server rechecks membership and permission on
        every request.
      </footer>
    </main>
  );
}
