import { createCipheriv, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { parseSetCookie } from 'cookie';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IdentityService } from '../../src/domains/identity/identity.service.js';
import { DatabaseService } from '../../src/infrastructure/database.service.js';

const api = process.env.TEST_API_URL ?? 'http://localhost:3000';
const issuer = process.env.OIDC_ISSUER ?? 'http://keycloak:8080/realms/fibermap';
const platformScopeId = process.env.FIM_PLATFORM_AUDIT_SCOPE_ID;
const appOrigin = new URL(process.env.APP_BASE_URL ?? 'http://localhost:3000').origin;
const enabled = Boolean(
  process.env.KC_BOOTSTRAP_ADMIN_USERNAME && process.env.KC_BOOTSTRAP_ADMIN_PASSWORD,
);
const integration = enabled ? describe : describe.skip;
const migrationPool = process.env.FIM_MIGRATION_DATABASE_URL
  ? new Pool({ connectionString: process.env.FIM_MIGRATION_DATABASE_URL, max: 1 })
  : undefined;
let adminToken = '';
let username = '';
let password = '';
let userId = '';

function requiredMigrationPool(): Pool {
  if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
  return migrationPool;
}

function requiredEnvironment(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required for OIDC integration tests`);
  return value;
}

function requiredValue(value: string | null | undefined, label: string): string {
  if (!value) throw new Error(`${label} is missing`);
  return value;
}

async function setIdentityAuditAppendPermission(grant: boolean): Promise<void> {
  const client = await requiredMigrationPool().connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE fm_d11_append_owner');
    await client.query(
      `${grant ? 'GRANT' : 'REVOKE'} EXECUTE ON FUNCTION audit.append_event(text, uuid, text, integer, text, text, text, bytea) ${grant ? 'TO' : 'FROM'} fm_d01_runtime`,
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

type CookieJar = Map<string, string>;

function attribute(attributes: string, name: string): string | undefined {
  const match = attributes.match(new RegExp(`\\b${name}=(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return match?.[1] ?? match?.[2] ?? match?.[3];
}

function addSetCookies(jar: CookieJar, url: URL, response: Response): void {
  for (const value of response.headers.getSetCookie()) {
    const parsed = parseSetCookie(value);
    if (parsed.value === undefined || parsed.maxAge === 0) jar.delete(parsed.name);
    else jar.set(parsed.name, parsed.value);
  }
  void url;
}

function cookieHeader(jar: CookieJar): string {
  return [...jar.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
}

async function adminRequest(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${new URL(issuer).origin}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${adminToken}`,
      ...(init.headers ?? {}),
    },
  });
}

async function makeUser(): Promise<void> {
  const tokenResponse = await fetch(
    `${issuer.replace('/realms/fibermap', '/realms/master')}/protocol/openid-connect/token`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: requiredEnvironment('KC_BOOTSTRAP_ADMIN_USERNAME'),
        password: requiredEnvironment('KC_BOOTSTRAP_ADMIN_PASSWORD'),
      }),
    },
  );
  expect(tokenResponse.status).toBe(200);
  adminToken = ((await tokenResponse.json()) as { access_token: string }).access_token;

  username = `p00-${randomBytes(8).toString('hex')}`;
  password = randomBytes(24).toString('base64url');
  const createResponse = await adminRequest('/admin/realms/fibermap/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username,
      enabled: true,
      email: `${username}@example.test`,
      emailVerified: true,
      firstName: 'Phase',
      lastName: 'Zero',
      requiredActions: [],
    }),
  });
  expect(createResponse.status).toBe(201);
  const location = createResponse.headers.get('location');
  expect(location).toBeTruthy();
  userId = requiredValue(
    requiredValue(location, 'Keycloak user location').split('/').at(-1),
    'Keycloak user ID',
  );

  const passwordResponse = await adminRequest(
    `/admin/realms/fibermap/users/${userId}/reset-password`,
    {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ type: 'password', value: password, temporary: false }),
    },
  );
  expect(passwordResponse.status).toBe(204);
}

async function makeAdditionalUser(): Promise<{ username: string; password: string }> {
  const additionalUsername = `p02-additional-${randomBytes(8).toString('hex')}`;
  const additionalPassword = randomBytes(24).toString('base64url');
  const createResponse = await adminRequest('/admin/realms/fibermap/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      username: additionalUsername,
      enabled: true,
      email: `${additionalUsername}@example.test`,
      emailVerified: true,
      firstName: 'Additional',
      lastName: 'Recovery',
      requiredActions: [],
    }),
  });
  expect(createResponse.status).toBe(201);
  const additionalUserId = requiredValue(
    requiredValue(createResponse.headers.get('location'), 'Additional Keycloak user location')
      .split('/')
      .at(-1),
    'Additional Keycloak user ID',
  );
  const passwordResponse = await adminRequest(
    `/admin/realms/fibermap/users/${additionalUserId}/reset-password`,
    {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ type: 'password', value: additionalPassword, temporary: false }),
    },
  );
  expect(passwordResponse.status).toBe(204);
  return { username: additionalUsername, password: additionalPassword };
}

async function waitForIdentityProvider(): Promise<void> {
  for (let attempt = 0; attempt < 90; attempt += 1) {
    try {
      const response = await fetch(`${issuer}/.well-known/openid-configuration`, {
        signal: AbortSignal.timeout(2000),
      });
      if (response.ok) {
        const metadata = (await response.json()) as { jwks_uri?: string };
        if (!metadata.jwks_uri) throw new Error('OIDC discovery document has no jwks_uri');
        const jwks = await fetch(metadata.jwks_uri, { signal: AbortSignal.timeout(2000) });
        if (!jwks.ok) throw new Error(`OIDC JWKS endpoint returned HTTP ${jwks.status}`);
        const keys = (await jwks.json()) as { keys?: unknown[] };
        if (!keys.keys?.length) throw new Error('OIDC JWKS endpoint contains no signing keys');
        return;
      }
    } catch {
      // Continue polling the local test IdP until its first boot completes.
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error('Keycloak did not become ready for OIDC integration testing');
}

async function authorizationCode(credentials?: { username: string; password: string }): Promise<{
  callbackUrl: URL;
  state: string;
  stateCookie: string;
  jar: CookieJar;
}> {
  const jar: CookieJar = new Map([['__Host-fm_session', 'attacker-fixed-session-value']]);
  const start = await fetch(`${api}/auth/login`, {
    redirect: 'manual',
    headers: { cookie: cookieHeader(jar) },
  });
  expect(start.status).toBe(302);
  addSetCookies(jar, new URL(api), start);
  const stateCookie = jar.get('__Host-fm_oidc_state');
  expect(stateCookie).toBeTruthy();
  const loginUsername = credentials?.username ?? username;
  const loginPassword = credentials?.password ?? password;

  let current = new URL(
    requiredValue(start.headers.get('location'), 'OIDC authorization redirect'),
  );
  expect(current.searchParams.get('response_type')).toBe('code');
  expect(current.searchParams.get('code_challenge_method')).toBe('S256');
  expect(current.searchParams.get('nonce')).toBeTruthy();
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const response = await fetch(current, {
      redirect: 'manual',
      headers: { cookie: cookieHeader(jar) },
    });
    addSetCookies(jar, current, response);
    const location = response.headers.get('location');
    if (location) {
      const next = new URL(location, current);
      if (next.pathname === '/auth/callback') {
        const callbackUrl = new URL(`${api}${next.pathname}${next.search}`);
        return {
          callbackUrl,
          state:
            current.searchParams.get('state') ?? requiredValue(stateCookie, 'OIDC state cookie'),
          stateCookie: requiredValue(stateCookie, 'OIDC state cookie'),
          jar,
        };
      }
      current = next;
      continue;
    }

    const html = await response.text();
    const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
    const form = forms.find((candidate) => {
      const attributes = candidate[1] ?? '';
      const contents = candidate[2] ?? '';
      return (
        attribute(attributes, 'id') === 'kc-form-login' ||
        (/name=["']username["']/i.test(contents) && /name=["']password["']/i.test(contents))
      );
    });
    if (!form) {
      const title = html.match(/<title>([^<]*)<\/title>/i)?.[1] ?? 'unknown page';
      const formTags = [...html.matchAll(/<form\b[^>]*>/gi)]
        .map((match) =>
          match[0].replace(/\baction=(?:"[^"]*"|'[^']*'|[^\s>]+)/i, 'action="[redacted]"'),
        )
        .join(' ');
      throw new Error(
        `Keycloak login form missing: HTTP ${response.status} ${title}; forms=${formTags}`,
      );
    }
    const action = attribute(form[1] ?? '', 'action')?.replaceAll('&amp;', '&');
    if (!action) throw new Error('Keycloak login form has no action URL');
    const formData = new URLSearchParams();
    for (const input of (form[2] ?? '').matchAll(/<input\b([^>]*)>/gi)) {
      const attributes = input[1] ?? '';
      if (attribute(attributes, 'type')?.toLowerCase() !== 'hidden') continue;
      const name = attribute(attributes, 'name');
      const value = attribute(attributes, 'value') ?? '';
      if (name) formData.set(name, value.replaceAll('&amp;', '&'));
    }
    formData.set('username', loginUsername);
    formData.set('password', loginPassword);
    current = new URL(action, current);
    const submitted = await fetch(current, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        cookie: cookieHeader(jar),
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: formData,
    });
    addSetCookies(jar, current, submitted);
    const redirect = submitted.headers.get('location');
    if (!redirect) throw new Error('Keycloak rejected the synthetic test principal login');
    const next = new URL(redirect, current);
    if (next.pathname === '/auth/callback') {
      const callbackUrl = new URL(`${api}${next.pathname}${next.search}`);
      return {
        callbackUrl,
        state: next.searchParams.get('state') ?? '',
        stateCookie: requiredValue(stateCookie, 'OIDC state cookie'),
        jar,
      };
    }
    current = next;
  }
  throw new Error('Keycloak authorization did not return a code');
}

async function callback(
  authorization: Awaited<ReturnType<typeof authorizationCode>>,
): Promise<Response> {
  return fetch(authorization.callbackUrl, {
    redirect: 'manual',
    headers: {
      cookie: `__Host-fm_oidc_state=${authorization.stateCookie}; __Host-fm_session=attacker-fixed-session-value`,
    },
  });
}

function stateDigest(state: string): Buffer {
  return createHmac('sha256', Buffer.from(requiredEnvironment('SESSION_HMAC_KEY'), 'hex'))
    .update(`oidc-state\0${state}`)
    .digest();
}

function encryptedVerifier(verifier: string): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv(
    'aes-256-gcm',
    Buffer.from(requiredEnvironment('OIDC_STATE_ENCRYPTION_KEY'), 'hex'),
    iv,
  );
  const ciphertext = Buffer.concat([cipher.update(verifier, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]);
}

integration('OIDC BFF login, session, and CSRF flow', () => {
  beforeAll(async () => {
    if (!migrationPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
    await waitForIdentityProvider();
    await makeUser();
  }, 60000);

  afterAll(async () => {
    if (userId) await adminRequest(`/admin/realms/fibermap/users/${userId}`, { method: 'DELETE' });
    await migrationPool?.end();
  }, 30000);

  it('rejects state, nonce, and PKCE tampering, prevents replay/fixation, denies disabled principals, enforces CSRF and logout', async () => {
    const health = await fetch(`${api}/health/ready`);
    expect(health.status).toBe(200);
    const csp = health.headers.get('content-security-policy');
    expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+'/);
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");

    const invalidState = await authorizationCode();
    const badState = new URL(invalidState.callbackUrl);
    badState.searchParams.set('state', 'wrong-state-value');
    const invalidStateResponse = await fetch(badState, {
      redirect: 'manual',
      headers: { cookie: `__Host-fm_oidc_state=${invalidState.stateCookie}` },
    });
    expect(invalidStateResponse.status).toBe(400);

    const nonceLogin = await authorizationCode();
    await requiredMigrationPool().query(
      'UPDATE infra.oidc_login_state SET nonce = $1 WHERE state_digest = $2',
      ['tampered-nonce', stateDigest(nonceLogin.state)],
    );
    expect((await callback(nonceLogin)).status).toBe(401);

    const verifierLogin = await authorizationCode();
    await requiredMigrationPool().query(
      'UPDATE infra.oidc_login_state SET encrypted_pkce_verifier = $1 WHERE state_digest = $2',
      [
        encryptedVerifier('definitely-not-the-authorized-verifier'),
        stateDigest(verifierLogin.state),
      ],
    );
    expect((await callback(verifierLogin)).status).toBe(401);

    const validLogin = await authorizationCode();
    const success = await callback(validLogin);
    expect(success.status).toBe(303);
    const sessionCookie = parseSetCookie(
      success.headers.getSetCookie().find((x) => x.startsWith('__Host-fm_session=')) ?? '',
    );
    expect(sessionCookie.value).toBeTruthy();
    expect(sessionCookie.value).not.toBe('attacker-fixed-session-value');
    expect(sessionCookie.httpOnly).toBe(true);
    expect(sessionCookie.secure).toBe(true);
    expect(sessionCookie.path).toBe('/');
    expect(sessionCookie.domain).toBeUndefined();

    const replay = await fetch(validLogin.callbackUrl, {
      redirect: 'manual',
      headers: { cookie: `__Host-fm_oidc_state=${validLogin.stateCookie}` },
    });
    expect(replay.status).toBe(401);

    const sessionHeader = `__Host-fm_session=${sessionCookie.value}`;
    const profileResponse = await fetch(`${api}/api/v1/me`, { headers: { cookie: sessionHeader } });
    expect(profileResponse.status).toBe(200);
    const profile = (await profileResponse.json()) as { principalId: string };
    expect(profile.principalId).toMatch(/^[0-9a-f-]{36}$/i);
    const principalAudit = await requiredMigrationPool().query<{ count: string }>(
      `SELECT count(*)::text AS count FROM audit.audit_event
       WHERE scope_kind = 'PLATFORM' AND event_type = 'principal.created'
         AND object_ref = $1`,
      [`principal:${profile.principalId}`],
    );
    expect(principalAudit.rows[0].count).toBe('1');

    const rollbackSubject = `audit-failure-${randomBytes(12).toString('hex')}`;
    const identityDatabase = new DatabaseService();
    const identity = new IdentityService(identityDatabase);
    try {
      await setIdentityAuditAppendPermission(false);
      await expect(
        identity.resolveOidcPrincipal(
          issuer,
          rollbackSubject,
          'Audit rollback fixture',
          randomUUID(),
        ),
      ).rejects.toThrow();
      const principalAfterFailure = await requiredMigrationPool().query(
        'SELECT id FROM identity.principal WHERE issuer = $1 AND subject = $2',
        [issuer, rollbackSubject],
      );
      expect(principalAfterFailure.rows).toEqual([]);
    } finally {
      await setIdentityAuditAppendPermission(true);
      await identityDatabase.onModuleDestroy();
    }

    await requiredMigrationPool().query(
      "UPDATE identity.principal SET status = 'DISABLED' WHERE id = $1::uuid",
      [profile.principalId],
    );
    expect((await fetch(`${api}/api/v1/me`, { headers: { cookie: sessionHeader } })).status).toBe(
      401,
    );
    await requiredMigrationPool().query(
      "UPDATE identity.principal SET status = 'ACTIVE' WHERE id = $1::uuid",
      [profile.principalId],
    );

    const logoutLogin = await authorizationCode();
    const logoutSuccess = await callback(logoutLogin);
    expect(logoutSuccess.status).toBe(303);
    const logoutCookie = parseSetCookie(
      logoutSuccess.headers.getSetCookie().find((x) => x.startsWith('__Host-fm_session=')) ?? '',
    );
    const logoutSession = `__Host-fm_session=${logoutCookie.value}`;
    const csrfResponse = await fetch(`${api}/api/v1/session/csrf`, {
      headers: { cookie: logoutSession },
    });
    expect(csrfResponse.status).toBe(200);
    const csrf = ((await csrfResponse.json()) as { token: string }).token;

    const csrfFailure = await fetch(`${api}/auth/logout`, {
      method: 'POST',
      headers: { cookie: logoutSession, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrfToken: csrf }),
    });
    expect(csrfFailure.status).toBe(401);
    const tokenFailure = await fetch(`${api}/auth/logout`, {
      method: 'POST',
      headers: {
        cookie: logoutSession,
        origin: appOrigin,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrfToken: 'incorrect-token' }),
    });
    expect(tokenFailure.status).toBe(401);
    const logout = await fetch(`${api}/auth/logout`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        cookie: logoutSession,
        origin: appOrigin,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrfToken: csrf }),
    });
    expect(logout.status).toBe(303);
    const logoutLocation = logout.headers.get('location');
    if (!logoutLocation) throw new Error('BFF logout did not return the IdP end-session URL');
    const logoutUrl = new URL(logoutLocation);
    let idpLogout = await fetch(logoutUrl, {
      redirect: 'manual',
      headers: { cookie: cookieHeader(logoutLogin.jar) },
    });
    if (idpLogout.status === 200) {
      const logoutHtml = await idpLogout.text();
      const confirmForm = [...logoutHtml.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)][0];
      if (!confirmForm) {
        const formTags = [...logoutHtml.matchAll(/<form\b[^>]*>/gi)]
          .map((match) =>
            match[0].replace(/\baction=(?:"[^"]*"|'[^']*'|[^\s>]+)/i, 'action="[redacted]"'),
          )
          .join(' ');
        throw new Error(
          `Keycloak logout confirmation form missing; title=${logoutHtml.match(/<title>([^<]*)<\/title>/i)?.[1] ?? 'unknown'}; forms=${formTags}`,
        );
      }
      const action = attribute(confirmForm[1] ?? '', 'action')?.replaceAll('&amp;', '&');
      if (!action) throw new Error('Keycloak logout confirmation has no action URL');
      const formData = new URLSearchParams();
      for (const input of (confirmForm[2] ?? '').matchAll(/<input\b([^>]*)>/gi)) {
        const attributes = input[1] ?? '';
        if (attribute(attributes, 'type')?.toLowerCase() !== 'hidden') continue;
        const name = attribute(attributes, 'name');
        const value = attribute(attributes, 'value') ?? '';
        if (name) formData.set(name, value.replaceAll('&amp;', '&'));
      }
      for (const button of (confirmForm[2] ?? '').matchAll(
        /<button\b([^>]*)>([\s\S]*?)<\/button>/gi,
      )) {
        const attributes = button[1] ?? '';
        const name = attribute(attributes, 'name');
        if (name) formData.set(name, attribute(attributes, 'value') ?? '');
      }
      const confirmUrl = new URL(action, logoutUrl);
      idpLogout = await fetch(confirmUrl, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          cookie: cookieHeader(logoutLogin.jar),
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: formData,
      });
      addSetCookies(logoutLogin.jar, confirmUrl, idpLogout);
    }
    expect([302, 303]).toContain(idpLogout.status);
    expect(
      new URL(requiredValue(idpLogout.headers.get('location'), 'Keycloak logout redirect'))
        .pathname,
    ).toBe('/');
    expect(logoutUrl.pathname).toContain('/protocol/openid-connect/logout');
    expect((await fetch(`${api}/api/v1/me`, { headers: { cookie: logoutSession } })).status).toBe(
      401,
    );
  }, 180000);

  it.skipIf(process.env.TEST_PHASE !== 'p02')(
    'Amendment 003 HTTP recovery requires an authenticated session, tenant scope, and CSRF',
    async () => {
      const tenantId = randomUUID();
      const eventId = randomUUID();
      const exhaustedEventId = randomUUID();
      const platformEventId = randomUUID();
      const platformRevokeEventId = randomUUID();
      const aggregateId = randomUUID();
      const payload = Buffer.from(JSON.stringify({ eventId, eventType: 'http.recovery.test' }));
      const login = await authorizationCode();
      const loginResponse = await callback(login);
      expect(loginResponse.status).toBe(303);
      const sessionCookie = parseSetCookie(
        loginResponse.headers
          .getSetCookie()
          .find((value) => value.startsWith('__Host-fm_session=')) ?? '',
      );
      const cookie = `__Host-fm_session=${sessionCookie.value}`;
      const profileResponse = await fetch(`${api}/api/v1/me`, { headers: { cookie } });
      expect(profileResponse.status).toBe(200);
      const { principalId } = (await profileResponse.json()) as { principalId: string };
      if (!platformScopeId) throw new Error('FIM_PLATFORM_AUDIT_SCOPE_ID is required');
      const additionalCredentials = await makeAdditionalUser();
      const additionalLogin = await authorizationCode(additionalCredentials);
      const additionalLoginResponse = await callback(additionalLogin);
      expect(additionalLoginResponse.status).toBe(303);
      const additionalSessionCookie = parseSetCookie(
        additionalLoginResponse.headers
          .getSetCookie()
          .find((value) => value.startsWith('__Host-fm_session=')) ?? '',
      );
      const additionalCookie = `__Host-fm_session=${additionalSessionCookie.value}`;
      const additionalProfile = await fetch(`${api}/api/v1/me`, {
        headers: { cookie: additionalCookie },
      });
      expect(additionalProfile.status).toBe(200);
      const { principalId: additionalPrincipalId } = (await additionalProfile.json()) as {
        principalId: string;
      };
      const fixture = await requiredMigrationPool().connect();
      try {
        await fixture.query('BEGIN');
        await fixture.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        await fixture.query(
          `INSERT INTO access.tenant(id,slug,slug_key,display_name)
           VALUES($1::uuid,'http-recovery',$2,'HTTP Recovery Tenant')`,
          [tenantId, `http-${tenantId.slice(0, 8)}`],
        );
        await fixture.query('INSERT INTO access.tenant_access_guard(tenant_id) VALUES($1::uuid)', [
          tenantId,
        ]);
        const membership = await fixture.query<{ id: string }>(
          `INSERT INTO access.membership(tenant_id,principal_id)
           VALUES($1::uuid,$2::uuid) RETURNING id`,
          [tenantId, principalId],
        );
        await fixture.query(
          `INSERT INTO access.membership_role(tenant_id,membership_id,role_key,granted_by_ref)
           VALUES($1::uuid,$2::uuid,'tenant_outbox_recovery_requester',$3::uuid)`,
          [tenantId, membership.rows[0]?.id, principalId],
        );
        await fixture.query(
          `INSERT INTO infra.outbox_event(event_id,producer_domain,aggregate_ref,aggregate_version,
            event_type,schema_version,scope_kind,scope_id,canonical_payload,status,attempts,
            generation_attempts,recovery_generation)
           VALUES($1::uuid,'D05',$2::uuid,1,'http.recovery.test',1,'TENANT',$3::uuid,$4,'DEAD',8,8,0),
                  ($5::uuid,'D05',$6::uuid,1,'http.recovery.exhausted',1,'TENANT',$3::uuid,$4,
                    'DEAD',32,8,3),
                  ($7::uuid,'D05',$8::uuid,1,'http.recovery.platform-diagnosis',1,'TENANT',$3::uuid,$4,'DEAD',8,8,0),
                  ($9::uuid,'D05',$10::uuid,1,'http.recovery.platform-revoke',1,'TENANT',$3::uuid,$4,'DEAD',8,8,0)`,
          [
            eventId,
            aggregateId,
            tenantId,
            payload,
            exhaustedEventId,
            randomUUID(),
            platformEventId,
            randomUUID(),
            platformRevokeEventId,
            randomUUID(),
          ],
        );
        await fixture.query("SELECT set_config('app.tenant_id','',true)");
        await fixture.query("SELECT set_config('app.platform_scope_id',$1,true)", [
          platformScopeId,
        ]);
        await fixture.query(
          `INSERT INTO access.access_grant(scope_id,principal_id,role_key,granted_by_ref)
           VALUES($1::uuid,$2::uuid,'platform_outbox_recovery_requester',$2::uuid),
                 ($1::uuid,$3::uuid,'platform_outbox_recovery_requester',$2::uuid),
                 ($1::uuid,$3::uuid,'platform_outbox_recovery_approver',$2::uuid)
           ON CONFLICT(scope_id,principal_id,role_key) WHERE revoked_at IS NULL DO NOTHING`,
          [platformScopeId, principalId, additionalPrincipalId],
        );
        await fixture.query('COMMIT');
      } catch (error) {
        await fixture.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        fixture.release();
      }

      const eventUrl = `${api}/api/v1/tenants/${tenantId}/operations/outbox/events/${eventId}`;
      expect((await fetch(eventUrl)).status).toBe(401);

      const diagnosisResponse = await fetch(eventUrl, { headers: { cookie } });
      expect(diagnosisResponse.status).toBe(200);
      const diagnosis = (await diagnosisResponse.json()) as Record<string, unknown>;
      expect(diagnosis).toMatchObject({ eventId, status: 'DEAD', scopeId: tenantId });
      expect(diagnosis).not.toHaveProperty('payload');
      expect(diagnosis).not.toHaveProperty('canonicalPayload');
      expect(
        (
          await fetch(`${api}/api/v1/tenants/${randomUUID()}/operations/outbox/events/${eventId}`, {
            headers: { cookie },
          })
        ).status,
      ).toBe(404);

      const requestUrl = `${eventUrl}/recovery-cases`;
      const requestBody = {
        action: 'REPLAY',
        reason: 'HTTP root cause fixed',
        remediationReference: 'INC-HTTP-1',
      };
      const csrfResponse = await fetch(`${api}/api/v1/session/csrf`, { headers: { cookie } });
      const csrfToken = ((await csrfResponse.json()) as { token: string }).token;
      const unauthenticatedRequest = await fetch(requestUrl, {
        method: 'POST',
        headers: { origin: appOrigin, 'content-type': 'application/json' },
        body: JSON.stringify(requestBody),
      });
      expect(unauthenticatedRequest.status).toBe(401);
      const csrfDenied = await fetch(requestUrl, {
        method: 'POST',
        headers: { cookie, origin: appOrigin, 'content-type': 'application/json' },
        body: JSON.stringify(requestBody),
      });
      expect(csrfDenied.status).toBe(401);
      const unsupportedResolve = await fetch(requestUrl, {
        method: 'POST',
        headers: {
          cookie,
          origin: appOrigin,
          'content-type': 'application/json',
          'x-csrf-token': csrfToken,
          'idempotency-key': `http-resolve-${randomUUID()}`,
        },
        body: JSON.stringify({
          ...requestBody,
          action: 'RESOLVE_AFTER_RECONCILIATION',
        }),
      });
      expect(unsupportedResolve.status).toBe(400);
      const unchangedDiagnosis = await fetch(eventUrl, { headers: { cookie } });
      expect(unchangedDiagnosis.status).toBe(200);
      expect(
        ((await unchangedDiagnosis.json()) as { recoveryCases: unknown[] }).recoveryCases,
      ).toEqual([]);
      const requested = await fetch(requestUrl, {
        method: 'POST',
        headers: {
          cookie,
          origin: appOrigin,
          'content-type': 'application/json',
          'x-csrf-token': csrfToken,
          'idempotency-key': `http-recovery-${randomUUID()}`,
        },
        body: JSON.stringify(requestBody),
      });
      expect(requested.status).toBe(201);
      const tenantRequested = (await requested.json()) as { caseId: string };
      expect(tenantRequested).toMatchObject({
        caseState: 'REQUESTED',
        eventId,
        action: 'REPLAY',
      });

      const platformEventUrl = `${api}/api/v1/platform/operations/outbox/events/${platformEventId}`;
      const crossScopeCase = await fetch(
        `${platformEventUrl}/recovery-cases/${tenantRequested.caseId}/approve`,
        {
          method: 'POST',
          headers: {
            cookie,
            origin: appOrigin,
            'content-type': 'application/json',
            'x-csrf-token': csrfToken,
            'idempotency-key': `http-cross-scope-case-${randomUUID()}`,
          },
          body: JSON.stringify({
            caseVersion: 1,
            decision: 'APPROVE',
            reason: 'cross-scope case identifier attempt',
          }),
        },
      );
      expect(crossScopeCase.status).toBe(404);
      for (const action of ['execute', 'revoke'] as const) {
        const hiddenCrossScopeCase = await fetch(
          `${platformEventUrl}/recovery-cases/${tenantRequested.caseId}/${action}`,
          {
            method: 'POST',
            headers: {
              cookie,
              origin: appOrigin,
              'content-type': 'application/json',
              'x-csrf-token': csrfToken,
              'idempotency-key': `http-cross-scope-case-${action}-${randomUUID()}`,
            },
            body: JSON.stringify(
              action === 'execute'
                ? { caseVersion: 2 }
                : { caseVersion: 2, reason: 'cross-scope case identifier attempt' },
            ),
          },
        );
        expect(hiddenCrossScopeCase.status).toBe(404);
      }
      const platformUnlisted = await fetch(
        `${api}/api/v1/platform/operations/outbox/events/${randomUUID()}`,
        { headers: { cookie } },
      );
      expect(platformUnlisted.status).toBe(404);
      const platformRequestUrl = `${platformEventUrl}/recovery-cases`;
      const platformRequest = await fetch(platformRequestUrl, {
        method: 'POST',
        headers: {
          cookie,
          origin: appOrigin,
          'content-type': 'application/json',
          'x-csrf-token': csrfToken,
          'idempotency-key': `http-platform-recovery-${randomUUID()}`,
        },
        body: JSON.stringify({
          action: 'REPLAY',
          reason: 'platform HTTP diagnosis fixture',
          remediationReference: 'INC-HTTP-PLATFORM',
        }),
      });
      expect(platformRequest.status).toBe(201);
      const platformRequested = (await platformRequest.json()) as { caseId: string };
      const platformDiagnosis = await fetch(platformEventUrl, { headers: { cookie } });
      expect(platformDiagnosis.status).toBe(200);
      const platformPayload = (await platformDiagnosis.json()) as Record<string, unknown>;
      expect(platformPayload).toMatchObject({
        eventId: platformEventId,
        scopeKind: 'TENANT',
        scopeId: tenantId,
        status: 'DEAD',
      });
      expect(platformPayload).not.toHaveProperty('payload');
      expect(platformPayload).not.toHaveProperty('authorizationProof');
      expect(platformPayload).not.toHaveProperty('lastError');
      const platformCases = platformPayload.recoveryCases as Array<Record<string, unknown>>;
      expect(platformCases).toHaveLength(1);
      expect(platformCases[0]).toMatchObject({
        authorizationScopeKind: 'PLATFORM',
        authorizationScopeId: platformScopeId,
        eventScopeKind: 'TENANT',
        eventScopeId: tenantId,
        history: [expect.objectContaining({ action: 'REQUEST', caseState: 'REQUESTED' })],
      });
      expect(platformCases[0]).not.toHaveProperty('requesterPrincipalId');
      expect(platformCases[0]).not.toHaveProperty('approverPrincipalId');

      const additionalCsrfResponse = await fetch(`${api}/api/v1/session/csrf`, {
        headers: { cookie: additionalCookie },
      });
      const additionalCsrfToken = ((await additionalCsrfResponse.json()) as { token: string })
        .token;
      const platformCaseUrl = `${platformEventUrl}/recovery-cases/${platformRequested.caseId}`;
      const platformApproved = await fetch(`${platformCaseUrl}/approve`, {
        method: 'POST',
        headers: {
          cookie: additionalCookie,
          origin: appOrigin,
          'content-type': 'application/json',
          'x-csrf-token': additionalCsrfToken,
          'idempotency-key': `http-platform-approve-${randomUUID()}`,
        },
        body: JSON.stringify({
          caseVersion: 1,
          decision: 'APPROVE',
          reason: 'second operator confirms platform request',
        }),
      });
      expect(platformApproved.status).toBe(200);
      const platformExecuted = await fetch(`${platformCaseUrl}/execute`, {
        method: 'POST',
        headers: {
          cookie: additionalCookie,
          origin: appOrigin,
          'content-type': 'application/json',
          'x-csrf-token': additionalCsrfToken,
          'idempotency-key': `http-platform-execute-${randomUUID()}`,
        },
        body: JSON.stringify({ caseVersion: 2 }),
      });
      expect(platformExecuted.status).toBe(200);
      expect(await platformExecuted.json()).toMatchObject({
        caseId: platformRequested.caseId,
        caseState: 'COMPLETED',
        eventStatus: 'PENDING',
      });

      const platformRevokeRequest = await fetch(
        `${api}/api/v1/platform/operations/outbox/events/${platformRevokeEventId}/recovery-cases`,
        {
          method: 'POST',
          headers: {
            cookie,
            origin: appOrigin,
            'content-type': 'application/json',
            'x-csrf-token': csrfToken,
            'idempotency-key': `http-platform-revoke-request-${randomUUID()}`,
          },
          body: JSON.stringify({
            action: 'REPLAY',
            reason: 'platform HTTP revoke fixture',
            remediationReference: 'INC-HTTP-PLATFORM-REVOKE',
          }),
        },
      );
      expect(platformRevokeRequest.status).toBe(201);
      const platformRevokeCase = (await platformRevokeRequest.json()) as { caseId: string };
      const platformRevokeApproved = await fetch(
        `${api}/api/v1/platform/operations/outbox/events/${platformRevokeEventId}/recovery-cases/${platformRevokeCase.caseId}/approve`,
        {
          method: 'POST',
          headers: {
            cookie: additionalCookie,
            origin: appOrigin,
            'content-type': 'application/json',
            'x-csrf-token': additionalCsrfToken,
            'idempotency-key': `http-platform-revoke-approve-${randomUUID()}`,
          },
          body: JSON.stringify({
            caseVersion: 1,
            decision: 'APPROVE',
            reason: 'second operator approves revoke fixture',
          }),
        },
      );
      expect(platformRevokeApproved.status).toBe(200);
      const platformRevoked = await fetch(
        `${api}/api/v1/platform/operations/outbox/events/${platformRevokeEventId}/recovery-cases/${platformRevokeCase.caseId}/revoke`,
        {
          method: 'POST',
          headers: {
            cookie: additionalCookie,
            origin: appOrigin,
            'content-type': 'application/json',
            'x-csrf-token': additionalCsrfToken,
            'idempotency-key': `http-platform-revoke-${randomUUID()}`,
          },
          body: JSON.stringify({ caseVersion: 2, reason: 'revoke platform test approval' }),
        },
      );
      expect(platformRevoked.status).toBe(200);
      expect(await platformRevoked.json()).toMatchObject({
        caseId: platformRevokeCase.caseId,
        caseState: 'REVOKED',
      });

      const revokePlatformFixture = await requiredMigrationPool().connect();
      try {
        await revokePlatformFixture.query('BEGIN');
        await revokePlatformFixture.query("SELECT set_config('app.tenant_id','',true)");
        await revokePlatformFixture.query("SELECT set_config('app.platform_scope_id',$1,true)", [
          platformScopeId,
        ]);
        await revokePlatformFixture.query(
          `UPDATE access.access_grant SET revoked_at=clock_timestamp(),revoked_by_ref=$3::uuid,
              row_version=row_version+1
            WHERE scope_id=$1::uuid AND principal_id=$2::uuid
              AND role_key='platform_outbox_recovery_requester' AND revoked_at IS NULL`,
          [platformScopeId, principalId, principalId],
        );
        await revokePlatformFixture.query('COMMIT');
      } catch (error) {
        await revokePlatformFixture.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        revokePlatformFixture.release();
      }
      expect((await fetch(platformEventUrl, { headers: { cookie } })).status).toBe(404);

      const exhaustedUrl = `${api}/api/v1/tenants/${tenantId}/operations/outbox/events/${exhaustedEventId}/recovery-cases`;
      const escalationKey = `http-generation-limit-${randomUUID()}`;
      const escalationBody = {
        action: 'REPLAY',
        reason: 'retry generation cap reached',
        remediationReference: 'INC-HTTP-GENERATION-LIMIT',
      };
      const escalated = await fetch(exhaustedUrl, {
        method: 'POST',
        headers: {
          cookie,
          origin: appOrigin,
          'content-type': 'application/json',
          'x-csrf-token': csrfToken,
          'idempotency-key': escalationKey,
        },
        body: JSON.stringify(escalationBody),
      });
      expect(escalated.status).toBe(409);
      const escalationResult = (await escalated.json()) as Record<string, unknown>;
      expect(escalationResult).toMatchObject({
        code: 'RECOVERY_GENERATION_LIMIT',
        ownerRef: 'infrastructure-operations',
        recoveryGeneration: 3,
        attempts: 32,
      });
      expect(escalationResult.escalationId).toEqual(expect.any(String));
      const escalationRead = await requiredMigrationPool().connect();
      try {
        await escalationRead.query('BEGIN');
        await escalationRead.query("SELECT set_config('app.tenant_id',$1,true)", [tenantId]);
        const retained = await escalationRead.query<{
          escalation_state: string;
          owner_ref: string;
          audit_count: number;
          case_count: number;
          event_status: string;
        }>(
          `SELECT x.escalation_state,x.owner_ref,jsonb_array_length(x.audit_reference)::integer AS audit_count,
                  (SELECT count(*)::integer FROM infra.outbox_recovery_case c WHERE c.event_id=e.event_id)
                    AS case_count,e.status AS event_status
             FROM infra.outbox_recovery_escalation x JOIN infra.outbox_event e ON e.event_id=x.event_id
            WHERE x.escalation_id=$1::uuid`,
          [escalationResult.escalationId],
        );
        expect(retained.rows[0]).toEqual({
          escalation_state: 'OPEN',
          owner_ref: 'infrastructure-operations',
          audit_count: 1,
          case_count: 0,
          event_status: 'DEAD',
        });
        await escalationRead.query('COMMIT');
      } catch (error) {
        await escalationRead.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        escalationRead.release();
      }
    },
    60000,
  );
});
