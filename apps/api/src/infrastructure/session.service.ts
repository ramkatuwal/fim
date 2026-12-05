import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { loadConfig } from '../config.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { IdentityService } from '../domains/identity/identity.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { DatabaseService } from './database.service.js';

export interface AuthenticatedSession {
  readonly principalId: string;
  readonly csrfDigest: Buffer;
  readonly csrfToken: string;
}

function digest(key: string, label: string, value: string): Buffer {
  return createHmac('sha256', Buffer.from(key, 'hex')).update(`${label}\0${value}`).digest();
}

@Injectable()
export class SessionService {
  constructor(
    private readonly database: DatabaseService,
    private readonly identity: IdentityService,
  ) {}

  async saveLoginState(
    state: string,
    nonce: string,
    encryptedVerifier: Buffer,
    expiresAt: Date,
  ): Promise<void> {
    await this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        await client.query('SELECT infra.create_oidc_login_state($1, $2, $3, $4)', [
          this.stateDigest(state),
          nonce,
          encryptedVerifier,
          expiresAt,
        ]);
      }),
    );
  }

  async consumeLoginState(
    state: string,
  ): Promise<{ nonce: string; encryptedVerifier: Buffer } | null> {
    return this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        const result = await client.query<{
          login_nonce: string;
          encrypted_pkce_verifier: Buffer;
        }>('SELECT * FROM infra.consume_oidc_login_state($1)', [this.stateDigest(state)]);
        const row = result.rows[0];
        return row
          ? { nonce: row.login_nonce, encryptedVerifier: row.encrypted_pkce_verifier }
          : null;
      }),
    );
  }

  async create(principalId: string): Promise<{ sessionId: string; csrfToken: string }> {
    const config = loadConfig();
    const sessionId = randomBytes(32).toString('base64url');
    const csrfToken = createHmac('sha256', Buffer.from(config.sessionHmacKey, 'hex'))
      .update(`csrf-token\0${sessionId}`)
      .digest('base64url');
    const sessionDigest = digest(config.sessionHmacKey, 'session-id', sessionId);
    const csrfDigest = digest(config.sessionHmacKey, 'csrf-token-digest', csrfToken);
    const now = Date.now();
    await this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        await client.query('SELECT infra.create_web_session($1, $2::uuid, $3, $4, $5)', [
          sessionDigest,
          principalId,
          csrfDigest,
          new Date(now + 30 * 60 * 1000),
          new Date(now + 12 * 60 * 60 * 1000),
        ]);
      }),
    );
    return { sessionId, csrfToken };
  }

  async resolve(sessionId: string): Promise<AuthenticatedSession | null> {
    if (sessionId.length < 32 || sessionId.length > 128) return null;
    const config = loadConfig();
    const sessionDigest = digest(config.sessionHmacKey, 'session-id', sessionId);
    const session = await this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        const result = await client.query<{
          session_principal_id: string;
          session_csrf_digest: Buffer;
        }>('SELECT * FROM infra.read_web_session($1)', [sessionDigest]);
        return result.rows[0] ?? null;
      }),
    );
    if (!session) return null;

    const principal = await this.identity.readActivePrincipal(session.session_principal_id);
    if (!principal) {
      await this.revokeDigest(sessionDigest);
      return null;
    }

    const csrfToken = createHmac('sha256', Buffer.from(config.sessionHmacKey, 'hex'))
      .update(`csrf-token\0${sessionId}`)
      .digest('base64url');
    return {
      principalId: principal.id,
      csrfDigest: session.session_csrf_digest,
      csrfToken,
    };
  }

  verifyCsrf(token: string | undefined, session: AuthenticatedSession): boolean {
    if (!token || token.length > 128) return false;
    const candidate = digest(loadConfig().sessionHmacKey, 'csrf-token-digest', token);
    return (
      candidate.length === session.csrfDigest.length &&
      timingSafeEqual(candidate, session.csrfDigest)
    );
  }

  async revoke(sessionId: string): Promise<void> {
    if (sessionId.length < 32 || sessionId.length > 128) return;
    await this.revokeDigest(digest(loadConfig().sessionHmacKey, 'session-id', sessionId));
  }

  async getPrincipal(principalId: string) {
    return this.identity.readActivePrincipal(principalId);
  }

  private stateDigest(state: string): Buffer {
    return digest(loadConfig().sessionHmacKey, 'oidc-state', state);
  }

  private async revokeDigest(sessionDigest: Buffer): Promise<void> {
    await this.database.transaction(async (client) =>
      this.database.withRole(client, 'identity', async () => {
        await client.query('SELECT infra.revoke_web_session($1)', [sessionDigest]);
      }),
    );
  }
}
