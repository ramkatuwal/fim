import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { Injectable, UnauthorizedException } from '@nestjs/common';
import * as oidc from 'openid-client';
import { loadConfig } from '../config.js';
import type { PrincipalIdentity } from '../domains/identity/identity.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { IdentityService } from '../domains/identity/identity.service.js';
// biome-ignore lint/style/useImportType: Nest constructor injection needs the runtime class token.
import { SessionService } from './session.service.js';

const MAX_FUTURE_ID_TOKEN_IAT_SKEW_SECONDS = 30;

export interface CompletedLogin {
  readonly principal: PrincipalIdentity;
  readonly sessionId: string;
  readonly csrfToken: string;
}

@Injectable()
export class OidcService {
  private clientPromise?: Promise<oidc.Configuration>;

  constructor(
    private readonly sessions: SessionService,
    private readonly identity: IdentityService,
  ) {}

  async beginLogin(): Promise<{ state: string; authorizationUrl: URL }> {
    const config = loadConfig();
    const client = await this.client();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const verifier = oidc.randomPKCECodeVerifier();
    const challenge = await oidc.calculatePKCECodeChallenge(verifier);
    await this.sessions.saveLoginState(
      state,
      nonce,
      this.encryptVerifier(verifier),
      new Date(Date.now() + 5 * 60 * 1000),
    );

    const authorizationUrl = oidc.buildAuthorizationUrl(client, {
      client_id: config.oidcClientId,
      redirect_uri: config.oidcRedirectUri,
      response_type: 'code',
      scope: 'openid profile',
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    return { state, authorizationUrl };
  }

  async completeLogin(callbackUrl: URL, state: string, requestId: string): Promise<CompletedLogin> {
    const loginState = await this.sessions.consumeLoginState(state);
    if (!loginState) throw new UnauthorizedException('The sign-in request is invalid or expired');
    const nonce = loginState.nonce;
    const verifier = this.decryptVerifier(loginState.encryptedVerifier);
    const client = await this.client();
    let response: Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>;
    try {
      response = await oidc.authorizationCodeGrant(
        client,
        callbackUrl,
        {
          expectedState: state,
          expectedNonce: nonce,
          pkceCodeVerifier: verifier,
          idTokenExpected: true,
        },
        { redirect_uri: loadConfig().oidcRedirectUri },
      );
    } catch {
      throw new UnauthorizedException('The identity response is invalid or expired');
    }
    const claims = response.claims();
    const config = loadConfig();
    if (
      !claims ||
      claims.iss !== config.oidcIssuer ||
      typeof claims.sub !== 'string' ||
      !Number.isFinite(claims.iat) ||
      claims.iat > Math.floor(Date.now() / 1000) + MAX_FUTURE_ID_TOKEN_IAT_SKEW_SECONDS
    ) {
      throw new UnauthorizedException('The identity response is invalid');
    }

    const displayName = typeof claims.name === 'string' ? claims.name : undefined;
    const principal = await this.identity.resolveOidcPrincipal(
      config.oidcIssuer,
      claims.sub,
      displayName,
      requestId,
    );
    const session = await this.sessions.create(principal.id);
    return { principal, ...session };
  }

  async buildLogoutUrl(): Promise<URL> {
    const config = loadConfig();
    const client = await this.client();
    return oidc.buildEndSessionUrl(client, {
      client_id: config.oidcClientId,
      post_logout_redirect_uri: config.oidcPostLogoutRedirectUri,
    });
  }

  async isAvailable(): Promise<boolean> {
    try {
      const client = await this.client();
      const metadata = client.serverMetadata();
      if (metadata.issuer !== loadConfig().oidcIssuer || !metadata.jwks_uri) return false;
      const response = await fetch(metadata.jwks_uri, { signal: AbortSignal.timeout(1500) });
      return response.ok;
    } catch {
      return false;
    }
  }

  private client(): Promise<oidc.Configuration> {
    if (!this.clientPromise) {
      const config = loadConfig();
      this.clientPromise = oidc
        .discovery(new URL(config.oidcIssuer), config.oidcClientId, undefined, undefined, {
          execute: config.allowInsecureOidcHttp ? [oidc.allowInsecureRequests] : [],
        })
        .then((client) => {
          // openid-client exposes application-level JWS verification as an explicit opt-in.
          // P00 requires the discovered issuer JWKS to validate every ID-token signature.
          oidc.enableNonRepudiationChecks(client);
          return client;
        })
        .catch((error: unknown) => {
          this.clientPromise = undefined;
          throw error;
        });
    }
    return this.clientPromise;
  }

  private encryptVerifier(verifier: string): Buffer {
    const key = Buffer.from(loadConfig().oidcStateEncryptionKey, 'hex');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(verifier, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]);
  }

  private decryptVerifier(encrypted: Buffer): string {
    try {
      if (encrypted.length < 29) throw new Error('Invalid encrypted verifier');
      const key = Buffer.from(loadConfig().oidcStateEncryptionKey, 'hex');
      const decipher = createDecipheriv('aes-256-gcm', key, encrypted.subarray(0, 12));
      decipher.setAuthTag(encrypted.subarray(12, 28));
      return Buffer.concat([decipher.update(encrypted.subarray(28)), decipher.final()]).toString(
        'utf8',
      );
    } catch {
      throw new UnauthorizedException('The sign-in request is invalid');
    }
  }
}
