import { isIP } from 'node:net';

export interface AppConfig {
  readonly nodeEnv: string;
  readonly port: number;
  readonly databaseUrl: string;
  readonly sessionHmacKey: string;
  readonly oidcStateEncryptionKey: string;
  readonly oidcIssuer: string;
  readonly oidcClientId: string;
  readonly oidcRedirectUri: string;
  readonly oidcPostLogoutRedirectUri: string;
  readonly appBaseUrl: string;
  readonly platformScopeId: string;
  readonly webRoot: string;
  readonly allowInsecureOidcHttp: boolean;
  readonly rateLimitAuthPerMinute: number;
  readonly rateLimitApiPerMinute: number;
  readonly rateLimitWritePerMinute: number;
  readonly trustedProxyCidrs: string[];
  readonly tlsCertFile?: string;
  readonly tlsKeyFile?: string;
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function boolean(name: string, fallback = false): boolean {
  const value = process.env[name];
  if (value === undefined) return fallback;
  return value === 'true';
}

function positiveInteger(name: string, fallback: number): number {
  const value = process.env[name];
  if (value === undefined) return fallback;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive safe integer`);
  }
  return parsed;
}

export function parseTrustedProxyCidrs(
  value = process.env.FIM_TRUSTED_PROXY_CIDRS ?? '',
): string[] {
  if (!value.trim()) return [];
  const entries = value.split(',').map((entry) => entry.trim());
  if (entries.some((entry) => !entry)) {
    throw new Error('FIM_TRUSTED_PROXY_CIDRS must contain comma-separated IPs or CIDRs');
  }
  return entries.map((entry) => {
    const parts = entry.split('/');
    if (parts.length > 2) throw new Error('FIM_TRUSTED_PROXY_CIDRS contains an invalid CIDR');
    const address = parts[0] ?? '';
    const family = isIP(address);
    if (!family) throw new Error('FIM_TRUSTED_PROXY_CIDRS contains an invalid IP address');
    if (parts.length === 2) {
      const prefix = Number(parts[1]);
      const maxPrefix = family === 4 ? 32 : 128;
      if (!Number.isSafeInteger(prefix) || prefix < 1 || prefix > maxPrefix) {
        throw new Error('FIM_TRUSTED_PROXY_CIDRS contains an invalid network prefix');
      }
    }
    return entry;
  });
}

export function loadConfig(): AppConfig {
  const issuer = required('OIDC_ISSUER');
  const issuerUrl = new URL(issuer);
  const localHttp =
    issuerUrl.protocol === 'http:' &&
    ['localhost', '127.0.0.1', 'keycloak', 'keycloak.localhost'].includes(issuerUrl.hostname);
  if (issuerUrl.protocol !== 'https:' && !(localHttp && boolean('ALLOW_INSECURE_OIDC_HTTP'))) {
    throw new Error(
      'OIDC_ISSUER must use HTTPS except for an explicitly enabled local test issuer',
    );
  }

  const port = Number(process.env.PORT ?? '3000');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT is invalid');

  const hmacKey = required('SESSION_HMAC_KEY');
  if (!/^[a-fA-F0-9]{64}$/.test(hmacKey))
    throw new Error('SESSION_HMAC_KEY must be 32 bytes encoded as hex');
  const stateKey = required('OIDC_STATE_ENCRYPTION_KEY');
  if (!/^[a-fA-F0-9]{64}$/.test(stateKey))
    throw new Error('OIDC_STATE_ENCRYPTION_KEY must be 32 bytes encoded as hex');
  const appBaseUrl = required('APP_BASE_URL').replace(/\/$/, '');
  const appUrl = new URL(appBaseUrl);
  const localAppHttp =
    appUrl.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(appUrl.hostname);
  if (appUrl.protocol !== 'https:' && !(localAppHttp && boolean('ALLOW_INSECURE_OIDC_HTTP'))) {
    throw new Error(
      'APP_BASE_URL must use HTTPS except for explicitly enabled localhost development',
    );
  }
  const redirectUri = new URL(required('OIDC_REDIRECT_URI'));
  const logoutUri = new URL(required('OIDC_POST_LOGOUT_REDIRECT_URI'));
  if (redirectUri.origin !== appUrl.origin || redirectUri.pathname !== '/auth/callback') {
    throw new Error('OIDC_REDIRECT_URI must be the fixed same-origin /auth/callback URL');
  }
  if (logoutUri.origin !== appUrl.origin)
    throw new Error('OIDC_POST_LOGOUT_REDIRECT_URI must be same-origin');
  const platformScopeId = required('FIM_PLATFORM_AUDIT_SCOPE_ID');
  if (!/^[0-9a-fA-F-]{36}$/.test(platformScopeId))
    throw new Error('FIM_PLATFORM_AUDIT_SCOPE_ID must be a UUID');
  const tlsCertFile = process.env.TLS_CERT_FILE || undefined;
  const tlsKeyFile = process.env.TLS_KEY_FILE || undefined;
  if (Boolean(tlsCertFile) !== Boolean(tlsKeyFile))
    throw new Error('TLS_CERT_FILE and TLS_KEY_FILE must be configured together');

  return {
    nodeEnv: process.env.NODE_ENV ?? 'development',
    port,
    databaseUrl: required('FIM_DATABASE_URL'),
    sessionHmacKey: hmacKey,
    oidcStateEncryptionKey: stateKey,
    oidcIssuer: issuer.replace(/\/$/, ''),
    oidcClientId: required('OIDC_CLIENT_ID'),
    oidcRedirectUri: redirectUri.toString(),
    oidcPostLogoutRedirectUri: logoutUri.toString(),
    appBaseUrl,
    platformScopeId,
    webRoot: process.env.WEB_ROOT ?? '',
    allowInsecureOidcHttp: boolean('ALLOW_INSECURE_OIDC_HTTP'),
    rateLimitAuthPerMinute: positiveInteger('FIM_RATE_LIMIT_AUTH_PER_MINUTE', 10),
    rateLimitApiPerMinute: positiveInteger('FIM_RATE_LIMIT_API_PER_MINUTE', 120),
    rateLimitWritePerMinute: positiveInteger('FIM_RATE_LIMIT_WRITE_PER_MINUTE', 30),
    trustedProxyCidrs: parseTrustedProxyCidrs(),
    tlsCertFile,
    tlsKeyFile,
  };
}
