#!/usr/bin/env node
import { createHash, createSign, generateKeyPairSync, randomUUID, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { UnauthorizedException } from '@nestjs/common';
import { OidcService } from './dist/infrastructure/oidc.service.js';

const failures = [];
const cases = [];
const expectedClientId = 'fibermap-bff';
const validKey = { ...generateKeyPairSync('rsa', { modulusLength: 2048 }), kid: 'p00-valid-key' };
const rolloverKey = { ...generateKeyPairSync('rsa', { modulusLength: 2048 }), kid: 'p00-rotated-key' };
const wrongKey = { ...generateKeyPairSync('rsa', { modulusLength: 2048 }), kid: 'attacker-key' };
let activeJwksKey = validKey;
const publishedJwksKeys = [validKey, rolloverKey];
const codes = new Map();
const observedTokens = [];
const observedRequests = [];
let discoveredMetadata;

const keyToJwk = (key, kid) => ({ ...key.publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' });
const base64url = (value) => Buffer.from(value).toString('base64url');
function tokenFor(claims, key, kid, headerOverrides = {}) {
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid, ...headerOverrides }));
  const payload = base64url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signer = createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  return `${signingInput}.${signer.sign(key.privateKey).toString('base64url')}`;
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? '/', `http://127.0.0.1`);
  observedRequests.push({ method: request.method, path: url.pathname });
  response.setHeader('cache-control', 'no-store');
  if (url.pathname === '/realms/p00/.well-known/openid-configuration') {
    const origin = `http://127.0.0.1:${server.address().port}`;
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({
      issuer: `${origin}/realms/p00`,
      authorization_endpoint: `${origin}/realms/p00/auth`,
      token_endpoint: `${origin}/realms/p00/token`,
      jwks_uri: `${origin}/realms/p00/jwks`,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      token_endpoint_auth_methods_supported: ['none'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['openid', 'profile'],
    }));
    return;
  }
  if (url.pathname === '/realms/p00/jwks') {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ keys: publishedJwksKeys.map((key) => keyToJwk(key, key.kid)) }));
    return;
  }
  if (url.pathname === '/realms/p00/token' && request.method === 'POST') {
    let raw = '';
    for await (const chunk of request) raw += chunk;
    const form = new URLSearchParams(raw);
    const attempt = codes.get(form.get('code'));
    if (!attempt) {
      response.writeHead(400, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ error: 'invalid_grant' }));
      return;
    }
    const verifier = form.get('code_verifier') ?? '';
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    if (challenge !== attempt.challenge) {
      response.writeHead(400, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ error: 'invalid_grant' }));
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: attempt.overrides.iss ?? `http://127.0.0.1:${server.address().port}/realms/p00`,
      sub: Object.hasOwn(attempt.overrides, 'sub') ? attempt.overrides.sub : randomUUID(),
      aud: attempt.overrides.aud ?? expectedClientId,
      exp: attempt.overrides.exp ?? now + 300,
      ...(attempt.overrides.omitIat ? {} : { iat: attempt.overrides.iat ?? now }),
      ...(attempt.overrides.nbf === undefined ? {} : { nbf: attempt.overrides.nbf }),
      nonce: attempt.overrides.nonce ?? attempt.nonce,
      name: 'Synthetic OIDC Subject',
      email: 'same-address@example.test',
    };
    const signingKey = attempt.signingKey ?? activeJwksKey;
    const idToken = attempt.overrides.malformedToken
      ? 'not.a.valid.id-token'
      : tokenFor(claims, signingKey, signingKey.kid, attempt.overrides.header ?? {});
    const [tokenHeader, tokenPayload, tokenSignature] = idToken.split('.');
    if (attempt.overrides.malformedToken) {
      observedTokens.push({ code: form.get('code'), malformedToken: true });
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ id_token: idToken, access_token: 'synthetic-access-token', token_type: 'Bearer', expires_in: 300 }));
      return;
    }
    const decodedHeader = JSON.parse(Buffer.from(tokenHeader, 'base64url').toString('utf8'));
    const advertisedSignatureValid = verify(
      'RSA-SHA256', Buffer.from(`${tokenHeader}.${tokenPayload}`), activeJwksKey.publicKey, Buffer.from(tokenSignature, 'base64url'),
    );
    observedTokens.push({ code: form.get('code'), tokenKid: decodedHeader.kid, signingKid: signingKey.kid, advertisedKid: activeJwksKey.kid, advertisedSignatureValid });
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ id_token: idToken, access_token: 'synthetic-access-token', token_type: 'Bearer', expires_in: 300 }));
    return;
  }
  response.writeHead(404, { 'content-type': 'application/json' });
  response.end(JSON.stringify({ error: 'not_found' }));
});

await new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(0, '127.0.0.1', resolve);
});
const origin = `http://127.0.0.1:${server.address().port}`;
const issuer = `${origin}/realms/p00`;
process.env.NODE_ENV = 'test';
process.env.PORT = '3000';
process.env.FIM_DATABASE_URL = 'postgresql://unused:unused@127.0.0.1/fim_test';
process.env.SESSION_HMAC_KEY = '11'.repeat(32);
process.env.OIDC_STATE_ENCRYPTION_KEY = '22'.repeat(32);
process.env.OIDC_ISSUER = issuer;
process.env.OIDC_CLIENT_ID = expectedClientId;
process.env.OIDC_REDIRECT_URI = 'http://localhost:3000/auth/callback';
process.env.OIDC_POST_LOGOUT_REDIRECT_URI = 'http://localhost:3000/';
process.env.APP_BASE_URL = 'http://localhost:3000';
process.env.FIM_PLATFORM_AUDIT_SCOPE_ID = '00000000-0000-4000-8000-000000000001';
process.env.ALLOW_INSECURE_OIDC_HTTP = 'true';

const stateMap = new Map();
const identities = [];
const sessionStub = {
  async saveLoginState(state, nonce, encryptedVerifier) { stateMap.set(state, { nonce, encryptedVerifier }); },
  async consumeLoginState(state) { const item = stateMap.get(state); stateMap.delete(state); return item ?? null; },
  async create(principalId) { return { sessionId: 'synthetic-session', csrfToken: 'synthetic-csrf' }; },
};
const identityStub = {
  async resolveOidcPrincipal(...args) {
    if (typeof args[1] !== 'string' || !args[1] || Buffer.byteLength(args[1], 'utf8') > 512) {
      throw new UnauthorizedException();
    }
    identities.push(args);
    return { id: args[1], displayName: args[2] };
  },
};
const service = new OidcService(sessionStub, identityStub);

async function attempt(name, overrides = {}, signingKey) {
  const login = await service.beginLogin();
  discoveredMetadata ??= (await service.clientPromise).serverMetadata();
  const code = `code-${name}`;
  codes.set(code, {
    nonce: stateMap.get(login.state).nonce,
    challenge: login.authorizationUrl.searchParams.get('code_challenge'),
    overrides,
    ...(signingKey ? { signingKey } : {}),
  });
  const callback = new URL('http://localhost:3000/auth/callback');
  callback.searchParams.set('code', code);
  callback.searchParams.set('state', login.state);
  try {
    return { success: true, value: await service.completeLogin(callback, login.state, `probe-${name}`) };
  } catch (error) {
    return { success: false, status: error?.getStatus?.() ?? null, name: error?.name ?? 'Error', message: error?.message ?? String(error) };
  }
}

async function assertUnauthorized(name, overrides = {}, signingKey) {
  const result = await attempt(name, overrides, signingKey);
  const pass = !result.success && result.status === 401;
  cases.push({ id: name, result: pass ? 'PASS' : 'GAP', expected: 'Unauthorized / 401 before D01 identity mapping', actual: result.success ? 'accepted' : `${result.name}/${result.status}`, detail: result.message });
  if (!pass) failures.push(name);
}

try {
  const valid = await attempt('valid-signed-subject');
  const validPass = valid.success && valid.value.principal.id && identities.length === 1 &&
    identities[0].length === 4 && identities[0][0] === issuer && identities[0][2] === 'Synthetic OIDC Subject';
  cases.push({ id: 'valid signed OIDC subject maps issuer+subject only; email is not used', result: validPass ? 'PASS' : 'GAP', actualIdentityArguments: identities[0]?.length });
  if (!validPass) failures.push('valid-oidc-mapping-contract');

  await assertUnauthorized('invalid-issuer', { iss: 'https://untrusted.invalid/realms/p00' });
  await assertUnauthorized('invalid-audience', { aud: 'different-client' });
  await assertUnauthorized('invalid-signature-key', {}, wrongKey);
  await assertUnauthorized('unsupported-signing-algorithm', { header: { alg: 'HS256' } });
  await assertUnauthorized('unsupported-critical-header', { header: { crit: ['unknown'], unknown: true } });
  await assertUnauthorized('malformed-id-token', { malformedToken: true });
  await assertUnauthorized('expired-id-token', { exp: Math.floor(Date.now() / 1000) - 60 });
  await assertUnauthorized('missing-issued-at', { omitIat: true });
  await assertUnauthorized('future-issued-at', {
    iat: Math.floor(Date.now() / 1000) + 120,
    exp: Math.floor(Date.now() / 1000) + 600,
  });
  const toleratedFutureIat = await attempt('future-issued-at-within-clock-tolerance', {
    iat: Math.floor(Date.now() / 1000) + 30,
    exp: Math.floor(Date.now() / 1000) + 600,
  });
  const toleratedFutureIatPass = toleratedFutureIat.success;
  cases.push({
    id: 'future issued-at within the configured 30-second clock tolerance',
    result: toleratedFutureIatPass ? 'PASS' : 'GAP',
    actual: toleratedFutureIatPass
      ? 'accepted'
      : `${toleratedFutureIat.name}/${toleratedFutureIat.status}`,
  });
  if (!toleratedFutureIatPass) failures.push('future-issued-at-within-clock-tolerance');
  await assertUnauthorized('not-yet-valid-id-token', { nbf: Math.floor(Date.now() / 1000) + 120 });
  await assertUnauthorized('missing-subject', { sub: '' });
  await assertUnauthorized('nonce-mismatch', { nonce: 'different-nonce' });

  activeJwksKey = rolloverKey;
  const rollover = await attempt('jwks-rollover');
  const rolloverPass = rollover.success && identities.at(-1)?.[0] === issuer;
  cases.push({ id: 'prepublished new signing key verifies during JWKS rotation overlap', result: rolloverPass ? 'PASS' : 'GAP', actual: rollover.success ? 'accepted' : `${rollover.name}/${rollover.status}`, detail: rollover.message });
  if (!rolloverPass) failures.push('jwks-rollover');

  process.stdout.write(`${JSON.stringify({ schema: 'p00-oidc-protocol-focused-v1', result: failures.length ? 'GAPS_CONFIRMED' : 'PASS', issuer, serverMetadata: discoveredMetadata, cases, observedTokens, observedRequests, failures }, null, 2)}\n`);
  if (failures.length) process.exitCode = 3;
} finally {
  await new Promise((resolve) => server.close(resolve));
}
