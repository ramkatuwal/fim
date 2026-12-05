import {
  createPrivateKey,
  createPublicKey,
  randomUUID,
  sign as signBytes,
  verify as verifyBytes,
} from 'node:crypto';
import { readFile, stat, unlink } from 'node:fs/promises';
import canonicalize from 'canonicalize';
import { Pool } from 'pg';

function option(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

async function bootstrapPlatformOperator(): Promise<void> {
  const args = process.argv.slice(2);
  const principalId = args[1];
  const secretFile = option('--secret-file');
  const databaseUrl = process.env.FIM_MIGRATION_DATABASE_URL;
  const platformScopeId = process.env.FIM_PLATFORM_AUDIT_SCOPE_ID;
  if (
    args[0] !== 'bootstrap-platform-operator' ||
    !principalId ||
    !secretFile ||
    !databaseUrl ||
    !platformScopeId ||
    !/^[0-9a-f-]{36}$/i.test(principalId)
  ) {
    throw new Error('Usage: bootstrap-platform-operator <principal-uuid> --secret-file <path>');
  }

  const fileStat = await stat(secretFile);
  if ((fileStat.mode & 0o077) !== 0 || !fileStat.isFile()) {
    throw new Error(
      'The bootstrap secret file must be a private regular file (mode 0600 or stricter)',
    );
  }
  const token = (await readFile(secretFile, 'utf8')).trim();
  if (!/^[A-Fa-f0-9]{64}$/.test(token)) throw new Error('The bootstrap secret file is invalid');

  const pool = new Pool({
    connectionString: databaseUrl,
    max: 1,
    application_name: 'fiberctl-bootstrap',
  });
  const client = await pool.connect();
  let committed = false;
  let phase = 'begin';
  try {
    await client.query('BEGIN');
    phase = 'initialize-audit';
    await client.query('SET LOCAL ROLE fm_d11_append_owner');
    await client.query('SELECT audit.initialize_platform_scope($1::uuid)', [platformScopeId]);
    await client.query('RESET ROLE');

    phase = 'grant-platform-role';
    const grantResult = await client.query<{ grant_id: string }>(
      'SELECT access.bootstrap_platform_operator($1::uuid, $2::uuid, $3) AS grant_id',
      [principalId, platformScopeId, token],
    );
    const grantId = grantResult.rows[0]?.grant_id;
    if (!grantId) throw new Error('Platform grant was not created');

    phase = 'append-audit-outbox';
    const requestId = `bootstrap:${grantId}`;
    const auditPayload = canonicalize({
      actorRef: 'system:deployment-bootstrap',
      eventType: 'platform.operator.bootstrapped',
      objectRef: `principal:${principalId}`,
      requestId,
      schemaVersion: 1,
    });
    const outboxPayload = canonicalize({
      eventId: randomUUID(),
      eventType: 'platform.operator.bootstrapped',
      payload: { grantId, principalId },
      schemaVersion: 1,
    });
    if (!auditPayload || !outboxPayload) throw new Error('Could not canonicalize bootstrap events');
    const eventId = JSON.parse(outboxPayload).eventId as string;

    await client.query('SET LOCAL ROLE fm_d11_append_owner');
    await client.query(
      `SELECT * FROM audit.append_event(
        'PLATFORM', $1::uuid, 'platform.operator.bootstrapped', 1,
        'system:deployment-bootstrap', $2, $3, $4::bytea
      )`,
      [platformScopeId, `principal:${principalId}`, requestId, Buffer.from(auditPayload, 'utf8')],
    );
    await client.query('RESET ROLE');

    await client.query('SET LOCAL ROLE fm_infra_api_owner');
    await client.query(
      `SELECT infra.enqueue_outbox_event(
        $1::uuid, 'D02', $2::uuid, 1, 'platform.operator.bootstrapped', 1,
        'PLATFORM', $3::uuid, $4::bytea
      )`,
      [eventId, principalId, platformScopeId, Buffer.from(outboxPayload, 'utf8')],
    );
    await client.query('RESET ROLE');
    await client.query('COMMIT');
    committed = true;
    await unlink(secretFile);
    process.stdout.write(`${JSON.stringify({ state: 'bootstrapped', principalId, grantId })}\n`);
  } catch (error) {
    if (!committed) await client.query('ROLLBACK').catch(() => undefined);
    const databaseCode =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code: unknown }).code)
        : 'unknown';
    const databaseContext =
      typeof error === 'object' && error !== null && 'where' in error
        ? String((error as { where: unknown }).where)
            .replaceAll(/[\r\n]+/g, ' ')
            .slice(0, 160)
        : '';
    throw new Error(
      `Platform bootstrap failed during ${phase} (database code ${databaseCode})${databaseContext ? ` at ${databaseContext}` : ''}`,
    );
  } finally {
    client.release();
    await pool.end();
  }
}

async function setPlatformAuditReader(grant: boolean): Promise<void> {
  const [command, scopeId, actorId, principalId] = process.argv.slice(2);
  const databaseUrl = process.env.FIM_MIGRATION_DATABASE_URL;
  if (
    command !== (grant ? 'platform-audit-reader-grant' : 'platform-audit-reader-revoke') ||
    !databaseUrl ||
    !/^[0-9a-f-]{36}$/i.test(scopeId ?? '') ||
    !/^[0-9a-f-]{36}$/i.test(actorId ?? '') ||
    !/^[0-9a-f-]{36}$/i.test(principalId ?? '')
  ) {
    throw new Error(
      `Usage: ${grant ? 'platform-audit-reader-grant' : 'platform-audit-reader-revoke'} <scope-uuid> <actor-principal-uuid> <target-principal-uuid>`,
    );
  }

  const pool = new Pool({
    connectionString: databaseUrl,
    max: 1,
    application_name: 'fiberctl-audit-reader',
  });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE fm_d02_bootstrap_owner');
    const result = await client.query<{ changed: boolean }>(
      'SELECT access.set_platform_audit_reader($1::uuid, $2::uuid, $3::uuid, $4) AS changed',
      [scopeId, actorId, principalId, grant],
    );
    await client.query('RESET ROLE');
    if (!result.rows[0]?.changed) {
      await client.query('COMMIT');
      process.stdout.write(`${JSON.stringify({ state: 'unchanged', principalId })}\n`);
      return;
    }

    const eventType = grant ? 'platform.audit_reader.granted' : 'platform.audit_reader.revoked';
    const requestId = randomUUID();
    const auditPayload = canonicalize({
      actorRef: `principal:${actorId}`,
      eventType,
      objectRef: `principal:${principalId}`,
      requestId,
      schemaVersion: 1,
    });
    const eventId = randomUUID();
    const outboxPayload = canonicalize({
      eventId,
      eventType,
      payload: { principalId, roleKey: 'platform_audit_reader' },
      schemaVersion: 1,
    });
    if (!auditPayload || !outboxPayload)
      throw new Error('Could not canonicalize role-change events');

    await client.query('SET LOCAL ROLE fm_d11_append_owner');
    await client.query(
      `SELECT * FROM audit.append_event(
        'PLATFORM', $1::uuid, $2, 1, $3, $4, $5, $6::bytea
      )`,
      [
        scopeId,
        eventType,
        `principal:${actorId}`,
        `principal:${principalId}`,
        requestId,
        Buffer.from(auditPayload),
      ],
    );
    await client.query('RESET ROLE');
    await client.query('SET LOCAL ROLE fm_infra_api_owner');
    await client.query(
      `SELECT infra.enqueue_outbox_event(
        $1::uuid, 'D02', $2::uuid, 1, $3, 1, 'PLATFORM', $4::uuid, $5::bytea
      )`,
      [eventId, principalId, eventType, scopeId, Buffer.from(outboxPayload)],
    );
    await client.query('COMMIT');
    process.stdout.write(
      `${JSON.stringify({ state: grant ? 'granted' : 'revoked', principalId })}\n`,
    );
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

interface CheckpointBody {
  scopeKind: 'TENANT' | 'PLATFORM';
  scopeId: string;
  throughSequence: number;
  headHash: string;
  algorithm: 'Ed25519';
  keyId: string;
  createdAt: string;
  canonicalFormatVersion: 1;
}

function checkpointMessage(body: CheckpointBody): string {
  const canonical = canonicalize(body);
  if (!canonical) throw new Error('Checkpoint fields are not canonicalizable');
  return canonical;
}

async function createAuditCheckpoint(): Promise<void> {
  const [command, scopeKind, scopeId] = process.argv.slice(2);
  const privateKeyFile = option('--private-key-file');
  const keyId = option('--key-id');
  const databaseUrl = process.env.FIM_MIGRATION_DATABASE_URL;
  if (
    command !== 'audit-checkpoint' ||
    !databaseUrl ||
    !privateKeyFile ||
    !keyId ||
    !/^[A-Za-z0-9._-]{1,128}$/.test(keyId) ||
    !['TENANT', 'PLATFORM'].includes(scopeKind ?? '') ||
    !/^[0-9a-f-]{36}$/i.test(scopeId ?? '')
  ) {
    throw new Error(
      'Usage: audit-checkpoint <TENANT|PLATFORM> <scope-uuid> --private-key-file <path> --key-id <key-id>',
    );
  }
  const metadata = await stat(privateKeyFile);
  if (!metadata.isFile() || (metadata.mode & 0o077) !== 0) {
    throw new Error(
      'The Ed25519 private key file must be a private regular file (mode 0600 or stricter)',
    );
  }
  const privateKey = createPrivateKey(await readFile(privateKeyFile));
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Checkpoint key must be Ed25519');

  const pool = new Pool({
    connectionString: databaseUrl,
    max: 1,
    application_name: 'fiberctl-checkpoint',
  });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE fm_d11_read_owner');
    await client.query("SELECT set_config('app.principal_id', $1, true)", [randomUUID()]);
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [
      scopeKind === 'TENANT' ? scopeId : '',
    ]);
    const chainVerification = await client.query<{ verified: boolean }>(
      'SELECT verified FROM audit.verify_scope($1, $2::uuid)',
      [scopeKind, scopeId],
    );
    await client.query('RESET ROLE');
    if (!chainVerification.rows[0]?.verified) {
      throw new Error('Audit chain verification failed; refusing to create a checkpoint');
    }
    const head = await client.query<{ last_sequence: string; last_hash: Buffer }>(
      `SELECT last_sequence, last_hash FROM audit.chain_head
       WHERE scope_kind = $1 AND scope_id = $2::uuid`,
      [scopeKind, scopeId],
    );
    if (!head.rows[0] || Number(head.rows[0].last_sequence) < 1) {
      throw new Error('Audit scope has no committed events to checkpoint');
    }
    const body: CheckpointBody = {
      scopeKind: scopeKind as CheckpointBody['scopeKind'],
      scopeId: scopeId as string,
      throughSequence: Number(head.rows[0].last_sequence),
      headHash: head.rows[0].last_hash.toString('hex'),
      algorithm: 'Ed25519',
      keyId,
      createdAt: new Date().toISOString(),
      canonicalFormatVersion: 1,
    };
    const message = Buffer.from(checkpointMessage(body), 'utf8');
    const signature = signBytes(null, message, privateKey);
    const publicKey = createPublicKey(privateKey);
    if (!verifyBytes(null, message, publicKey, signature)) {
      throw new Error('The generated checkpoint signature did not verify');
    }
    await client.query('SET LOCAL ROLE fm_d11_checkpoint_writer');
    const stored = await client.query<{ checkpoint_id: string }>(
      `SELECT audit.store_checkpoint(
        $1, $2::uuid, $3, decode($4, 'hex'), $5, $6::bytea, $7::timestamptz, $8
      ) AS checkpoint_id`,
      [
        body.scopeKind,
        body.scopeId,
        body.throughSequence,
        body.headHash,
        body.keyId,
        signature,
        body.createdAt,
        body.canonicalFormatVersion,
      ],
    );
    await client.query('COMMIT');
    process.stdout.write(
      `${JSON.stringify({ checkpointId: stored.rows[0].checkpoint_id, ...body, signature: signature.toString('base64') })}\n`,
    );
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

async function verifyAuditCheckpoint(): Promise<void> {
  const [command] = process.argv.slice(2);
  const checkpointFile = option('--checkpoint-file');
  const publicKeyFile = option('--public-key-file');
  if (command !== 'verify-audit-checkpoint' || !checkpointFile || !publicKeyFile) {
    throw new Error(
      'Usage: verify-audit-checkpoint --checkpoint-file <json> --public-key-file <pem>',
    );
  }
  const parsed = JSON.parse(await readFile(checkpointFile, 'utf8')) as Record<string, unknown>;
  const body: CheckpointBody = {
    scopeKind: parsed.scopeKind as CheckpointBody['scopeKind'],
    scopeId: String(parsed.scopeId ?? ''),
    throughSequence: Number(parsed.throughSequence),
    headHash: String(parsed.headHash ?? ''),
    algorithm: parsed.algorithm as 'Ed25519',
    keyId: String(parsed.keyId ?? ''),
    createdAt: String(parsed.createdAt ?? ''),
    canonicalFormatVersion: Number(parsed.canonicalFormatVersion) as 1,
  };
  const signature = Buffer.from(String(parsed.signature ?? ''), 'base64');
  if (
    !['TENANT', 'PLATFORM'].includes(body.scopeKind) ||
    !/^[0-9a-f-]{36}$/i.test(body.scopeId) ||
    !Number.isSafeInteger(body.throughSequence) ||
    body.throughSequence < 1 ||
    !/^[0-9a-f]{64}$/.test(body.headHash) ||
    body.algorithm !== 'Ed25519' ||
    !body.keyId ||
    body.canonicalFormatVersion !== 1 ||
    signature.length !== 64
  ) {
    throw new Error('Checkpoint file is invalid');
  }
  const publicKey = createPublicKey(await readFile(publicKeyFile));
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('Verifier key must be Ed25519');
  const valid = verifyBytes(null, Buffer.from(checkpointMessage(body)), publicKey, signature);
  if (!valid) throw new Error('Checkpoint signature verification failed');
  process.stdout.write(
    `${JSON.stringify({ verified: true, scopeKind: body.scopeKind, scopeId: body.scopeId, throughSequence: body.throughSequence, keyId: body.keyId })}\n`,
  );
}

async function main(): Promise<void> {
  const command = process.argv[2];
  if (command === 'bootstrap-platform-operator') return bootstrapPlatformOperator();
  if (command === 'platform-audit-reader-grant') return setPlatformAuditReader(true);
  if (command === 'platform-audit-reader-revoke') return setPlatformAuditReader(false);
  if (command === 'audit-checkpoint') return createAuditCheckpoint();
  if (command === 'verify-audit-checkpoint') return verifyAuditCheckpoint();
  throw new Error(
    'Commands: bootstrap-platform-operator, platform-audit-reader-grant, platform-audit-reader-revoke, audit-checkpoint, verify-audit-checkpoint',
  );
}

void main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Fiberctl command failed';
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
});
