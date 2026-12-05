import { type ChildProcessWithoutNullStreams, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const migrationUrl = process.env.FIM_MIGRATION_DATABASE_URL;
const workerUrl = process.env.FIM_WORKER_DATABASE_URL;
const apiUrl = process.env.TEST_API_URL ?? 'http://localhost:3000';
const inspectPool = migrationUrl ? new Pool({ connectionString: migrationUrl, max: 1 }) : undefined;

function requiredPool(): Pool {
  if (!inspectPool) throw new Error('FIM_MIGRATION_DATABASE_URL is required');
  return inspectPool;
}

function spawnWorker(
  workerId: string,
  activation: string | undefined,
  connectionString: string,
): ChildProcessWithoutNullStreams {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FIM_WORKER_DATABASE_URL: connectionString,
    WORKER_ID: workerId,
    OUTBOX_POLL_INTERVAL_MS: '100',
  };
  if (activation === undefined) delete env.FIM_OUTBOX_DELIVERY_ENABLED;
  else env.FIM_OUTBOX_DELIVERY_ENABLED = activation;
  const child = spawn(process.execPath, ['../worker/dist/main.js'], {
    cwd: process.cwd(),
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  child.stdin.end();
  return child;
}

async function collectUntil(
  child: ChildProcessWithoutNullStreams,
  expected: string,
  timeoutMs: number,
): Promise<string> {
  let output = '';
  child.stdout.on('data', (chunk: Buffer) => {
    output += chunk.toString();
  });
  child.stderr.on('data', (chunk: Buffer) => {
    output += chunk.toString();
  });
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (output.includes(expected)) return output;
    if (child.exitCode !== null) throw new Error(`worker exited before ${expected}: ${output}`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`worker output did not contain ${expected}: ${output}`);
}

async function stopWorker(child: ChildProcessWithoutNullStreams): Promise<number | null> {
  if (child.exitCode !== null) return child.exitCode;
  child.kill('SIGTERM');
  let timeout: NodeJS.Timeout | undefined;
  const result = await Promise.race([
    once(child, 'exit').then(([code]) => code as number | null),
    new Promise<null>((resolve) => {
      timeout = setTimeout(() => resolve(null), 10000);
    }),
  ]);
  if (timeout) clearTimeout(timeout);
  if (result === null && child.exitCode === null) child.kill('SIGKILL');
  return result;
}

async function waitForDelivered(eventId: string, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await requiredPool().query<{
      status: string;
      attempts: number;
      inbox_count: string;
    }>(
      `SELECT o.status,o.attempts,count(i.event_id)::text AS inbox_count
         FROM infra.outbox_event o
         LEFT JOIN infra.consumer_inbox i ON i.event_id=o.event_id AND i.consumer_id='phase00-observer'
        WHERE o.event_id=$1 GROUP BY o.status,o.attempts`,
      [eventId],
    );
    if (result.rows[0]?.status === 'DELIVERED' && result.rows[0].inbox_count === '1') {
      return result.rows[0];
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`event ${eventId} was not delivered before timeout`);
}

async function waitFor<T>(
  read: () => Promise<T>,
  ready: (value: T) => boolean,
  description: string,
  timeoutMs = 10000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await read();
    if (ready(value)) return value;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`timed out waiting for ${description}`);
}

describe('P02 B3 worker activation boundary', () => {
  beforeAll(async () => {
    if (!migrationUrl || !workerUrl) {
      throw new Error('FIM_MIGRATION_DATABASE_URL and FIM_WORKER_DATABASE_URL are required');
    }
    if (process.env.TEST_ISOLATED_DB !== 'true') {
      throw new Error('Worker activation tests require TEST_ISOLATED_DB=true');
    }
    const response = await fetch(new URL('/health/live', apiUrl));
    expect(response.ok).toBe(true);
  });

  afterAll(async () => {
    await inspectPool?.end();
  });

  it('keeps API health independent while disabled worker opens no database connection', async () => {
    const workerId = `b3-disabled-${randomUUID()}`;
    const unusableUrl = 'postgresql://fm_worker_login:disabled@127.0.0.1:1/disabled_probe';
    const child = spawnWorker(workerId, 'false', unusableUrl);
    try {
      const output = await collectUntil(child, '"state":"disabled"', 3000);
      expect(output).not.toContain('startup-failed');
      expect(output).not.toContain('"state":"ready"');
      if (child.exitCode === null) await once(child, 'exit');
      expect(child.exitCode).toBe(0);
      const heartbeat = await requiredPool().query(
        'SELECT count(*)::integer AS count FROM infra.worker_heartbeat WHERE worker_id=$1',
        [workerId],
      );
      expect(heartbeat.rows[0]?.count).toBe(0);
      expect((await fetch(new URL('/health/live', apiUrl))).ok).toBe(true);
    } finally {
      expect(await stopWorker(child)).toBe(0);
    }
  });

  it('requires activation to reclaim an expired crash lease, drain, and restart without duplicate ACK', async () => {
    if (!workerUrl) throw new Error('FIM_WORKER_DATABASE_URL is required');
    const workerId = `b3-enabled-${randomUUID()}`;
    const eventId = randomUUID();
    const aggregateId = randomUUID();
    const scopeId = process.env.FIM_PLATFORM_AUDIT_SCOPE_ID;
    if (!scopeId) throw new Error('FIM_PLATFORM_AUDIT_SCOPE_ID is required');
    const payload = Buffer.from(JSON.stringify({ workerActivationProbe: eventId }));
    await requiredPool().query(
      `INSERT INTO infra.outbox_event(
         event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
         scope_kind,scope_id,canonical_payload,status,attempts,lease_owner,lease_until
       ) VALUES ($1,'P02-B3-TEST',$2,1,'worker.activation.probe.v1',1,'PLATFORM',$3,$4,
                 'LEASED',0,$5,clock_timestamp()-interval '1 second')`,
      [eventId, aggregateId, scopeId, payload, `crashed-${workerId}`],
    );

    const child = spawnWorker(workerId, 'true', workerUrl);
    try {
      await collectUntil(child, '"state":"ready"', 10000);
      const delivered = await waitForDelivered(eventId);
      expect(delivered.attempts).toBe(1);
      const ready = await requiredPool().query(
        `SELECT count(*)::integer AS count FROM infra.worker_heartbeat
          WHERE worker_id=$1 AND state='READY'`,
        [workerId],
      );
      expect(ready.rows[0]?.count).toBe(1);
      expect((await fetch(new URL('/health/live', apiUrl))).ok).toBe(true);
    } finally {
      expect(await stopWorker(child)).toBe(0);
    }

    const stopped = await requiredPool().query(
      'SELECT state FROM infra.worker_heartbeat WHERE worker_id=$1',
      [workerId],
    );
    expect(stopped.rows[0]?.state).toBe('STOPPING');
    const finalEvent = await waitForDelivered(eventId);
    expect(finalEvent.attempts).toBe(1);

    const restarted = spawnWorker(workerId, 'true', workerUrl);
    try {
      await collectUntil(restarted, '"state":"ready"', 10000);
      const afterRestart = await waitForDelivered(eventId);
      expect(afterRestart.attempts).toBe(1);
      expect((await fetch(new URL('/health/live', apiUrl))).ok).toBe(true);
    } finally {
      expect(await stopWorker(restarted)).toBe(0);
    }
  });

  it('waits for an in-flight ACK transaction to drain before completing worker shutdown', async () => {
    if (!workerUrl) throw new Error('FIM_WORKER_DATABASE_URL is required');
    const workerId = `b3-drain-${randomUUID()}`;
    const eventId = randomUUID();
    const aggregateId = randomUUID();
    const scopeId = process.env.FIM_PLATFORM_AUDIT_SCOPE_ID;
    if (!scopeId) throw new Error('FIM_PLATFORM_AUDIT_SCOPE_ID is required');
    const eventType = 'worker.activation.drain.v1';
    const payload = Buffer.from(JSON.stringify({ workerDrainProbe: eventId }));
    await requiredPool().query(
      `INSERT INTO infra.outbox_event(
         event_id,producer_domain,aggregate_ref,aggregate_version,event_type,schema_version,
         scope_kind,scope_id,canonical_payload
       ) VALUES ($1,'P02-B3-TEST',$2,1,$3,1,'PLATFORM',$4,$5)`,
      [eventId, aggregateId, eventType, scopeId, payload],
    );

    const fixturePool = new Pool({ connectionString: workerUrl, max: 1 });
    const barrier = await fixturePool.connect();
    let child: ChildProcessWithoutNullStreams | undefined;
    try {
      await barrier.query('BEGIN');
      await barrier.query('SELECT infra.record_consumer_event($1,$2::uuid,$3,$4::bytea)', [
        'phase00-observer',
        eventId,
        eventType,
        createHash('sha256').update(payload).digest(),
      ]);
      const blockerPid = Number(
        (await barrier.query('SELECT pg_backend_pid()')).rows[0]?.pg_backend_pid,
      );
      child = spawnWorker(workerId, 'true', workerUrl);
      await collectUntil(child, '"state":"ready"', 10000);

      await waitFor(
        async () => {
          const result = await requiredPool().query<{ status: string; lease_owner: string | null }>(
            'SELECT status,lease_owner FROM infra.outbox_event WHERE event_id=$1',
            [eventId],
          );
          return result.rows[0];
        },
        (row) => row?.status === 'LEASED' && row.lease_owner === workerId,
        'worker claim of drain probe',
      );
      await waitFor(
        async () => {
          const result = await requiredPool().query<{ count: number }>(
            `SELECT count(*)::integer AS count FROM pg_stat_activity a
              WHERE a.usename='fm_worker_login' AND $1=ANY(pg_blocking_pids(a.pid))`,
            [blockerPid],
          );
          return result.rows[0]?.count ?? 0;
        },
        (count) => count > 0,
        'consumer-inbox conflict to hold the active delivery transaction',
      );

      child.kill('SIGTERM');
      await waitFor(
        async () => {
          const result = await requiredPool().query<{ state: string }>(
            'SELECT state FROM infra.worker_heartbeat WHERE worker_id=$1',
            [workerId],
          );
          return result.rows[0]?.state;
        },
        (state) => state === 'STOPPING',
        'STOPPING heartbeat while delivery remains in flight',
      );
      expect(child.exitCode).toBeNull();
      const stillLeased = await requiredPool().query<{
        status: string;
        lease_owner: string | null;
      }>('SELECT status,lease_owner FROM infra.outbox_event WHERE event_id=$1', [eventId]);
      expect(stillLeased.rows[0]).toEqual({ status: 'LEASED', lease_owner: workerId });

      await barrier.query('COMMIT');
      const delivered = await waitForDelivered(eventId);
      expect(delivered.status).toBe('DELIVERED');
      expect(delivered.inbox_count).toBe('1');
      expect(await stopWorker(child)).toBe(0);
      child = undefined;
      expect((await fetch(new URL('/health/live', apiUrl))).ok).toBe(true);
    } finally {
      await barrier.query('ROLLBACK').catch(() => undefined);
      barrier.release();
      if (child) await stopWorker(child);
      await fixturePool.end();
    }
  });
});
