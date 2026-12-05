import { createHash, randomUUID } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import { resolveDeliveryActivation } from './activation.js';

let pool: Pool | undefined;

interface OutboxEvent {
  event_id: string;
  producer_domain: string;
  aggregate_ref: string;
  aggregate_version: string;
  event_type: string;
  schema_version: number;
  scope_kind: 'TENANT' | 'PLATFORM';
  scope_id: string;
  canonical_payload: Buffer;
  attempts: number;
}

let workerId = '';
let pollMs = 1000;
let batchSize = 20;
const consumerId = 'phase00-observer';
let stopping = false;
let activePoll: Promise<void> | undefined;
let pollTimer: NodeJS.Timeout | undefined;
let heartbeatTimer: NodeJS.Timeout | undefined;

async function heartbeat(state: 'READY' | 'STOPPING'): Promise<void> {
  if (!pool) throw new Error('worker database pool is not active');
  await pool.query('SELECT infra.write_worker_heartbeat($1, $2)', [workerId, state]);
}

function safeError(error: unknown): string {
  const raw = error instanceof Error ? error.message : 'unknown delivery error';
  return raw
    .replaceAll(/(password|token|secret|authorization)[=: ]+[^ ,;]+/gi, '$1=[redacted]')
    .replaceAll(/[\r\n\t]+/g, ' ')
    .slice(0, 500);
}

async function completeDelivery(event: OutboxEvent): Promise<void> {
  if (!pool) throw new Error('worker database pool is not active');
  const payload = Buffer.from(event.canonical_payload);
  const decoded = JSON.parse(payload.toString('utf8')) as unknown;
  if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)) {
    throw new Error('outbox payload must be a JSON object');
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SELECT infra.record_consumer_event($1, $2::uuid, $3, $4::bytea)`, [
      consumerId,
      event.event_id,
      event.event_type,
      createHash('sha256').update(payload).digest(),
    ]);
    await client.query('SELECT infra.ack_outbox_event($1::uuid, $2)', [event.event_id, workerId]);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function deliver(event: OutboxEvent): Promise<void> {
  if (!pool) return;
  try {
    await completeDelivery(event);
  } catch (error) {
    try {
      const result = await pool.query<{ fail_outbox_event: string }>(
        'SELECT infra.fail_outbox_event($1::uuid, $2, $3)',
        [event.event_id, workerId, safeError(error)],
      );
      process.stderr.write(
        `${JSON.stringify({
          level: 'warn',
          component: 'worker',
          eventId: event.event_id,
          state: result.rows[0]?.fail_outbox_event ?? 'retry-scheduled',
          message: safeError(error),
        })}\n`,
      );
    } catch (failError) {
      process.stderr.write(
        `${JSON.stringify({
          level: 'error',
          component: 'worker',
          eventId: event.event_id,
          message: safeError(failError),
        })}\n`,
      );
    }
  }
}

async function claimBatch(client: PoolClient): Promise<OutboxEvent[]> {
  const result = await client.query<OutboxEvent>(
    'SELECT * FROM infra.claim_outbox_batch($1, $2, 60)',
    [workerId, batchSize],
  );
  return result.rows;
}

async function poll(): Promise<void> {
  if (stopping || !pool) return;
  try {
    const client = await pool.connect();
    let events: OutboxEvent[];
    try {
      events = await claimBatch(client);
    } finally {
      client.release();
    }
    await Promise.all(events.map(deliver));
  } catch (error) {
    process.stderr.write(
      `${JSON.stringify({ level: 'error', component: 'worker', message: safeError(error) })}\n`,
    );
  }
}

function requestPoll(): void {
  if (stopping || !pool || activePoll) return;
  const current = poll();
  activePoll = current;
  void current.finally(() => {
    if (activePoll === current) activePoll = undefined;
  });
}

async function shutdown(signal: string): Promise<void> {
  if (stopping) return;
  stopping = true;
  if (pollTimer) clearInterval(pollTimer);
  if (heartbeatTimer) clearInterval(heartbeatTimer);
  process.stdout.write(
    `${JSON.stringify({ level: 'info', component: 'worker', signal, state: 'stopping' })}\n`,
  );
  if (!pool) return;
  await heartbeat('STOPPING').catch(() => undefined);
  const inFlight = activePoll;
  if (inFlight) {
    let drainTimer: NodeJS.Timeout | undefined;
    const drained = await Promise.race([
      inFlight.then(() => true),
      new Promise<boolean>((resolve) => {
        drainTimer = setTimeout(() => resolve(false), 60000);
      }),
    ]);
    if (drainTimer) clearTimeout(drainTimer);
    if (!drained) {
      process.stderr.write(
        `${JSON.stringify({ level: 'error', component: 'worker', state: 'drain-timeout', workerId })}\n`,
      );
      // Exiting closes the socket; the committed lease remains recoverable by its existing expiry.
      process.exit(1);
    }
  }
  await pool.end();
  pool = undefined;
  process.exit(0);
}

async function startActivatedWorker(): Promise<void> {
  const connectionString = process.env.FIM_WORKER_DATABASE_URL;
  if (!connectionString)
    throw new Error('FIM_WORKER_DATABASE_URL is required when delivery is enabled');

  pool = new Pool({
    connectionString,
    max: Number(process.env.WORKER_DB_POOL_MAX ?? '4'),
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000,
    application_name: 'fibermap-worker',
  });
  workerId = process.env.WORKER_ID ?? `worker-${randomUUID()}`;
  pollMs = Number(process.env.OUTBOX_POLL_INTERVAL_MS ?? '1000');
  batchSize = Number(process.env.OUTBOX_BATCH_SIZE ?? '20');

  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));

  // A failed READY write must never fall through to polling/claims.
  await heartbeat('READY');
  if (stopping) return;
  process.stdout.write(
    `${JSON.stringify({ level: 'info', component: 'worker', state: 'ready', workerId })}\n`,
  );
  pollTimer = setInterval(requestPoll, pollMs);
  heartbeatTimer = setInterval(() => {
    if (stopping) return;
    void heartbeat('READY').catch((error: unknown) => {
      process.stderr.write(
        `${JSON.stringify({ level: 'error', component: 'worker', message: safeError(error) })}\n`,
      );
    });
  }, 15000);
  pollTimer.unref();
  heartbeatTimer.unref();
  requestPoll();
}

async function main(): Promise<void> {
  const activation = resolveDeliveryActivation(process.env.FIM_OUTBOX_DELIVERY_ENABLED);
  if (activation.state === 'invalid') {
    process.stderr.write(
      `${JSON.stringify({ level: 'error', component: 'worker', state: 'invalid-activation-config', message: activation.reason })}\n`,
    );
    process.exitCode = 78;
    return;
  }
  if (activation.state === 'disabled') {
    process.stdout.write(
      `${JSON.stringify({ level: 'info', component: 'worker', state: 'disabled' })}\n`,
    );
    // Exit before pool/timer construction. A direct disabled launch cannot linger as an
    // accidentally supervised worker and has no database connection or delivery side effects.
    return;
  }

  try {
    await startActivatedWorker();
  } catch (error) {
    process.stderr.write(
      `${JSON.stringify({ level: 'error', component: 'worker', state: 'startup-failed', message: safeError(error) })}\n`,
    );
    await pool?.end().catch(() => undefined);
    pool = undefined;
    process.exitCode = 1;
  }
}

void main();
