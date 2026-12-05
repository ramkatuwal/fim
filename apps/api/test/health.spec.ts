import { ServiceUnavailableException } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import { HealthController } from '../src/health.controller.js';

describe('health controller', () => {
  it('reports liveness without checking dependencies', () => {
    const database = { health: vi.fn() };
    const controller = new HealthController(database as never, { isAvailable: vi.fn() } as never);

    expect(controller.live()).toEqual({ status: 'ok' });
    expect(database.health).not.toHaveBeenCalled();
  });

  it('reports readiness only when the database is reachable', async () => {
    const database = { health: vi.fn().mockResolvedValue(true) };
    const controller = new HealthController(
      database as never,
      { isAvailable: vi.fn().mockResolvedValue(true) } as never,
    );

    await expect(controller.ready()).resolves.toEqual({ status: 'ok' });
    expect(database.health).toHaveBeenCalledOnce();
  });

  it('fails readiness closed when the database is unavailable', async () => {
    const database = { health: vi.fn().mockResolvedValue(false) };
    const controller = new HealthController(
      database as never,
      { isAvailable: vi.fn().mockResolvedValue(true) } as never,
    );

    await expect(controller.ready()).rejects.toBeInstanceOf(ServiceUnavailableException);
  });
});
