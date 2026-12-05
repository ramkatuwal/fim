import { Module } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { ExpressAdapter, type NestExpressApplication } from '@nestjs/platform-express';
import { describe, expect, it } from 'vitest';

@Module({})
class EmptyTestModule {}

async function clientAddress(trustedProxies: string[]): Promise<string> {
  const app = await NestFactory.create<NestExpressApplication>(
    EmptyTestModule,
    new ExpressAdapter(),
    { bodyParser: false, logger: false },
  );
  app.set('trust proxy', trustedProxies.length > 0 ? trustedProxies : false);
  app
    .getHttpAdapter()
    .getInstance()
    .get('/client-ip', (request, response) => {
      response.json({ ip: request.ip });
    });
  await app.listen(0, '127.0.0.1');
  try {
    const address = app.getHttpServer().address();
    if (!address || typeof address === 'string')
      throw new Error('Test server did not bind a TCP port');
    const response = await fetch(`http://127.0.0.1:${address.port}/client-ip`, {
      headers: { 'x-forwarded-for': '198.51.100.23' },
    });
    return ((await response.json()) as { ip: string }).ip;
  } finally {
    await app.close();
  }
}

describe('trusted proxy client address handling', () => {
  it('ignores forwarded addresses by default and honors them only behind an explicit trusted proxy', async () => {
    const untrustedAddress = await clientAddress([]);
    expect(untrustedAddress).not.toBe('198.51.100.23');

    expect(await clientAddress(['127.0.0.1/32'])).toBe('198.51.100.23');
  });
});
