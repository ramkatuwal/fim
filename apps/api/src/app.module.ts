import { join } from 'node:path';
import { Module } from '@nestjs/common';
import { ServeStaticModule } from '@nestjs/serve-static';
import { AuthModule } from './auth/auth.module.js';
import { AccessModule } from './domains/access/access.module.js';
import { AuditModule } from './domains/audit/audit.module.js';
import { FiberModule } from './domains/fiber/fiber.module.js';
import { InventoryModule } from './domains/inventory/inventory.module.js';
import { PlatformModule } from './domains/platform/platform.module.js';
import { HealthController } from './health.controller.js';
import { DatabaseModule } from './infrastructure/database.module.js';
import { OutboxRecoveryModule } from './infrastructure/outbox-recovery/outbox-recovery.module.js';
import { RateLimitModule } from './infrastructure/rate-limit.service.js';

@Module({
  imports: [
    DatabaseModule,
    RateLimitModule,
    AuthModule,
    AccessModule,
    AuditModule,
    PlatformModule,
    InventoryModule,
    FiberModule,
    OutboxRecoveryModule,
    ServeStaticModule.forRoot({
      rootPath: join(process.cwd(), 'apps/web/dist'),
      serveRoot: '/',
      exclude: ['/api/{*path}', '/auth/{*path}', '/health/{*path}'],
    }),
  ],
  controllers: [HealthController],
})
export class AppModule {}
