import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module.js';
import { OutboxRecoveryController } from './outbox-recovery.controller.js';
import { OutboxRecoveryService } from './outbox-recovery.service.js';

@Module({
  imports: [AuthModule],
  controllers: [OutboxRecoveryController],
  providers: [OutboxRecoveryService],
})
export class OutboxRecoveryModule {}
