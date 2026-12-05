import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module.js';
import { AccessModule } from '../access/access.module.js';
import { AuditController } from './audit.controller.js';
import { AuditService } from './audit.service.js';

@Module({
  imports: [AccessModule, AuthModule],
  controllers: [AuditController],
  providers: [AuditService],
})
export class AuditModule {}
