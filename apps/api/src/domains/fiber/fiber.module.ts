import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module.js';
import { FiberController } from './fiber.controller.js';
import { FiberService } from './fiber.service.js';

@Module({
  imports: [AuthModule],
  controllers: [FiberController],
  providers: [FiberService],
})
export class FiberModule {}
