import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module.js';
import { EquipmentController } from './equipment.controller.js';
import { EquipmentService } from './equipment.service.js';
import { InventoryController } from './inventory.controller.js';
import { InventoryService } from './inventory.service.js';

@Module({
  imports: [AuthModule],
  controllers: [InventoryController, EquipmentController],
  providers: [InventoryService, EquipmentService],
})
export class InventoryModule {}
