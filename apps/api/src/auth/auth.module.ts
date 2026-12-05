import { Module } from '@nestjs/common';
import { IdentityService } from '../domains/identity/identity.service.js';
import { OidcService } from '../infrastructure/oidc.service.js';
import { CsrfGuard, SessionGuard } from '../infrastructure/session.guard.js';
import { SessionService } from '../infrastructure/session.service.js';
import { AuthController, SessionController } from './auth.controller.js';

@Module({
  controllers: [AuthController, SessionController],
  providers: [IdentityService, OidcService, SessionService, SessionGuard, CsrfGuard],
  exports: [IdentityService, OidcService, SessionService, SessionGuard, CsrfGuard],
})
export class AuthModule {}
