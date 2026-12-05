import { randomUUID } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

declare global {
  namespace Express {
    interface Request {
      correlationId: string;
      principalId?: string;
      sessionHash?: Buffer;
      csrfDigest?: Buffer;
      csrfToken?: string;
    }
  }
}

export function correlationMiddleware(req: Request, res: Response, next: NextFunction): void {
  const inbound = req.header('x-correlation-id');
  const correlationId = inbound && /^[A-Za-z0-9._:-]{1,96}$/.test(inbound) ? inbound : randomUUID();
  req.correlationId = correlationId;
  res.setHeader('X-Correlation-ID', correlationId);
  next();
}
