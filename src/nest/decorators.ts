import {
  applyDecorators,
  createParamDecorator,
  SetMetadata,
  UseGuards,
  type ExecutionContext,
} from '@nestjs/common';
import type { WebhookVerifiedContext, WebhookVerifyOptions } from '../types.js';
import { WEBHOOK_CONTEXT_REQUEST_KEY, WEBHOOK_VERIFY_METADATA } from './constants.js';
import { WebhookGuard } from './webhook.guard.js';

/**
 * Protects a NestJS controller or route handler using `WebhookGuard` and
 * attaches inbound signature/replay/deduplication options.
 */
export function VerifyWebhook(options: WebhookVerifyOptions = {}): MethodDecorator & ClassDecorator {
  return applyDecorators(
    SetMetadata(WEBHOOK_VERIFY_METADATA, options),
    UseGuards(WebhookGuard),
  );
}

/**
 * Injects the `WebhookVerifiedContext` attached by `WebhookGuard`.
 */
export const WebhookEvent = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): WebhookVerifiedContext | undefined => {
    const req = ctx.switchToHttp().getRequest<Record<string, unknown>>();
    return req[WEBHOOK_CONTEXT_REQUEST_KEY] as WebhookVerifiedContext | undefined;
  },
);

/**
 * Injects the verified raw `Buffer` body attached by `WebhookGuard`.
 */
export const WebhookRawBody = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): Buffer | undefined => {
    const req = ctx.switchToHttp().getRequest<Record<string, unknown>>();
    const verified = req[WEBHOOK_CONTEXT_REQUEST_KEY] as WebhookVerifiedContext | undefined;
    if (verified) return verified.rawBody;
    return Buffer.isBuffer(req.rawBody) ? req.rawBody : undefined;
  },
);
