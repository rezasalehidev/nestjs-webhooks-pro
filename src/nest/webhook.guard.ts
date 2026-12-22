import {
  Inject,
  Injectable,
  Optional,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { verifyWebhookRequest } from '../inbound/verify.js';
import type { WebhookRequestLike, WebhookVerifyOptions } from '../types.js';
import { WEBHOOK_CONTEXT_REQUEST_KEY, WEBHOOK_VERIFY_METADATA } from './constants.js';
import { WebhooksService } from './webhooks.service.js';

@Injectable()
export class WebhookGuard implements CanActivate {
  constructor(
    @Optional() @Inject(WebhooksService) private readonly service?: WebhooksService,
    @Optional() @Inject(Reflector) private readonly reflector?: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== 'http') {
      return true;
    }

    const handler = context.getHandler();
    const targetClass = context.getClass();
    const routeOptions = this.reflector
      ? this.reflector.getAllAndOverride<WebhookVerifyOptions>(WEBHOOK_VERIFY_METADATA, [
          handler,
          targetClass,
        ])
      : ((Reflect.getMetadata(WEBHOOK_VERIFY_METADATA, handler) as
          | WebhookVerifyOptions
          | undefined) ??
        (Reflect.getMetadata(WEBHOOK_VERIFY_METADATA, targetClass) as
          | WebhookVerifyOptions
          | undefined));

    const baseInbound = this.service?.inboundConfig ?? {};
    const merged: WebhookVerifyOptions = {
      ...baseInbound,
      ...(routeOptions ?? {}),
      dedupeStore: routeOptions?.dedupeStore ?? baseInbound.dedupeStore ?? this.service?.dedupeStore,
    };

    const req = context.switchToHttp().getRequest<
      WebhookRequestLike & Record<string, unknown>
    >();
    const verified = await verifyWebhookRequest(req, merged);
    req[WEBHOOK_CONTEXT_REQUEST_KEY] = verified;
    return true;
  }
}
