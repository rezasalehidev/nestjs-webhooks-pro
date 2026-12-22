# nestjs-webhooks-pro

Zero-dependency **Inbound Webhook Verification & Outbound Signed Webhook Delivery** engine for **NestJS** (Express & Fastify) — built on `node:crypto` and native `fetch`.

## Features

- **Zero runtime dependencies** (`@nestjs/common`, `@nestjs/core`, and `rxjs` as peer dependencies)
- **Inbound provider presets**: `standard`, `stripe`, `github`, `shopify`, and customizable `hmac` (`sha256` / `sha512` / `sha1`, `hex` / `base64`, custom prefix/headers)
- **Timing-safe verification & replay protection** via `crypto.timingSafeEqual` and configurable timestamp tolerance (`toleranceSec`)
- **Zero-downtime secret rotation** — verify against `secret: [currentSecret, previousSecret]` and sign outbound deliveries with `previousSecrets`
- **Inbound delivery deduplication** via `MemoryWebhookDedupeStore` or `RedisWebhookDedupeStore` (duck-typed for `ioredis` & `node-redis`)
- **Outbound signed delivery engine** (`WebhooksService.dispatch` / `createWebhookDispatcher`) with exponential backoff + jitter retries and per-endpoint **Circuit Breaker** (`closed` / `open` / `half-open`)

## Installation

```bash
npm install nestjs-webhooks-pro
# or
pnpm add nestjs-webhooks-pro
```

> **Important for NestJS Inbound Verification:** Enable `rawBody: true` when creating your NestJS application so exact request bytes are preserved:
> ```ts
> const app = await NestFactory.create(AppModule, { rawBody: true });
> ```

## Quick Start

### 1. Register `WebhooksModule`

```ts
import { Module } from '@nestjs/common';
import { WebhooksModule } from 'nestjs-webhooks-pro';

@Module({
  imports: [
    WebhooksModule.forRoot({
      isGlobal: true,
      inbound: {
        secret: [process.env.WEBHOOK_SECRET!, process.env.WEBHOOK_PREVIOUS_SECRET!],
        toleranceSec: 300,
      },
      outbound: {
        secret: process.env.OUTBOUND_WEBHOOK_SECRET!,
        retry: { maxAttempts: 4, initialDelayMs: 250, backoffFactor: 2 },
        circuitBreaker: { failureThreshold: 5, openCooldownMs: 60_000 },
      },
    }),
  ],
})
export class AppModule {}
```

### 2. Protect Inbound Endpoints

```ts
import { Controller, HttpCode, Post } from '@nestjs/common';
import {
  VerifyWebhook,
  WebhookEvent,
  WebhookRawBody,
  type WebhookVerifiedContext,
} from 'nestjs-webhooks-pro';

@Controller('webhooks')
export class WebhooksController {
  @Post('stripe')
  @HttpCode(200)
  @VerifyWebhook({
    provider: 'stripe',
    secret: process.env.STRIPE_WEBHOOK_SECRET!,
  })
  handleStripe(
    @WebhookEvent() ctx: WebhookVerifiedContext,
    @WebhookRawBody() rawBody: Buffer,
  ) {
    return { ok: true, deliveryId: ctx.deliveryId, bytes: rawBody.length };
  }

  @Post('github')
  @HttpCode(200)
  @VerifyWebhook({
    provider: 'github',
    secret: process.env.GITHUB_WEBHOOK_SECRET!,
  })
  handleGitHub(@WebhookEvent() ctx: WebhookVerifiedContext) {
    return { ok: true, deliveryId: ctx.deliveryId };
  }
}
```

### 3. Dispatch Signed Outbound Webhooks

```ts
import { Injectable } from '@nestjs/common';
import { WebhooksService } from 'nestjs-webhooks-pro';

@Injectable()
export class BillingService {
  constructor(private readonly webhooks: WebhooksService) {}

  async notifyInvoicePaid(customerWebhookUrl: string, invoiceId: string) {
    const result = await this.webhooks.dispatch({
      url: customerWebhookUrl,
      event: 'invoice.paid',
      payload: { invoiceId, paidAt: new Date().toISOString() },
      previousSecrets: [process.env.OLD_SIGNING_SECRET!], // dual-signed during rotation
    });

    if (!result.delivered) {
      // inspect result.attempts & result.circuitState
    }
    return result;
  }
}
```

## License

MIT © Reza Salehi
