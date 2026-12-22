import 'reflect-metadata';
import { Controller, HttpCode, Module, Post } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import {
  computeHmacSignature,
  signStandardWebhook,
  VerifyWebhook,
  WebhookEvent,
  WebhookRawBody,
  WebhooksModule,
  WebhooksService,
  type WebhookVerifiedContext,
} from '../src/index.js';

@Controller('webhooks')
class TestWebhooksController {
  @Post('standard')
  @HttpCode(200)
  @VerifyWebhook({ provider: 'standard', toleranceSec: 300 })
  handleStandard(
    @WebhookEvent() ctx: WebhookVerifiedContext,
    @WebhookRawBody() raw: Buffer,
  ) {
    return {
      received: true,
      provider: ctx.provider,
      deliveryId: ctx.deliveryId,
      rawLength: raw.length,
    };
  }

  @Post('github')
  @HttpCode(200)
  @VerifyWebhook({ provider: 'github', secret: 'gh-route-secret' })
  handleGitHub(@WebhookEvent() ctx: WebhookVerifiedContext) {
    return {
      provider: ctx.provider,
      deliveryId: ctx.deliveryId,
    };
  }
}

@Module({
  imports: [
    WebhooksModule.forRoot({
      isGlobal: true,
      inbound: {
        secret: 'global-standard-secret',
        toleranceSec: 0,
      },
      outbound: {
        secret: 'out-secret',
        transport: async () => ({ status: 200 }),
      },
    }),
  ],
  controllers: [TestWebhooksController],
})
class WebhookAppModule {}

describe('NestJS WebhooksModule & @VerifyWebhook integration', () => {
  it('verifies inbound standard and provider-specific webhooks with rawBody: true and rejects invalid/duplicate requests', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [WebhookAppModule],
    }).compile();

    const app = moduleRef.createNestApplication({ rawBody: true });
    await app.init();

    const server = app.getHttpServer();
    const webhooksService = moduleRef.get(WebhooksService);

    const payload = JSON.stringify({ event: 'payment.succeeded', id: 'pay_1' });
    const nowSec = Math.floor(Date.now() / 1000);
    const sig = signStandardWebhook({
      payload,
      timestampSec: nowSec,
      deliveryId: 'msg-101',
      secrets: ['global-standard-secret'],
    });

    // Valid standard webhook
    const okRes = await request(server)
      .post('/webhooks/standard')
      .set('content-type', 'application/json')
      .set('x-webhook-id', 'msg-101')
      .set('x-webhook-timestamp', String(nowSec))
      .set('x-webhook-signature', sig)
      .send(payload);

    expect(okRes.status).toBe(200);
    expect(okRes.body).toEqual({
      received: true,
      provider: 'standard',
      deliveryId: 'msg-101',
      rawLength: Buffer.byteLength(payload),
    });

    // Duplicate deliveryId rejected with 409
    const dupRes = await request(server)
      .post('/webhooks/standard')
      .set('content-type', 'application/json')
      .set('x-webhook-id', 'msg-101')
      .set('x-webhook-timestamp', String(nowSec))
      .set('x-webhook-signature', sig)
      .send(payload);
    expect(dupRes.status).toBe(409);

    // Invalid signature rejected with 401
    const badRes = await request(server)
      .post('/webhooks/standard')
      .set('content-type', 'application/json')
      .set('x-webhook-id', 'msg-102')
      .set('x-webhook-timestamp', String(nowSec))
      .set('x-webhook-signature', 'v1=invalid')
      .send(payload);
    expect(badRes.status).toBe(401);

    // GitHub route override
    const ghPayload = JSON.stringify({ ref: 'refs/heads/main' });
    const ghSig = `sha256=${computeHmacSignature(ghPayload, 'gh-route-secret', 'sha256', 'hex')}`;
    const ghRes = await request(server)
      .post('/webhooks/github')
      .set('content-type', 'application/json')
      .set('x-hub-signature-256', ghSig)
      .set('x-github-delivery', 'gh-1')
      .send(ghPayload);
    expect(ghRes.status).toBe(200);
    expect(ghRes.body).toEqual({ provider: 'github', deliveryId: 'gh-1' });

    // Outbound dispatch via WebhooksService
    const dispatched = await webhooksService.dispatch({
      url: 'https://client.example.com/hook',
      event: 'order.paid',
      payload: { id: 1 },
    });
    expect(dispatched.delivered).toBe(true);

    await app.close();
  });

  it('supports forRootAsync factory configuration', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [
        WebhooksModule.forRootAsync({
          useFactory: async () => ({
            inbound: { secret: 'async-secret', toleranceSec: 0 },
          }),
        }),
      ],
      controllers: [TestWebhooksController],
    }).compile();

    const app = moduleRef.createNestApplication({ rawBody: true });
    await app.init();

    const payload = JSON.stringify({ ok: true });
    const nowSec = Math.floor(Date.now() / 1000);
    const sig = signStandardWebhook({
      payload,
      timestampSec: nowSec,
      deliveryId: 'async-1',
      secrets: ['async-secret'],
    });

    const res = await request(app.getHttpServer())
      .post('/webhooks/standard')
      .set('content-type', 'application/json')
      .set('x-webhook-id', 'async-1')
      .set('x-webhook-timestamp', String(nowSec))
      .set('x-webhook-signature', sig)
      .send(payload);

    expect(res.status).toBe(200);
    expect(res.body.deliveryId).toBe('async-1');
    await app.close();
  });
});
