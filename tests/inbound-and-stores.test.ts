import { describe, expect, it } from 'vitest';
import {
  computeHmacSignature,
  MemoryWebhookDedupeStore,
  RedisWebhookDedupeStore,
  signStandardWebhook,
  verifyWebhookRequest,
  WebhookDuplicateDeliveryException,
  WebhookRawBodyMissingException,
  WebhookSignatureInvalidException,
  WebhookSignatureMissingException,
  WebhookTimestampExpiredException,
  type RedisDedupeClient,
} from '../src/index.js';

describe('Inbound Webhook Verification & Dedupe Stores', () => {
  const payload = JSON.stringify({ event: 'invoice.paid', amount: 4200 });
  const rawBody = Buffer.from(payload, 'utf8');

  it('verifies standard webhooks, dual-secret rotation, and replay protection', async () => {
    const now = 1_700_000_000;
    const deliveryId = 'deliv-1';
    const sigHeader = signStandardWebhook({
      payload: rawBody,
      timestampSec: now,
      deliveryId,
      secrets: ['new-secret', 'old-secret'],
    });

    // Verified with old secret still active on receiver
    const res = await verifyWebhookRequest(
      {
        headers: {
          'x-webhook-id': deliveryId,
          'x-webhook-timestamp': String(now),
          'x-webhook-signature': sigHeader,
        },
        rawBody,
      },
      {
        provider: 'standard',
        secret: ['old-secret'],
        nowSec: () => now + 30,
      },
    );

    expect(res.provider).toBe('standard');
    expect(res.deliveryId).toBe(deliveryId);
    expect(res.timestamp).toBe(now);
    expect(res.rawBody.equals(rawBody)).toBe(true);

    // Expired timestamp fails
    await expect(
      verifyWebhookRequest(
        {
          headers: {
            'x-webhook-id': deliveryId,
            'x-webhook-timestamp': String(now - 600),
            'x-webhook-signature': sigHeader,
          },
          rawBody,
        },
        {
          provider: 'standard',
          secret: 'new-secret',
          toleranceSec: 300,
          nowSec: () => now,
        },
      ),
    ).rejects.toBeInstanceOf(WebhookTimestampExpiredException);
  });

  it('verifies Stripe, GitHub, Shopify, and custom HMAC webhook signatures', async () => {
    const now = 1_700_000_000;

    // Stripe
    const stripeSig = computeHmacSignature(
      Buffer.concat([Buffer.from(`${now}.`), rawBody]),
      'whsec_stripe',
      'sha256',
      'hex',
    );
    const stripeRes = await verifyWebhookRequest(
      {
        headers: { 'stripe-signature': `t=${now},v1=${stripeSig}` },
        rawBody,
      },
      { provider: 'stripe', secret: 'whsec_stripe', nowSec: () => now + 10 },
    );
    expect(stripeRes.provider).toBe('stripe');
    expect(stripeRes.timestamp).toBe(now);

    // GitHub
    const ghSig = `sha256=${computeHmacSignature(rawBody, 'gh_secret', 'sha256', 'hex')}`;
    const ghRes = await verifyWebhookRequest(
      {
        headers: {
          'x-hub-signature-256': ghSig,
          'x-github-delivery': 'gh-deliv-9',
        },
        rawBody,
      },
      { provider: 'github', secret: 'gh_secret' },
    );
    expect(ghRes.deliveryId).toBe('gh-deliv-9');

    // Shopify
    const shopSig = computeHmacSignature(rawBody, 'shop_secret', 'sha256', 'base64');
    const shopRes = await verifyWebhookRequest(
      {
        headers: { 'x-shopify-hmac-sha256': shopSig },
        rawBody,
      },
      { provider: 'shopify', secret: 'shop_secret' },
    );
    expect(shopRes.provider).toBe('shopify');

    // Generic HMAC with sha512 + prefix
    const hmacSig = `sig=${computeHmacSignature(rawBody, 'custom_sec', 'sha512', 'base64')}`;
    const hmacRes = await verifyWebhookRequest(
      {
        headers: { 'x-custom-sig': hmacSig },
        rawBody,
      },
      {
        provider: 'hmac',
        secret: 'custom_sec',
        signatureHeader: 'x-custom-sig',
        algorithm: 'sha512',
        encoding: 'base64',
        signaturePrefix: 'sig=',
      },
    );
    expect(hmacRes.signatureMatched).toBe(hmacSig);
  });

  it('throws specific typed errors for missing rawBody, missing signature, and invalid signature', async () => {
    await expect(
      verifyWebhookRequest({ headers: {}, body: { a: 1 } }, { secret: 's' }),
    ).rejects.toBeInstanceOf(WebhookRawBodyMissingException);

    await expect(
      verifyWebhookRequest({ headers: {}, rawBody }, { provider: 'github', secret: 's' }),
    ).rejects.toBeInstanceOf(WebhookSignatureMissingException);

    await expect(
      verifyWebhookRequest(
        { headers: { 'x-hub-signature-256': 'sha256=deadbeef' }, rawBody },
        { provider: 'github', secret: 's' },
      ),
    ).rejects.toBeInstanceOf(WebhookSignatureInvalidException);
  });

  it('enforces inbound deduplication with MemoryWebhookDedupeStore and RedisWebhookDedupeStore', async () => {
    let nowMs = 1000;
    const memStore = new MemoryWebhookDedupeStore({ now: () => nowMs });
    const nowSec = 1_700_000_000;
    const sig = signStandardWebhook({
      payload: rawBody,
      timestampSec: nowSec,
      deliveryId: 'evt-1',
      secrets: ['sec'],
    });
    const req = {
      headers: {
        'x-webhook-id': 'evt-1',
        'x-webhook-timestamp': String(nowSec),
        'x-webhook-signature': sig,
      },
      rawBody,
    };

    const first = await verifyWebhookRequest(req, {
      secret: 'sec',
      dedupeStore: memStore,
      dedupeTtlMs: 500,
      nowSec: () => nowSec,
    });
    expect(first.duplicate).toBe(false);

    await expect(
      verifyWebhookRequest(req, {
        secret: 'sec',
        dedupeStore: memStore,
        dedupeTtlMs: 500,
        nowSec: () => nowSec,
      }),
    ).rejects.toBeInstanceOf(WebhookDuplicateDeliveryException);

    // Ignore mode marks duplicate=true without throwing
    const ignored = await verifyWebhookRequest(req, {
      secret: 'sec',
      dedupeStore: memStore,
      onDuplicate: 'ignore',
      nowSec: () => nowSec,
    });
    expect(ignored.duplicate).toBe(true);

    // Expires after TTL
    nowMs += 600;
    expect(await memStore.has('evt-1')).toBe(false);

    // Redis dedupe store
    const keys = new Map<string, string>();
    const redisMock: RedisDedupeClient = {
      async get(k) {
        return keys.get(k) ?? null;
      },
      async set(k, v, ...args) {
        if (args.includes('NX') && keys.has(k)) return null;
        keys.set(k, v);
        return 'OK';
      },
      async del(...ks) {
        let n = 0;
        for (const k of ks) if (keys.delete(k)) n += 1;
        return n;
      },
    };
    const redisDedupe = new RedisWebhookDedupeStore(redisMock);
    expect(await redisDedupe.markSeen('d-1', 5000)).toBe(true);
    expect(await redisDedupe.markSeen('d-1', 5000)).toBe(false);
    expect(await redisDedupe.has('d-1')).toBe(true);
  });
});
