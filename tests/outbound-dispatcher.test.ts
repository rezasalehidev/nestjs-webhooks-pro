import { describe, expect, it } from 'vitest';
import {
  createWebhookDispatcher,
  verifyWebhookRequest,
  WebhookCircuitOpenError,
  type WebhookTransportRequest,
} from '../src/index.js';

describe('Outbound WebhookDispatcher (signing, retry backoff, circuit breaker)', () => {
  it('signs outbound payloads with dual-secret rotation headers verifiable by verifyWebhookRequest', async () => {
    let captured: WebhookTransportRequest | undefined;
    const nowMs = 1_700_000_000_000;

    const dispatcher = createWebhookDispatcher(
      {
        secret: 'active-secret',
        previousSecrets: ['legacy-secret'],
        transport: async (req) => {
          captured = req;
          return { status: 202, bodyText: 'accepted' };
        },
      },
      { now: () => nowMs, sleep: async () => {} },
    );

    const result = await dispatcher.dispatch({
      url: 'https://example.com/webhooks/orders',
      event: 'order.created',
      payload: { orderId: 'ord_99', total: 150 },
      deliveryId: 'deliv-abc',
    });

    expect(result.delivered).toBe(true);
    expect(result.statusCode).toBe(202);
    expect(result.attempts).toHaveLength(1);
    expect(captured).toBeDefined();
    expect(captured?.headers['x-webhook-event']).toBe('order.created');
    expect(captured?.headers['x-webhook-id']).toBe('deliv-abc');

    // Verify receiver accepts either active or legacy secret
    const verified = await verifyWebhookRequest(
      {
        headers: captured!.headers,
        rawBody: Buffer.from(captured!.body, 'utf8'),
      },
      {
        provider: 'standard',
        secret: 'legacy-secret',
        nowSec: () => Math.floor(nowMs / 1000) + 5,
      },
    );
    expect(verified.deliveryId).toBe('deliv-abc');
  });

  it('retries transient 5xx/network errors with exponential backoff and stops early on non-retryable 400', async () => {
    const delays: number[] = [];
    let callCount = 0;

    const dispatcher = createWebhookDispatcher(
      {
        secret: 's',
        retry: { maxAttempts: 4, initialDelayMs: 100, backoffFactor: 2, jitter: 0 },
        transport: async () => {
          callCount += 1;
          if (callCount === 1) throw new Error('ECONNRESET');
          if (callCount === 2) return { status: 503 };
          return { status: 200 };
        },
      },
      {
        sleep: async (ms) => {
          delays.push(ms);
        },
      },
    );

    const ok = await dispatcher.dispatch({
      url: 'https://example.com/hook',
      event: 'ping',
      payload: { ok: true },
    });

    expect(ok.delivered).toBe(true);
    expect(ok.attempts).toHaveLength(3);
    expect(delays).toEqual([100, 200]);

    // 400 Bad Request is not retried
    let badCalls = 0;
    const noRetry = createWebhookDispatcher(
      {
        retry: { maxAttempts: 4 },
        transport: async () => {
          badCalls += 1;
          return { status: 400 };
        },
      },
      { sleep: async () => {} },
    );
    const badRes = await noRetry.dispatch({
      url: 'https://example.com/bad',
      event: 'ping',
      payload: {},
    });
    expect(badRes.delivered).toBe(false);
    expect(badCalls).toBe(1);
    expect(badRes.attempts).toHaveLength(1);
  });

  it('opens circuit breaker after threshold failures and recovers via half-open probe', async () => {
    let nowMs = 10_000;
    let shouldFail = true;
    let deadLetterCalls = 0;

    const dispatcher = createWebhookDispatcher(
      {
        retry: { maxAttempts: 1 },
        circuitBreaker: { failureThreshold: 2, openCooldownMs: 5000 },
        onDeadLetter: () => {
          deadLetterCalls += 1;
        },
        transport: async () => {
          if (shouldFail) return { status: 500 };
          return { status: 200 };
        },
      },
      { now: () => nowMs, sleep: async () => {} },
    );

    const url = 'https://hooks.partner.test/events';
    const r1 = await dispatcher.dispatch({ url, event: 'a', payload: {} });
    expect(r1.delivered).toBe(false);
    expect(r1.circuitState).toBe('closed');

    const r2 = await dispatcher.dispatch({ url, event: 'a', payload: {} });
    expect(r2.delivered).toBe(false);
    expect(r2.circuitState).toBe('open');
    expect(deadLetterCalls).toBe(2);

    // Immediately rejected while open
    await expect(
      dispatcher.dispatch({ url, event: 'a', payload: {} }),
    ).rejects.toBeInstanceOf(WebhookCircuitOpenError);

    // Cooldown elapses -> half-open probe succeeds -> closes circuit
    nowMs += 6000;
    expect(dispatcher.getCircuitState(url)).toBe('half-open');
    shouldFail = false;

    const r3 = await dispatcher.dispatch({ url, event: 'a', payload: {} });
    expect(r3.delivered).toBe(true);
    expect(r3.circuitState).toBe('closed');

    const stats = dispatcher.getStats();
    expect(stats.sent).toBe(3);
    expect(stats.succeeded).toBe(1);
    expect(stats.failed).toBe(2);
    expect(stats.circuitOpenRejects).toBe(1);
  });
});
