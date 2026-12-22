import { randomUUID } from 'node:crypto';
import { signStandardWebhook } from '../core/crypto.js';
import { WebhookCircuitOpenError } from '../errors.js';
import type {
  CircuitState,
  DeliveryAttempt,
  WebhookDispatchInput,
  WebhookDispatchResult,
  WebhookOutboundConfig,
  WebhookOutboundStats,
  WebhookTransport,
  WebhookTransportRequest,
  WebhookTransportResponse,
} from '../types.js';

interface EndpointCircuitEntry {
  state: CircuitState;
  consecutiveFailures: number;
  openedAt?: number;
  halfOpenProbing: boolean;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_ATTEMPTS = 4;
const DEFAULT_INITIAL_DELAY_MS = 250;
const DEFAULT_MAX_DELAY_MS = 10_000;
const DEFAULT_BACKOFF_FACTOR = 2;
const DEFAULT_JITTER = 0.2;
const DEFAULT_FAILURE_THRESHOLD = 5;
const DEFAULT_OPEN_COOLDOWN_MS = 60_000;

export async function defaultFetchTransport(
  req: WebhookTransportRequest,
): Promise<WebhookTransportResponse> {
  const res = await fetch(req.url, {
    method: req.method,
    headers: req.headers,
    body: req.body,
    signal: req.signal,
  });

  const headers: Record<string, string> = {};
  res.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });

  const bodyText = await res.text().catch(() => '');
  return {
    status: res.status,
    headers,
    bodyText,
  };
}

export class WebhookDispatcher {
  private readonly circuits = new Map<string, EndpointCircuitEntry>();
  private readonly stats: WebhookOutboundStats = {
    sent: 0,
    succeeded: 0,
    failed: 0,
    retries: 0,
    circuitOpenRejects: 0,
  };
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(
    private readonly config: WebhookOutboundConfig = {},
    helpers?: { now?: () => number; sleep?: (ms: number) => Promise<void> },
  ) {
    this.now = helpers?.now ?? (() => Date.now());
    this.sleep = helpers?.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  async dispatch(input: WebhookDispatchInput): Promise<WebhookDispatchResult> {
    const endpointKey = normalizeEndpointKey(input.url);
    const failureThreshold =
      this.config.circuitBreaker?.failureThreshold ?? DEFAULT_FAILURE_THRESHOLD;
    const openCooldownMs =
      this.config.circuitBreaker?.openCooldownMs ?? DEFAULT_OPEN_COOLDOWN_MS;

    const circuit = this.getOrCreateCircuit(endpointKey);
    const nowMs = this.now();

    if (circuit.state === 'open') {
      const elapsed = nowMs - (circuit.openedAt ?? nowMs);
      if (elapsed < openCooldownMs) {
        this.stats.circuitOpenRejects += 1;
        throw new WebhookCircuitOpenError(input.url, Math.max(1, openCooldownMs - elapsed));
      }
      if (circuit.halfOpenProbing) {
        this.stats.circuitOpenRejects += 1;
        throw new WebhookCircuitOpenError(input.url, 100);
      }
      circuit.state = 'half-open';
      circuit.halfOpenProbing = true;
    }

    const deliveryId = input.deliveryId ?? randomUUID();
    const timestampSec = Math.floor(nowMs / 1000);
    const bodyString =
      typeof input.payload === 'string' ? input.payload : JSON.stringify(input.payload);

    const activeSecret = input.secret ?? this.config.secret;
    const previousSecrets = input.previousSecrets ?? this.config.previousSecrets ?? [];
    const secrets = [activeSecret, ...previousSecrets].filter(
      (s): s is string => typeof s === 'string' && s.length > 0,
    );

    const sigHeaderName = this.config.signatureHeader ?? 'x-webhook-signature';
    const tsHeaderName = this.config.timestampHeader ?? 'x-webhook-timestamp';
    const idHeaderName = this.config.deliveryIdHeader ?? 'x-webhook-id';
    const eventHeaderName = this.config.eventHeader ?? 'x-webhook-event';

    const headers: Record<string, string> = {
      'content-type': 'application/json',
      'user-agent': this.config.userAgent ?? 'nestjs-webhooks-pro/0.1.0',
      [idHeaderName]: deliveryId,
      [tsHeaderName]: String(timestampSec),
      [eventHeaderName]: input.event,
      ...(input.headers ?? {}),
    };

    if (secrets.length > 0) {
      headers[sigHeaderName] = signStandardWebhook({
        payload: bodyString,
        timestampSec,
        deliveryId,
        secrets,
        algorithm: this.config.algorithm ?? 'sha256',
        encoding: this.config.encoding ?? 'hex',
      });
    }

    const retryCfg = {
      maxAttempts: input.retry?.maxAttempts ?? this.config.retry?.maxAttempts ?? DEFAULT_MAX_ATTEMPTS,
      initialDelayMs:
        input.retry?.initialDelayMs ?? this.config.retry?.initialDelayMs ?? DEFAULT_INITIAL_DELAY_MS,
      maxDelayMs: input.retry?.maxDelayMs ?? this.config.retry?.maxDelayMs ?? DEFAULT_MAX_DELAY_MS,
      backoffFactor:
        input.retry?.backoffFactor ?? this.config.retry?.backoffFactor ?? DEFAULT_BACKOFF_FACTOR,
      jitter: input.retry?.jitter ?? this.config.retry?.jitter ?? DEFAULT_JITTER,
    };

    const maxAttempts = Math.max(1, retryCfg.maxAttempts);
    const timeoutMs = input.timeoutMs ?? this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const transport: WebhookTransport = this.config.transport ?? defaultFetchTransport;

    this.stats.sent += 1;
    const attempts: DeliveryAttempt[] = [];
    let lastStatus: number | undefined;
    let delivered = false;

    try {
      for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        if (attempt > 1) {
          this.stats.retries += 1;
          const delayMs = computeBackoffDelay(attempt - 1, retryCfg);
          await this.sleep(delayMs);
        }

        const startedAt = this.now();
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(new Error('Webhook request timeout')), timeoutMs);

        let attemptRecord: DeliveryAttempt;
        let retryable = false;

        try {
          const response = await transport({
            url: input.url,
            method: 'POST',
            headers,
            body: bodyString,
            signal: controller.signal,
          });
          lastStatus = response.status;
          const durationMs = Math.max(0, this.now() - startedAt);

          if (response.status >= 200 && response.status < 300) {
            attemptRecord = {
              attempt,
              statusCode: response.status,
              durationMs,
              timestamp: startedAt,
            };
            attempts.push(attemptRecord);
            delivered = true;
            break;
          }

          retryable = isRetryableStatus(response.status);
          attemptRecord = {
            attempt,
            statusCode: response.status,
            durationMs,
            error: `HTTP ${response.status}`,
            timestamp: startedAt,
          };
        } catch (err) {
          const durationMs = Math.max(0, this.now() - startedAt);
          retryable = true;
          attemptRecord = {
            attempt,
            durationMs,
            error: err instanceof Error ? err.message : String(err),
            timestamp: startedAt,
          };
        } finally {
          clearTimeout(timer);
        }

        attempts.push(attemptRecord);
        this.config.onAttemptFailed?.({
          deliveryId,
          url: input.url,
          event: input.event,
          attempt: attemptRecord,
        });

        if (!retryable) {
          break;
        }
      }
    } finally {
      if (circuit.state === 'half-open') {
        circuit.halfOpenProbing = false;
      }
    }

    if (delivered) {
      circuit.state = 'closed';
      circuit.consecutiveFailures = 0;
      circuit.openedAt = undefined;
      this.stats.succeeded += 1;

      const result: WebhookDispatchResult = {
        deliveryId,
        url: input.url,
        event: input.event,
        delivered: true,
        statusCode: lastStatus,
        attempts,
        circuitState: circuit.state,
      };
      this.config.onSuccess?.(result);
      return result;
    }

    circuit.consecutiveFailures += 1;
    if (circuit.state === 'half-open' || circuit.consecutiveFailures >= failureThreshold) {
      circuit.state = 'open';
      circuit.openedAt = this.now();
    }
    this.stats.failed += 1;

    const result: WebhookDispatchResult = {
      deliveryId,
      url: input.url,
      event: input.event,
      delivered: false,
      statusCode: lastStatus,
      attempts,
      circuitState: circuit.state,
    };
    this.config.onDeadLetter?.(result);
    return result;
  }

  getCircuitState(url: string): CircuitState {
    const key = normalizeEndpointKey(url);
    const entry = this.circuits.get(key);
    if (!entry) return 'closed';
    if (entry.state === 'open') {
      const openCooldownMs =
        this.config.circuitBreaker?.openCooldownMs ?? DEFAULT_OPEN_COOLDOWN_MS;
      if (this.now() - (entry.openedAt ?? 0) >= openCooldownMs) {
        return 'half-open';
      }
    }
    return entry.state;
  }

  resetCircuit(url: string): void {
    this.circuits.delete(normalizeEndpointKey(url));
  }

  getStats(): WebhookOutboundStats {
    return { ...this.stats };
  }

  resetStats(): void {
    this.stats.sent = 0;
    this.stats.succeeded = 0;
    this.stats.failed = 0;
    this.stats.retries = 0;
    this.stats.circuitOpenRejects = 0;
  }

  private getOrCreateCircuit(key: string): EndpointCircuitEntry {
    let entry = this.circuits.get(key);
    if (!entry) {
      entry = {
        state: 'closed',
        consecutiveFailures: 0,
        halfOpenProbing: false,
      };
      this.circuits.set(key, entry);
    }
    return entry;
  }
}

export function createWebhookDispatcher(
  config: WebhookOutboundConfig = {},
  helpers?: { now?: () => number; sleep?: (ms: number) => Promise<void> },
): WebhookDispatcher {
  return new WebhookDispatcher(config, helpers);
}

function normalizeEndpointKey(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return rawUrl;
  }
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || (status >= 500 && status <= 599);
}

function computeBackoffDelay(
  retryNumber: number,
  cfg: Required<Omit<NonNullable<WebhookOutboundConfig['retry']>, never>>,
): number {
  const base = Math.min(
    cfg.maxDelayMs,
    cfg.initialDelayMs * Math.pow(cfg.backoffFactor, Math.max(0, retryNumber - 1)),
  );
  if (cfg.jitter <= 0) return Math.round(base);
  const spread = base * Math.min(1, cfg.jitter);
  const offset = (Math.random() * 2 - 1) * spread;
  return Math.max(0, Math.round(base + offset));
}
