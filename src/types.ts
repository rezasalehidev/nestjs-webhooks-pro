import type { ModuleMetadata, Type } from '@nestjs/common';

export type WebhookProvider = 'standard' | 'stripe' | 'github' | 'shopify' | 'hmac';
export type WebhookAlgorithm = 'sha256' | 'sha512' | 'sha1';
export type WebhookDigestEncoding = 'hex' | 'base64';
export type WebhookDuplicateStrategy = 'reject' | 'ignore';

export interface WebhookRequestLike {
  method?: string;
  url?: string;
  originalUrl?: string;
  headers: Record<string, string | string[] | undefined>;
  rawBody?: Buffer | Uint8Array | string;
  body?: unknown;
}

export interface WebhookVerifiedContext {
  provider: WebhookProvider;
  deliveryId?: string;
  timestamp?: number;
  rawBody: Buffer;
  signatureMatched: string;
  duplicate?: boolean;
}

export interface WebhookDedupeStore {
  /**
   * Atomically marks a deliveryId as seen for `ttlMs`.
   * Returns `true` if newly recorded, `false` if already seen (duplicate).
   */
  markSeen(deliveryId: string, ttlMs: number): Promise<boolean>;
  has(deliveryId: string): Promise<boolean>;
  delete?(deliveryId: string): Promise<void>;
  close?(): Promise<void> | void;
}

export type WebhookSecretResolver =
  | string
  | string[]
  | ((req: WebhookRequestLike) => string | string[] | Promise<string | string[]>);

export interface WebhookVerifyOptions {
  /** Provider preset or generic 'hmac' (default: 'standard') */
  provider?: WebhookProvider;
  /** Signing secret or array of active secrets for zero-downtime rotation */
  secret?: WebhookSecretResolver;
  /** Replay protection tolerance in seconds (default: 300; set 0 to disable) */
  toleranceSec?: number;
  /** Custom signature header name for 'hmac' or override */
  signatureHeader?: string;
  /** Custom timestamp header name */
  timestampHeader?: string;
  /** Custom delivery ID header name */
  deliveryIdHeader?: string;
  /** Hash algorithm for 'hmac' provider (default: 'sha256') */
  algorithm?: WebhookAlgorithm;
  /** Digest encoding for 'hmac' provider (default: 'hex') */
  encoding?: WebhookDigestEncoding;
  /** Optional expected prefix on signature header (e.g., 'sha256=') */
  signaturePrefix?: string;
  /** Allow fallback to JSON.stringify(req.body) if req.rawBody is missing (default: false) */
  allowJsonFallback?: boolean;
  /** Optional delivery deduplication store */
  dedupeStore?: WebhookDedupeStore;
  /** Deduplication TTL in ms (default: 24h) */
  dedupeTtlMs?: number;
  /** Behavior when duplicate deliveryId is seen (default: 'reject' -> 409) */
  onDuplicate?: WebhookDuplicateStrategy;
  /** Clock provider (seconds) for testing */
  nowSec?: () => number;
}

export interface OutboundRetryOptions {
  /** Maximum delivery attempts including initial attempt (default: 4) */
  maxAttempts?: number;
  /** Initial backoff delay in ms (default: 250) */
  initialDelayMs?: number;
  /** Maximum backoff delay in ms (default: 10_000) */
  maxDelayMs?: number;
  /** Exponential multiplier (default: 2) */
  backoffFactor?: number;
  /** Add random +/- jitter ratio 0..1 (default: 0.2) */
  jitter?: number;
}

export interface OutboundCircuitBreakerOptions {
  /** Consecutive delivery failures before opening circuit for an endpoint (default: 5) */
  failureThreshold?: number;
  /** How long circuit stays open before half-open probe in ms (default: 60_000) */
  openCooldownMs?: number;
}

export type CircuitState = 'closed' | 'open' | 'half-open';

export interface WebhookTransportRequest {
  url: string;
  method: 'POST';
  headers: Record<string, string>;
  body: string;
  signal: AbortSignal;
}

export interface WebhookTransportResponse {
  status: number;
  headers?: Record<string, string>;
  bodyText?: string;
}

export type WebhookTransport = (req: WebhookTransportRequest) => Promise<WebhookTransportResponse>;

export interface WebhookDispatchInput {
  url: string;
  event: string;
  payload: unknown;
  /** Optional signing secret (falls back to module outbound.secret) */
  secret?: string;
  /** Optional previous secret(s) during rotation (dual-signed in header) */
  previousSecrets?: string[];
  /** Custom delivery ID (defaults to random UUID) */
  deliveryId?: string;
  /** Additional custom headers */
  headers?: Record<string, string>;
  /** Per-request timeout override in ms */
  timeoutMs?: number;
  /** Per-request retry override */
  retry?: OutboundRetryOptions;
}

export interface DeliveryAttempt {
  attempt: number;
  statusCode?: number;
  durationMs: number;
  error?: string;
  timestamp: number;
}

export interface WebhookDispatchResult {
  deliveryId: string;
  url: string;
  event: string;
  delivered: boolean;
  statusCode?: number;
  attempts: DeliveryAttempt[];
  circuitState: CircuitState;
}

export interface WebhookOutboundConfig {
  secret?: string;
  previousSecrets?: string[];
  algorithm?: 'sha256' | 'sha512';
  encoding?: WebhookDigestEncoding;
  signatureHeader?: string;
  timestampHeader?: string;
  deliveryIdHeader?: string;
  eventHeader?: string;
  userAgent?: string;
  timeoutMs?: number;
  retry?: OutboundRetryOptions;
  circuitBreaker?: OutboundCircuitBreakerOptions;
  transport?: WebhookTransport;
  onSuccess?: (result: WebhookDispatchResult) => void;
  onAttemptFailed?: (info: { deliveryId: string; url: string; event: string; attempt: DeliveryAttempt }) => void;
  onDeadLetter?: (result: WebhookDispatchResult) => void;
}

export interface WebhooksModuleOptions {
  isGlobal?: boolean;
  inbound?: WebhookVerifyOptions;
  outbound?: WebhookOutboundConfig;
}

export interface WebhooksOptionsFactory {
  createWebhooksOptions(): Promise<WebhooksModuleOptions> | WebhooksModuleOptions;
}

export interface WebhooksModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  isGlobal?: boolean;
  useExisting?: Type<WebhooksOptionsFactory>;
  useClass?: Type<WebhooksOptionsFactory>;
  useFactory?: (...args: unknown[]) => Promise<WebhooksModuleOptions> | WebhooksModuleOptions;
  inject?: unknown[];
}

export interface WebhookOutboundStats {
  sent: number;
  succeeded: number;
  failed: number;
  retries: number;
  circuitOpenRejects: number;
}
