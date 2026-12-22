import {
  buildSignedPayloadString,
  computeHmacSignature,
  extractHeader,
  timingSafeEqualString,
} from '../core/crypto.js';
import {
  WebhookDuplicateDeliveryException,
  WebhookRawBodyMissingException,
  WebhookSignatureInvalidException,
  WebhookSignatureMissingException,
  WebhookTimestampExpiredException,
} from '../errors.js';
import type {
  WebhookAlgorithm,
  WebhookDigestEncoding,
  WebhookProvider,
  WebhookRequestLike,
  WebhookVerifiedContext,
  WebhookVerifyOptions,
} from '../types.js';

const DEFAULT_TOLERANCE_SEC = 300;
const DEFAULT_DEDUPE_TTL_MS = 24 * 60 * 60 * 1000;

export function resolveWebhookRawBody(
  req: WebhookRequestLike,
  allowJsonFallback = false,
): Buffer {
  if (Buffer.isBuffer(req.rawBody)) {
    return req.rawBody;
  }
  if (req.rawBody instanceof Uint8Array) {
    return Buffer.from(req.rawBody);
  }
  if (typeof req.rawBody === 'string') {
    return Buffer.from(req.rawBody, 'utf8');
  }
  if (Buffer.isBuffer(req.body)) {
    return req.body;
  }
  if (typeof req.body === 'string') {
    return Buffer.from(req.body, 'utf8');
  }
  if (allowJsonFallback && req.body !== undefined) {
    return Buffer.from(JSON.stringify(req.body), 'utf8');
  }
  throw new WebhookRawBodyMissingException();
}

export async function resolveWebhookSecrets(
  req: WebhookRequestLike,
  resolver?: WebhookVerifyOptions['secret'],
): Promise<string[]> {
  if (!resolver) {
    throw new WebhookSignatureInvalidException('Webhook verification secret is not configured');
  }
  const raw = typeof resolver === 'function' ? await resolver(req) : resolver;
  const list = (Array.isArray(raw) ? raw : [raw]).filter(
    (s): s is string => typeof s === 'string' && s.length > 0,
  );
  if (list.length === 0) {
    throw new WebhookSignatureInvalidException('Webhook verification secret is empty');
  }
  return list;
}

export async function verifyWebhookRequest(
  req: WebhookRequestLike,
  options: WebhookVerifyOptions,
): Promise<WebhookVerifiedContext> {
  const provider: WebhookProvider = options.provider ?? 'standard';
  const rawBody = resolveWebhookRawBody(req, options.allowJsonFallback ?? false);
  const secrets = await resolveWebhookSecrets(req, options.secret);
  const toleranceSec = options.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
  const nowSec = (options.nowSec ?? (() => Math.floor(Date.now() / 1000)))();

  let verified: {
    deliveryId?: string;
    timestamp?: number;
    signatureMatched: string;
  };

  switch (provider) {
    case 'stripe':
      verified = verifyStripe(req, rawBody, secrets, toleranceSec, nowSec, options);
      break;
    case 'github':
      verified = verifyGitHub(req, rawBody, secrets, options);
      break;
    case 'shopify':
      verified = verifyShopify(req, rawBody, secrets, options);
      break;
    case 'hmac':
      verified = verifyGenericHmac(req, rawBody, secrets, toleranceSec, nowSec, options);
      break;
    case 'standard':
    default:
      verified = verifyStandard(req, rawBody, secrets, toleranceSec, nowSec, options);
      break;
  }

  let duplicate = false;
  if (options.dedupeStore && verified.deliveryId) {
    const dedupeTtlMs = options.dedupeTtlMs ?? DEFAULT_DEDUPE_TTL_MS;
    const isFresh = await options.dedupeStore.markSeen(verified.deliveryId, dedupeTtlMs);
    if (!isFresh) {
      duplicate = true;
      if ((options.onDuplicate ?? 'reject') === 'reject') {
        throw new WebhookDuplicateDeliveryException(verified.deliveryId);
      }
    }
  }

  return {
    provider,
    deliveryId: verified.deliveryId,
    timestamp: verified.timestamp,
    rawBody,
    signatureMatched: verified.signatureMatched,
    duplicate,
  };
}

function assertTimestampWithinTolerance(
  timestampSec: number,
  nowSec: number,
  toleranceSec: number,
): void {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) {
    throw new WebhookSignatureInvalidException('Invalid webhook timestamp');
  }
  if (toleranceSec > 0) {
    const delta = Math.abs(nowSec - timestampSec);
    if (delta > toleranceSec) {
      throw new WebhookTimestampExpiredException(delta, toleranceSec);
    }
  }
}

function verifyStandard(
  req: WebhookRequestLike,
  rawBody: Buffer,
  secrets: string[],
  toleranceSec: number,
  nowSec: number,
  options: WebhookVerifyOptions,
): { deliveryId?: string; timestamp?: number; signatureMatched: string } {
  const sigHeader = options.signatureHeader ?? 'x-webhook-signature';
  const tsHeader = options.timestampHeader ?? 'x-webhook-timestamp';
  const idHeader = options.deliveryIdHeader ?? 'x-webhook-id';

  const sigValue = extractHeader(req.headers, sigHeader);
  if (!sigValue) {
    throw new WebhookSignatureMissingException(sigHeader);
  }
  const tsRaw = extractHeader(req.headers, tsHeader);
  if (!tsRaw) {
    throw new WebhookSignatureMissingException(tsHeader);
  }
  const timestamp = Number(tsRaw);
  assertTimestampWithinTolerance(timestamp, nowSec, toleranceSec);

  const deliveryId = extractHeader(req.headers, idHeader);
  const signedInput = buildSignedPayloadString(rawBody, timestamp, deliveryId);
  const algorithm: WebhookAlgorithm = options.algorithm ?? 'sha256';
  const encoding: WebhookDigestEncoding = options.encoding ?? 'hex';

  // Accept comma- or space-separated signatures like "v1=abc,v1=def"
  const candidates = sigValue
    .split(/[,\s]+/)
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => (part.startsWith('v1=') ? part.slice(3) : part));

  for (const secret of secrets) {
    const expected = computeHmacSignature(signedInput, secret, algorithm, encoding);
    for (const candidate of candidates) {
      if (timingSafeEqualString(candidate, expected)) {
        return { deliveryId, timestamp, signatureMatched: candidate };
      }
    }
  }

  throw new WebhookSignatureInvalidException('Standard webhook signature mismatch');
}

function verifyStripe(
  req: WebhookRequestLike,
  rawBody: Buffer,
  secrets: string[],
  toleranceSec: number,
  nowSec: number,
  options: WebhookVerifyOptions,
): { deliveryId?: string; timestamp?: number; signatureMatched: string } {
  const sigHeader = options.signatureHeader ?? 'stripe-signature';
  const sigValue = extractHeader(req.headers, sigHeader);
  if (!sigValue) {
    throw new WebhookSignatureMissingException(sigHeader);
  }

  let timestamp: number | undefined;
  const v1Signatures: string[] = [];
  for (const part of sigValue.split(',')) {
    const [k, v] = part.split('=').map((s) => s.trim());
    if (k === 't' && v) timestamp = Number(v);
    if (k === 'v1' && v) v1Signatures.push(v);
  }

  if (timestamp === undefined || v1Signatures.length === 0) {
    throw new WebhookSignatureInvalidException('Malformed Stripe-Signature header');
  }
  assertTimestampWithinTolerance(timestamp, nowSec, toleranceSec);

  const signedPayload = Buffer.concat([Buffer.from(`${timestamp}.`, 'utf8'), rawBody]);
  for (const secret of secrets) {
    const expected = computeHmacSignature(signedPayload, secret, 'sha256', 'hex');
    for (const candidate of v1Signatures) {
      if (timingSafeEqualString(candidate, expected)) {
        const deliveryId = extractHeader(
          req.headers,
          options.deliveryIdHeader ?? 'x-webhook-id',
        );
        return { deliveryId, timestamp, signatureMatched: candidate };
      }
    }
  }

  throw new WebhookSignatureInvalidException('Stripe webhook signature mismatch');
}

function verifyGitHub(
  req: WebhookRequestLike,
  rawBody: Buffer,
  secrets: string[],
  options: WebhookVerifyOptions,
): { deliveryId?: string; timestamp?: number; signatureMatched: string } {
  const sigHeader = options.signatureHeader ?? 'x-hub-signature-256';
  const sigValue = extractHeader(req.headers, sigHeader);
  if (!sigValue) {
    throw new WebhookSignatureMissingException(sigHeader);
  }

  const candidate = sigValue.startsWith('sha256=') ? sigValue.slice(7) : sigValue;
  for (const secret of secrets) {
    const expected = computeHmacSignature(rawBody, secret, 'sha256', 'hex');
    if (timingSafeEqualString(candidate, expected)) {
      const deliveryId = extractHeader(
        req.headers,
        options.deliveryIdHeader ?? 'x-github-delivery',
      );
      return { deliveryId, signatureMatched: sigValue };
    }
  }

  throw new WebhookSignatureInvalidException('GitHub webhook signature mismatch');
}

function verifyShopify(
  req: WebhookRequestLike,
  rawBody: Buffer,
  secrets: string[],
  options: WebhookVerifyOptions,
): { deliveryId?: string; timestamp?: number; signatureMatched: string } {
  const sigHeader = options.signatureHeader ?? 'x-shopify-hmac-sha256';
  const sigValue = extractHeader(req.headers, sigHeader);
  if (!sigValue) {
    throw new WebhookSignatureMissingException(sigHeader);
  }

  for (const secret of secrets) {
    const expected = computeHmacSignature(rawBody, secret, 'sha256', 'base64');
    if (timingSafeEqualString(sigValue, expected)) {
      const deliveryId = extractHeader(
        req.headers,
        options.deliveryIdHeader ?? 'x-shopify-webhook-id',
      );
      return { deliveryId, signatureMatched: sigValue };
    }
  }

  throw new WebhookSignatureInvalidException('Shopify webhook signature mismatch');
}

function verifyGenericHmac(
  req: WebhookRequestLike,
  rawBody: Buffer,
  secrets: string[],
  toleranceSec: number,
  nowSec: number,
  options: WebhookVerifyOptions,
): { deliveryId?: string; timestamp?: number; signatureMatched: string } {
  const sigHeader = options.signatureHeader ?? 'x-signature';
  const sigValue = extractHeader(req.headers, sigHeader);
  if (!sigValue) {
    throw new WebhookSignatureMissingException(sigHeader);
  }

  let timestamp: number | undefined;
  if (options.timestampHeader) {
    const tsRaw = extractHeader(req.headers, options.timestampHeader);
    if (!tsRaw) {
      throw new WebhookSignatureMissingException(options.timestampHeader);
    }
    timestamp = Number(tsRaw);
    assertTimestampWithinTolerance(timestamp, nowSec, toleranceSec);
  }

  const algorithm: WebhookAlgorithm = options.algorithm ?? 'sha256';
  const encoding: WebhookDigestEncoding = options.encoding ?? 'hex';
  const prefix = options.signaturePrefix ?? '';
  const candidate =
    prefix && sigValue.startsWith(prefix) ? sigValue.slice(prefix.length) : sigValue;

  if (prefix && !sigValue.startsWith(prefix)) {
    throw new WebhookSignatureInvalidException(`Expected signature prefix "${prefix}"`);
  }

  for (const secret of secrets) {
    const expected = computeHmacSignature(rawBody, secret, algorithm, encoding);
    if (timingSafeEqualString(candidate, expected)) {
      const deliveryId = options.deliveryIdHeader
        ? extractHeader(req.headers, options.deliveryIdHeader)
        : undefined;
      return { deliveryId, timestamp, signatureMatched: sigValue };
    }
  }

  throw new WebhookSignatureInvalidException('HMAC webhook signature mismatch');
}
