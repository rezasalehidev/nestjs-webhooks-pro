import { createHmac, timingSafeEqual } from 'node:crypto';
import type { WebhookAlgorithm, WebhookDigestEncoding } from '../types.js';

export function computeHmacSignature(
  payload: Buffer | string,
  secret: string,
  algorithm: WebhookAlgorithm = 'sha256',
  encoding: WebhookDigestEncoding = 'hex',
): string {
  return createHmac(algorithm, secret).update(payload).digest(encoding);
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Perform a dummy timingSafeEqual to keep work balanced without leaking length easily
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Signs a standard webhook payload using `${timestamp}.${deliveryId}.${rawBody}`
 * or `${timestamp}.${rawBody}` when deliveryId is omitted.
 */
export function buildSignedPayloadString(
  rawBody: Buffer | string,
  timestampSec: number,
  deliveryId?: string,
): Buffer {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  const prefix = deliveryId ? `${timestampSec}.${deliveryId}.` : `${timestampSec}.`;
  return Buffer.concat([Buffer.from(prefix, 'utf8'), bodyBuf]);
}

export function signStandardWebhook(options: {
  payload: Buffer | string;
  timestampSec: number;
  deliveryId?: string;
  secrets: string[];
  algorithm?: 'sha256' | 'sha512';
  encoding?: WebhookDigestEncoding;
}): string {
  const signedInput = buildSignedPayloadString(
    options.payload,
    options.timestampSec,
    options.deliveryId,
  );
  const alg = options.algorithm ?? 'sha256';
  const enc = options.encoding ?? 'hex';
  return options.secrets
    .filter((s) => s.length > 0)
    .map((secret) => `v1=${computeHmacSignature(signedInput, secret, alg, enc)}`)
    .join(',');
}

export function extractHeader(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  const lower = name.toLowerCase();
  const direct = headers[lower] ?? headers[name];
  if (typeof direct === 'string') {
    const t = direct.trim();
    return t.length > 0 ? t : undefined;
  }
  if (Array.isArray(direct) && direct.length > 0) {
    const t = direct[0]?.trim();
    return t && t.length > 0 ? t : undefined;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      if (typeof v === 'string' && v.trim().length > 0) return v.trim();
      if (Array.isArray(v) && v[0] && v[0].trim().length > 0) return v[0].trim();
    }
  }
  return undefined;
}
