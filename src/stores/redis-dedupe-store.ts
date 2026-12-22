import type { WebhookDedupeStore } from '../types.js';

export interface RedisDedupeClient {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ...args: unknown[]): Promise<unknown>;
  del(...keys: string[]): Promise<number | unknown>;
}

export interface RedisWebhookDedupeStoreOptions {
  keyPrefix?: string;
}

export class RedisWebhookDedupeStore implements WebhookDedupeStore {
  private readonly keyPrefix: string;

  constructor(
    private readonly client: RedisDedupeClient,
    options: RedisWebhookDedupeStoreOptions = {},
  ) {
    this.keyPrefix = options.keyPrefix ?? 'nestjs:webhook:dedupe:';
  }

  async markSeen(deliveryId: string, ttlMs: number): Promise<boolean> {
    const key = `${this.keyPrefix}${deliveryId}`;
    const px = Math.max(1, Math.floor(ttlMs));
    let res: unknown;
    try {
      res = await this.client.set(key, '1', 'PX', px, 'NX');
    } catch {
      res = await this.client.set(key, '1', { PX: px, NX: true });
    }
    return res === 'OK' || res === true;
  }

  async has(deliveryId: string): Promise<boolean> {
    const val = await this.client.get(`${this.keyPrefix}${deliveryId}`);
    return val !== null;
  }

  async delete(deliveryId: string): Promise<void> {
    await this.client.del(`${this.keyPrefix}${deliveryId}`);
  }
}
