import type { WebhookDedupeStore } from '../types.js';

export interface MemoryWebhookDedupeStoreOptions {
  /** Maximum number of delivery IDs tracked in memory (default: 20_000) */
  maxEntries?: number;
  now?: () => number;
}

export class MemoryWebhookDedupeStore implements WebhookDedupeStore {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly now: () => number;

  constructor(options: MemoryWebhookDedupeStoreOptions = {}) {
    this.maxEntries = options.maxEntries ?? 20_000;
    this.now = options.now ?? (() => Date.now());
  }

  async markSeen(deliveryId: string, ttlMs: number): Promise<boolean> {
    const currentMs = this.now();
    const existingExpiry = this.entries.get(deliveryId);
    if (existingExpiry !== undefined) {
      if (existingExpiry > currentMs) {
        return false;
      }
      this.entries.delete(deliveryId);
    }

    if (this.entries.size >= this.maxEntries) {
      this.prune(currentMs);
      while (this.entries.size >= this.maxEntries) {
        const oldest = this.entries.keys().next().value;
        if (oldest === undefined) break;
        this.entries.delete(oldest);
      }
    }

    this.entries.set(deliveryId, currentMs + Math.max(1, ttlMs));
    return true;
  }

  async has(deliveryId: string): Promise<boolean> {
    const currentMs = this.now();
    const exp = this.entries.get(deliveryId);
    if (exp === undefined) return false;
    if (exp <= currentMs) {
      this.entries.delete(deliveryId);
      return false;
    }
    return true;
  }

  async delete(deliveryId: string): Promise<void> {
    this.entries.delete(deliveryId);
  }

  prune(currentMs = this.now()): number {
    let removed = 0;
    for (const [k, exp] of this.entries.entries()) {
      if (exp <= currentMs) {
        this.entries.delete(k);
        removed += 1;
      }
    }
    return removed;
  }

  size(): number {
    this.prune();
    return this.entries.size;
  }

  clear(): void {
    this.entries.clear();
  }
}
