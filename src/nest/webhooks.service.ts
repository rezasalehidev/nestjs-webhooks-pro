import { Inject, Injectable, Optional, type OnModuleDestroy } from '@nestjs/common';
import { verifyWebhookRequest } from '../inbound/verify.js';
import { WebhookDispatcher } from '../outbound/dispatcher.js';
import { MemoryWebhookDedupeStore } from '../stores/memory-dedupe-store.js';
import type {
  CircuitState,
  WebhookDedupeStore,
  WebhookDispatchInput,
  WebhookDispatchResult,
  WebhookOutboundStats,
  WebhookRequestLike,
  WebhooksModuleOptions,
  WebhookVerifiedContext,
  WebhookVerifyOptions,
} from '../types.js';
import { WEBHOOK_DEDUPE_STORE, WEBHOOKS_OPTIONS } from './constants.js';

@Injectable()
export class WebhooksService implements OnModuleDestroy {
  readonly inboundConfig: WebhookVerifyOptions;
  readonly dedupeStore: WebhookDedupeStore;
  readonly dispatcher: WebhookDispatcher;

  constructor(
    @Optional() @Inject(WEBHOOKS_OPTIONS) options: WebhooksModuleOptions = {},
    @Optional() @Inject(WEBHOOK_DEDUPE_STORE) injectedDedupeStore?: WebhookDedupeStore,
  ) {
    this.dedupeStore =
      options.inbound?.dedupeStore ?? injectedDedupeStore ?? new MemoryWebhookDedupeStore();
    this.inboundConfig = {
      ...(options.inbound ?? {}),
      dedupeStore: this.dedupeStore,
    };
    this.dispatcher = new WebhookDispatcher(options.outbound ?? {});
  }

  verifyInbound(
    req: WebhookRequestLike,
    overrides?: WebhookVerifyOptions,
  ): Promise<WebhookVerifiedContext> {
    return verifyWebhookRequest(req, {
      ...this.inboundConfig,
      ...(overrides ?? {}),
      dedupeStore: overrides?.dedupeStore ?? this.inboundConfig.dedupeStore,
    });
  }

  dispatch(input: WebhookDispatchInput): Promise<WebhookDispatchResult> {
    return this.dispatcher.dispatch(input);
  }

  getCircuitState(url: string): CircuitState {
    return this.dispatcher.getCircuitState(url);
  }

  resetCircuit(url: string): void {
    this.dispatcher.resetCircuit(url);
  }

  getOutboundStats(): WebhookOutboundStats {
    return this.dispatcher.getStats();
  }

  resetOutboundStats(): void {
    this.dispatcher.resetStats();
  }

  async onModuleDestroy(): Promise<void> {
    await this.dedupeStore.close?.();
  }
}
