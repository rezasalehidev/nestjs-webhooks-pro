import { Module, type DynamicModule, type Provider } from '@nestjs/common';
import type {
  WebhooksModuleAsyncOptions,
  WebhooksModuleOptions,
  WebhooksOptionsFactory,
} from '../types.js';
import { WEBHOOKS_OPTIONS } from './constants.js';
import { WebhookGuard } from './webhook.guard.js';
import { WebhooksService } from './webhooks.service.js';

@Module({})
export class WebhooksModule {
  static forRoot(options: WebhooksModuleOptions = {}): DynamicModule {
    return {
      module: WebhooksModule,
      global: options.isGlobal ?? false,
      providers: [
        {
          provide: WEBHOOKS_OPTIONS,
          useValue: options,
        },
        WebhooksService,
        WebhookGuard,
      ],
      exports: [WEBHOOKS_OPTIONS, WebhooksService, WebhookGuard],
    };
  }

  static forRootAsync(options: WebhooksModuleAsyncOptions): DynamicModule {
    const asyncProviders = createAsyncOptionsProviders(options);
    return {
      module: WebhooksModule,
      global: options.isGlobal ?? false,
      imports: options.imports ?? [],
      providers: [...asyncProviders, WebhooksService, WebhookGuard],
      exports: [WEBHOOKS_OPTIONS, WebhooksService, WebhookGuard],
    };
  }
}

function createAsyncOptionsProviders(options: WebhooksModuleAsyncOptions): Provider[] {
  if (options.useFactory) {
    return [
      {
        provide: WEBHOOKS_OPTIONS,
        useFactory: options.useFactory,
        inject: (options.inject ?? []) as never[],
      },
    ];
  }

  if (options.useExisting) {
    return [
      {
        provide: WEBHOOKS_OPTIONS,
        useFactory: async (factory: WebhooksOptionsFactory) =>
          factory.createWebhooksOptions(),
        inject: [options.useExisting],
      },
    ];
  }

  if (options.useClass) {
    return [
      {
        provide: options.useClass,
        useClass: options.useClass,
      },
      {
        provide: WEBHOOKS_OPTIONS,
        useFactory: async (factory: WebhooksOptionsFactory) =>
          factory.createWebhooksOptions(),
        inject: [options.useClass],
      },
    ];
  }

  return [
    {
      provide: WEBHOOKS_OPTIONS,
      useValue: {},
    },
  ];
}
