import { HttpException, HttpStatus } from '@nestjs/common';

export class WebhookRawBodyMissingException extends HttpException {
  constructor() {
    super(
      {
        statusCode: HttpStatus.BAD_REQUEST,
        error: 'WebhookRawBodyMissing',
        message:
          'Raw request body is unavailable for webhook signature verification. Enable NestJS `rawBody: true` or attach `req.rawBody`.',
      },
      HttpStatus.BAD_REQUEST,
    );
  }
}

export class WebhookSignatureMissingException extends HttpException {
  constructor(headerName: string) {
    super(
      {
        statusCode: HttpStatus.UNAUTHORIZED,
        error: 'WebhookSignatureMissing',
        message: `Missing webhook signature header "${headerName}"`,
      },
      HttpStatus.UNAUTHORIZED,
    );
  }
}

export class WebhookSignatureInvalidException extends HttpException {
  constructor(reason = 'Invalid webhook signature') {
    super(
      {
        statusCode: HttpStatus.UNAUTHORIZED,
        error: 'WebhookSignatureInvalid',
        message: reason,
      },
      HttpStatus.UNAUTHORIZED,
    );
  }
}

export class WebhookTimestampExpiredException extends HttpException {
  constructor(deltaSec: number, toleranceSec: number) {
    super(
      {
        statusCode: HttpStatus.UNAUTHORIZED,
        error: 'WebhookTimestampExpired',
        message: `Webhook timestamp outside tolerance window (${deltaSec}s > ${toleranceSec}s)`,
      },
      HttpStatus.UNAUTHORIZED,
    );
  }
}

export class WebhookDuplicateDeliveryException extends HttpException {
  constructor(deliveryId: string) {
    super(
      {
        statusCode: HttpStatus.CONFLICT,
        error: 'WebhookDuplicateDelivery',
        message: `Webhook delivery "${deliveryId}" has already been processed`,
      },
      HttpStatus.CONFLICT,
    );
  }
}

export class WebhookCircuitOpenError extends Error {
  readonly url: string;
  readonly retryAfterMs: number;

  constructor(url: string, retryAfterMs: number) {
    super(`Webhook circuit breaker is open for "${url}" (retry after ${retryAfterMs}ms)`);
    this.name = 'WebhookCircuitOpenError';
    this.url = url;
    this.retryAfterMs = retryAfterMs;
  }
}
