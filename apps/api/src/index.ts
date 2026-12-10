import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './db/index.js';
export * from './crypto/secrets.js';
export * from './enrichment/geo.js';
export * from './enrichment/ua.js';
export * from './health.js';
export * from './ingestion/rateLimit.js';
export * from './ingestion/service.js';
export * from './pipeline/processor.js';
export * from './pipeline/queue.js';
export * from './graph/service.js';
export * from './detection/types.js';
export * from './detection/rules.js';
export * from './detection/risk.js';
export * from './detection/engine.js';
export * from './app.js';

export function getApiServiceName(): string {
  return `@watchtower/api@${WATCHTOWER_VERSION}`;
}
