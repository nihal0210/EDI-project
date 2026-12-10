import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './db/index.js';
export * from './crypto/secrets.js';
export * from './auth/password.js';
export * from './auth/session.js';
export * from './admin/routes.js';
export * from './admin/seed.js';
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
export * from './detection/accountSharing.js';
export * from './detection/scraping.js';
export * from './detection/baselines.js';
export * from './detection/graphAnalytics.js';
export * from './detection/risk.js';
export * from './detection/engine.js';
export * from './response/suggestedAction.js';
export * from './response/webhooks.js';
export * from './response/websocket.js';
export * from './response/writeback.js';
export * from './response/coordinator.js';
export * from './privacy/retention.js';
export * from './reports/service.js';
export * from './reports/pdf.js';
export * from './ml/client.js';
export * from './app.js';

export function getApiServiceName(): string {
  return `@watchtower/api@${WATCHTOWER_VERSION}`;
}
