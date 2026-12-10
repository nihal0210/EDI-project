import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './types.js';
export * from './template.js';
export * from './validator.js';
export * from './providers.js';

export function getSummariesPackageName(): string {
  return `@watchtower/summaries@${WATCHTOWER_VERSION}`;
}
