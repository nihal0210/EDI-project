import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './db/index.js';

export function getApiServiceName(): string {
  return `@watchtower/api@${WATCHTOWER_VERSION}`;
}
