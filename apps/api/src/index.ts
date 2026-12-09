import { WATCHTOWER_VERSION } from '@watchtower/shared';

export function getApiServiceName(): string {
  return `@watchtower/api@${WATCHTOWER_VERSION}`;
}
