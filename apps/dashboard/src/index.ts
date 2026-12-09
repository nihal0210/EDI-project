import { WATCHTOWER_VERSION } from '@watchtower/shared';

export function getDashboardName(): string {
  return `@watchtower/dashboard@${WATCHTOWER_VERSION}`;
}
