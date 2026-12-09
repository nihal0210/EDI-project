import { WATCHTOWER_VERSION } from '@watchtower/shared';

export function getSdkInfo(): string {
  return `@watchtower/sdk@${WATCHTOWER_VERSION}`;
}
