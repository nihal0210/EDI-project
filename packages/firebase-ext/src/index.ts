import { WATCHTOWER_VERSION } from '@watchtower/shared';

export function getExtensionInfo(): string {
  return `@watchtower/firebase-ext@${WATCHTOWER_VERSION}`;
}
