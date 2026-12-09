import { WATCHTOWER_VERSION } from '@watchtower/shared';

export function getSimulatorName(): string {
  return `@watchtower/simulator@${WATCHTOWER_VERSION}`;
}
