import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './scenarios.js';
export * from './runner.js';

export function getSimulatorName(): string {
  return `@watchtower/simulator@${WATCHTOWER_VERSION}`;
}
