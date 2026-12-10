import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './firebase.js';
export * from './authController.js';
export * from './seed.js';

export function getDemoVictimName(): string {
  return `@watchtower/demo-victim@${WATCHTOWER_VERSION}`;
}
