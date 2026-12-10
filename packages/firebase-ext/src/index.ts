import { WATCHTOWER_VERSION } from '@watchtower/shared';

export * from './types.js';
export * from './forwarder.js';
export {
  createExtensionHandlers,
  loadExtensionConfigFromEnv,
  type ContentGrantHttpRequest,
  type ContentGrantHttpResponse,
  type ExtensionHandlersDeps,
} from './functions.js';

export function getExtensionInfo(): string {
  return `@watchtower/firebase-ext@${WATCHTOWER_VERSION}`;
}
