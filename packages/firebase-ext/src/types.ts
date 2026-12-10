import type { EventStatus, IngestEvent } from '@watchtower/shared';

export interface ExtensionConfig {
  watchtowerUrl: string;
  watchtowerSk: string;
  sensitivePrefixes?: readonly string[];
  sdkVersion?: string;
}

export interface FirebaseAuthUserLike {
  uid: string;
  emailVerified?: boolean;
  disabled?: boolean;
  metadata?: {
    creationTime?: string;
    lastSignInTime?: string;
  };
  providerData?: ReadonlyArray<{
    providerId?: string;
  }>;
}

export interface ContentGrantInput {
  uid: string;
  resource: string;
  eventType?: 'resource_access' | 'content_play';
  grantId?: string;
  status?: EventStatus;
  expiresInSeconds?: number;
  meta?: Record<string, unknown>;
}

export interface WatchtowerIngestRejected {
  index: number;
  reason: string;
}

export interface WatchtowerForwardResult {
  accepted: number;
  duplicates: number;
  rejected: WatchtowerIngestRejected[];
  event: IngestEvent;
}

export interface ExtensionForwarderDeps {
  config: ExtensionConfig;
  fetchFn?: typeof fetch;
  nowFn?: () => Date;
}

export type FirebaseTokenVerifier = (idToken: string) => Promise<{ uid: string }>;
