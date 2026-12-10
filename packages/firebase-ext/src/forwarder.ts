import crypto from 'node:crypto';
import { createIngestEventSchema, WATCHTOWER_VERSION, type IngestEvent } from '@watchtower/shared';
import type {
  ContentGrantInput,
  ExtensionConfig,
  ExtensionForwarderDeps,
  FirebaseAuthUserLike,
  WatchtowerForwardResult,
} from './types.js';

export const DEFAULT_SENSITIVE_GRANT_PREFIXES: readonly string[] = [
  'config/',
  'secret/',
  'finance/',
  'audit/',
  'customer/',
];

/**
 * Generates a deterministic RFC-4122-shaped UUID from a seed string so Cloud Function
 * retries produce the exact same event_id for idempotent Watchtower ingestion.
 */
export function deterministicUuid(seed: string): string {
  const hash = crypto.createHash('sha256').update(seed).digest();
  const bytes = Uint8Array.from(hash.subarray(0, 16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function parseTimestampOrNow(raw: string | undefined, now: Date): Date {
  if (!raw) return now;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return now;
  return parsed;
}

export function isSensitiveGrantResource(
  resource: string,
  prefixes: readonly string[] = DEFAULT_SENSITIVE_GRANT_PREFIXES,
): boolean {
  const normalized = resource.trim().toLowerCase();
  return prefixes.some((prefix) => normalized.startsWith(prefix.toLowerCase()));
}

export function buildUserCreatedEvent(
  user: FirebaseAuthUserLike,
  now: Date = new Date(),
  sdkVersion = `ext-${WATCHTOWER_VERSION}`,
): IngestEvent {
  const creationTime = user.metadata?.creationTime;
  const eventTs = parseTimestampOrNow(creationTime, now);
  const providerIds = (user.providerData ?? [])
    .map((p) => p.providerId)
    .filter((id): id is string => typeof id === 'string' && id.length > 0);

  const candidate: IngestEvent = {
    event_id: deterministicUuid(
      `auth.user.create:${user.uid}:${creationTime ?? eventTs.toISOString()}`,
    ),
    type: 'signup',
    timestamp: eventTs.toISOString(),
    external_uid: user.uid,
    status: 'ok',
    source: 'extension',
    sdk_version: sdkVersion,
    meta: {
      trigger: 'auth.user.create',
      provider_ids: providerIds,
      email_verified: Boolean(user.emailVerified),
    },
  };

  return createIngestEventSchema(() => now).parse(candidate);
}

export function buildUserDeletedEvent(
  user: FirebaseAuthUserLike,
  now: Date = new Date(),
  sdkVersion = `ext-${WATCHTOWER_VERSION}`,
): IngestEvent {
  const candidate: IngestEvent = {
    event_id: deterministicUuid(`auth.user.delete:${user.uid}:${now.toISOString().slice(0, 19)}`),
    type: 'logout',
    timestamp: now.toISOString(),
    external_uid: user.uid,
    status: 'ok',
    source: 'extension',
    sdk_version: sdkVersion,
    meta: {
      trigger: 'auth.user.delete',
      account_deleted: true,
    },
  };

  return createIngestEventSchema(() => now).parse(candidate);
}

export function buildContentGrantEvent(
  input: ContentGrantInput,
  now: Date = new Date(),
  sensitivePrefixes: readonly string[] = DEFAULT_SENSITIVE_GRANT_PREFIXES,
  sdkVersion = `ext-${WATCHTOWER_VERSION}`,
): IngestEvent {
  const grantId = input.grantId ?? crypto.randomUUID();
  const sensitive = isSensitiveGrantResource(input.resource, sensitivePrefixes);

  const candidate: IngestEvent = {
    event_id: deterministicUuid(`https.content_grant:${input.uid}:${grantId}`),
    type: input.eventType ?? 'resource_access',
    timestamp: now.toISOString(),
    external_uid: input.uid,
    resource: input.resource,
    status: input.status ?? 'ok',
    source: 'extension',
    sdk_version: sdkVersion,
    meta: {
      ...(input.meta ?? {}),
      trigger: 'https.content_grant',
      grant_id: grantId,
      sensitive,
      ...(typeof input.expiresInSeconds === 'number'
        ? { expires_in_seconds: input.expiresInSeconds }
        : {}),
    },
  };

  return createIngestEventSchema(() => now).parse(candidate);
}

export class WatchtowerExtensionForwarder {
  private readonly config: ExtensionConfig;
  private readonly fetchFn: typeof fetch;
  private readonly nowFn: () => Date;

  public constructor(deps: ExtensionForwarderDeps) {
    if (!deps.config.watchtowerUrl.trim()) {
      throw new Error('WATCHTOWER_URL is required for Watchtower extension');
    }
    if (!deps.config.watchtowerSk.startsWith('sk_')) {
      throw new Error('WATCHTOWER_SK must be a valid sk_ server key');
    }
    this.config = deps.config;
    this.fetchFn = deps.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.nowFn = deps.nowFn ?? (() => new Date());
  }

  public async sendEvent(event: IngestEvent): Promise<WatchtowerForwardResult> {
    const baseUrl = this.config.watchtowerUrl.replace(/\/+$/, '');
    const res = await this.fetchFn(`${baseUrl}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${this.config.watchtowerSk}`,
      },
      body: JSON.stringify({ events: [event] }),
    });

    if (!res.ok) {
      const bodyText = await res.text();
      throw new Error(`Watchtower ingestion failed (${String(res.status)}): ${bodyText}`);
    }

    const parsed = (await res.json()) as {
      accepted: number;
      duplicates: number;
      rejected: Array<{ index: number; reason: string }>;
    };

    return {
      accepted: parsed.accepted,
      duplicates: parsed.duplicates,
      rejected: parsed.rejected,
      event,
    };
  }

  public async forwardUserCreated(user: FirebaseAuthUserLike): Promise<WatchtowerForwardResult> {
    const event = buildUserCreatedEvent(user, this.nowFn(), this.config.sdkVersion);
    return this.sendEvent(event);
  }

  public async forwardUserDeleted(user: FirebaseAuthUserLike): Promise<WatchtowerForwardResult> {
    const event = buildUserDeletedEvent(user, this.nowFn(), this.config.sdkVersion);
    return this.sendEvent(event);
  }

  public async forwardContentGrant(input: ContentGrantInput): Promise<WatchtowerForwardResult> {
    const event = buildContentGrantEvent(
      input,
      this.nowFn(),
      this.config.sensitivePrefixes ?? DEFAULT_SENSITIVE_GRANT_PREFIXES,
      this.config.sdkVersion,
    );
    return this.sendEvent(event);
  }
}
