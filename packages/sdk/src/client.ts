import { WATCHTOWER_VERSION, type EventType, type IngestEvent } from '@watchtower/shared';
import { createDefaultOfflineQueue } from './offlineQueue.js';
import { hashIdentifier, sanitizeMeta } from './sanitize.js';
import {
  generateUuid,
  getOrCreateDeviceId,
  getOrCreateSessionId,
  resolveBrowserStorage,
} from './storage.js';
import type {
  FirebaseAuthLike,
  FlushSummary,
  OfflineQueueStore,
  TrackContentAction,
  TrackEventOptions,
  WatchtowerSdkConfig,
} from './types.js';

const DEFAULT_BATCH_SIZE = 20;
const DEFAULT_FLUSH_INTERVAL_MS = 3000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_BASE_RETRY_DELAY_MS = 250;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000;

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function defaultIsVisible(): boolean {
  try {
    const doc = (globalThis as { document?: Document }).document;
    if (doc && typeof doc.visibilityState === 'string') {
      return doc.visibilityState !== 'hidden';
    }
  } catch {
    // Ignore DOM access errors
  }
  return true;
}

export class WatchtowerClient {
  private readonly apiUrl: string;
  private readonly apiKey: string;
  private readonly source: WatchtowerSdkConfig['source'];
  private readonly sdkVersion: string;
  private readonly batchSize: number;
  private readonly flushIntervalMs: number;
  private readonly maxRetries: number;
  private readonly baseRetryDelayMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly offlineQueue: OfflineQueueStore;
  private readonly fetchFn: typeof fetch;
  private readonly nowFn: () => number;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly isVisibleFn: () => boolean;
  private readonly debugIp: string | undefined;

  public readonly deviceId: string;
  public readonly sessionId: string;

  private externalUid: string | null = null;
  private readonly pendingBuffer: IngestEvent[] = [];
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private readonly heartbeatTimers = new Map<string, ReturnType<typeof setInterval>>();
  private authUnsubscribe: (() => void) | null = null;
  private onlineHandler: (() => void) | null = null;
  private isFlushing = false;
  private isShutDown = false;

  public constructor(config: WatchtowerSdkConfig) {
    this.apiUrl = config.apiUrl.replace(/\/$/, '');
    this.apiKey = config.apiKey;
    this.source = config.source ?? 'sdk';
    this.sdkVersion = config.sdkVersion ?? WATCHTOWER_VERSION;
    this.batchSize = config.batchSize ?? DEFAULT_BATCH_SIZE;
    this.flushIntervalMs = config.flushIntervalMs ?? DEFAULT_FLUSH_INTERVAL_MS;
    this.maxRetries = config.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.baseRetryDelayMs = config.baseRetryDelayMs ?? DEFAULT_BASE_RETRY_DELAY_MS;
    this.heartbeatIntervalMs = config.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS;
    this.offlineQueue = config.offlineQueue ?? createDefaultOfflineQueue();
    this.fetchFn = config.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.nowFn = config.nowFn ?? (() => Date.now());
    this.sleepFn = config.sleepFn ?? defaultSleep;
    this.isVisibleFn = config.isVisibleFn ?? defaultIsVisible;
    this.debugIp = config.debugIp;

    const localStore = config.localStorage ?? resolveBrowserStorage('local');
    const sessionStore = config.sessionStorage ?? resolveBrowserStorage('session');
    this.deviceId = getOrCreateDeviceId(localStore);
    this.sessionId = getOrCreateSessionId(sessionStore);

    this.startFlushTimer();
    this.attachOnlineListener();
    if (config.firebaseAuth) {
      this.attachFirebaseAuth(config.firebaseAuth);
    }
  }

  private startFlushTimer(): void {
    if (this.flushIntervalMs <= 0) return;
    this.flushTimer = setInterval(() => {
      void this.flush();
    }, this.flushIntervalMs);
    if (typeof (this.flushTimer as { unref?: () => void }).unref === 'function') {
      (this.flushTimer as { unref: () => void }).unref();
    }
  }

  private attachOnlineListener(): void {
    try {
      const win = (globalThis as { window?: Window }).window;
      if (win && typeof win.addEventListener === 'function') {
        this.onlineHandler = () => {
          void this.flush();
        };
        win.addEventListener('online', this.onlineHandler);
      }
    } catch {
      // Ignore in non-browser environments
    }
  }

  public identify(externalUid: string | null): void {
    this.externalUid = externalUid && externalUid.trim().length > 0 ? externalUid.trim() : null;
  }

  public getCurrentUser(): string | null {
    return this.externalUid;
  }

  public track(type: EventType, options: TrackEventOptions = {}): void {
    if (this.isShutDown) return;
    try {
      const uid = options.external_uid ?? this.externalUid ?? undefined;
      const sanitizedMeta = sanitizeMeta(options.meta);
      const event: IngestEvent = {
        event_id: generateUuid(),
        type,
        timestamp: new Date(this.nowFn()).toISOString(),
        ...(uid ? { external_uid: uid } : {}),
        session_id: this.sessionId,
        device_id: this.deviceId,
        ...(options.resource ? { resource: options.resource } : {}),
        ...(options.status ? { status: options.status } : {}),
        ...(options.error_code ? { error_code: options.error_code } : {}),
        ...(sanitizedMeta ? { meta: sanitizedMeta } : {}),
        source: this.source ?? 'sdk',
        sdk_version: this.sdkVersion,
      };

      this.pendingBuffer.push(event);
      if (this.pendingBuffer.length >= this.batchSize) {
        void this.flush();
      }
    } catch {
      // FR-CON-3: SDK never throws into the host app
    }
  }

  public heartbeat(resource: string, meta?: Record<string, unknown>): void {
    this.track('heartbeat', {
      resource,
      status: 'ok',
      meta,
    });
  }

  public registerDevice(meta?: Record<string, unknown>): void {
    this.track('device_registered', {
      status: 'ok',
      meta,
    });
  }

  public trackContent(
    resource: string,
    action: TrackContentAction,
    meta?: Record<string, unknown>,
  ): void {
    if (this.isShutDown) return;
    try {
      if (action === 'play') {
        this.track('content_play', { resource, status: 'ok', meta });
        this.stopHeartbeatTimer(resource);
        if (this.heartbeatIntervalMs > 0) {
          const timer = setInterval(() => {
            if (this.isVisibleFn()) {
              this.heartbeat(resource, meta);
            }
          }, this.heartbeatIntervalMs);
          if (typeof (timer as { unref?: () => void }).unref === 'function') {
            (timer as { unref: () => void }).unref();
          }
          this.heartbeatTimers.set(resource, timer);
        }
      } else {
        this.stopHeartbeatTimer(resource);
        this.track('content_stop', { resource, status: 'ok', meta });
      }
    } catch {
      // Never throw into host app
    }
  }

  private stopHeartbeatTimer(resource: string): void {
    const existing = this.heartbeatTimers.get(resource);
    if (existing) {
      clearInterval(existing);
      this.heartbeatTimers.delete(resource);
    }
  }

  public attachFirebaseAuth(auth: FirebaseAuthLike): () => void {
    if (this.authUnsubscribe) {
      this.authUnsubscribe();
      this.authUnsubscribe = null;
    }

    let previousUid: string | null = auth.currentUser?.uid ?? null;
    if (previousUid) {
      this.identify(previousUid);
    }

    const unsubscribe = auth.onAuthStateChanged((user) => {
      const nextUid = user?.uid ?? null;
      if (nextUid && nextUid !== previousUid) {
        previousUid = nextUid;
        this.identify(nextUid);
        this.track('login_success', { external_uid: nextUid, status: 'ok' });
      } else if (!nextUid && previousUid) {
        const loggedOutUid = previousUid;
        previousUid = null;
        this.track('logout', { external_uid: loggedOutUid, status: 'ok' });
        this.identify(null);
      }
    });

    this.authUnsubscribe = unsubscribe;
    return unsubscribe;
  }

  public async recordLoginFailure(
    errorCode: string,
    identifier?: string,
    externalUid?: string,
  ): Promise<void> {
    try {
      const meta: Record<string, unknown> = {};
      if (identifier && identifier.trim().length > 0) {
        meta['identifier_hash'] = await hashIdentifier(identifier);
      }
      this.track('login_failed', {
        ...(externalUid ? { external_uid: externalUid } : {}),
        status: 'failed',
        error_code: errorCode,
        meta: Object.keys(meta).length > 0 ? meta : undefined,
      });
    } catch {
      // Never throw into host app
    }
  }

  public async wrapFirebaseSignIn<T>(
    signInFn: (identifier: string, password: string) => Promise<T>,
    identifier: string,
    password: string,
    resolveExternalUid?: (identifier: string) => string | undefined,
  ): Promise<T> {
    try {
      return await signInFn(identifier, password);
    } catch (error: unknown) {
      const errCode =
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        typeof (error as { code?: unknown }).code === 'string'
          ? (error as { code: string }).code
          : 'auth/login-failed';
      await this.recordLoginFailure(errCode, identifier, resolveExternalUid?.(identifier));
      await this.flush();
      throw error;
    }
  }

  private async postBatchWithRetry(
    batch: readonly IngestEvent[],
  ): Promise<'sent' | 'retryable' | 'drop'> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      authorization: `Bearer ${this.apiKey}`,
    };
    if (this.debugIp) {
      headers['x-debug-ip'] = this.debugIp;
    }

    const body = JSON.stringify({ events: batch });

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      try {
        const response = await this.fetchFn(`${this.apiUrl}/v1/events`, {
          method: 'POST',
          headers,
          body,
        });

        if (response.ok) {
          return 'sent';
        }
        if (response.status >= 400 && response.status < 500 && response.status !== 429) {
          return 'drop';
        }
      } catch {
        // Network failure -> retry with backoff
      }

      if (attempt < this.maxRetries) {
        const delay = this.baseRetryDelayMs * 2 ** attempt;
        await this.sleepFn(delay);
      }
    }

    return 'retryable';
  }

  public async flush(): Promise<FlushSummary> {
    if (this.isFlushing) {
      return { sent: 0, queued: this.pendingBuffer.length, dropped: 0 };
    }
    this.isFlushing = true;

    let sent = 0;
    let dropped = 0;

    try {
      // Drain buffered events into offline store first so offline persistence is unified
      if (this.pendingBuffer.length > 0) {
        const snapshot = this.pendingBuffer.splice(0, this.pendingBuffer.length);
        try {
          await this.offlineQueue.enqueue(snapshot);
        } catch {
          // If offline queue fails, restore to pendingBuffer for direct send
          this.pendingBuffer.unshift(...snapshot);
        }
      }

      let allQueued: IngestEvent[] = [];
      try {
        allQueued = await this.offlineQueue.peekAll();
      } catch {
        allQueued = this.pendingBuffer.splice(0, this.pendingBuffer.length);
      }

      for (let offset = 0; offset < allQueued.length; offset += this.batchSize) {
        const batch = allQueued.slice(offset, offset + this.batchSize);
        const outcome = await this.postBatchWithRetry(batch);
        const ids = batch.map((e) => e.event_id);

        if (outcome === 'sent') {
          sent += batch.length;
          try {
            await this.offlineQueue.removeByIds(ids);
          } catch {
            // Ignore cleanup failure
          }
        } else if (outcome === 'drop') {
          dropped += batch.length;
          try {
            await this.offlineQueue.removeByIds(ids);
          } catch {
            // Ignore cleanup failure
          }
        } else {
          // Keep remaining items in offlineQueue until network recovers
          break;
        }
      }

      let remaining = 0;
      try {
        remaining = await this.offlineQueue.size();
      } catch {
        remaining = this.pendingBuffer.length;
      }

      return { sent, queued: remaining, dropped };
    } catch {
      return { sent, queued: this.pendingBuffer.length, dropped };
    } finally {
      this.isFlushing = false;
    }
  }

  public async shutdown(): Promise<void> {
    if (this.isShutDown) return;
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    for (const timer of this.heartbeatTimers.values()) {
      clearInterval(timer);
    }
    this.heartbeatTimers.clear();

    if (this.authUnsubscribe) {
      try {
        this.authUnsubscribe();
      } catch {
        // Ignore
      }
      this.authUnsubscribe = null;
    }

    if (this.onlineHandler) {
      try {
        const win = (globalThis as { window?: Window }).window;
        if (win && typeof win.removeEventListener === 'function') {
          win.removeEventListener('online', this.onlineHandler);
        }
      } catch {
        // Ignore
      }
      this.onlineHandler = null;
    }

    await this.flush();
    this.isShutDown = true;
  }
}

let activeClient: WatchtowerClient | null = null;

export function getSdkInfo(): string {
  return `@watchtower/sdk@${WATCHTOWER_VERSION}`;
}

export function init(config: WatchtowerSdkConfig): WatchtowerClient {
  if (activeClient) {
    void activeClient.shutdown();
  }
  activeClient = new WatchtowerClient(config);
  return activeClient;
}

export function identify(externalUid: string | null): void {
  activeClient?.identify(externalUid);
}

export function track(type: EventType, options?: TrackEventOptions): void {
  activeClient?.track(type, options);
}

export function heartbeat(resource: string, meta?: Record<string, unknown>): void {
  activeClient?.heartbeat(resource, meta);
}

export function trackContent(
  resource: string,
  action: TrackContentAction,
  meta?: Record<string, unknown>,
): void {
  activeClient?.trackContent(resource, action, meta);
}

export async function recordLoginFailure(errorCode: string, identifier?: string): Promise<void> {
  await activeClient?.recordLoginFailure(errorCode, identifier);
}

export async function flush(): Promise<FlushSummary> {
  if (!activeClient) return { sent: 0, queued: 0, dropped: 0 };
  return activeClient.flush();
}

export async function shutdown(): Promise<void> {
  if (!activeClient) return;
  const client = activeClient;
  activeClient = null;
  await client.shutdown();
}
