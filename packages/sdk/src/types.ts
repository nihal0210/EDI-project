import type { EventSource, EventStatus, EventType, IngestEvent } from '@watchtower/shared';

export interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface OfflineQueueStore {
  enqueue(events: readonly IngestEvent[]): Promise<void>;
  peekAll(): Promise<IngestEvent[]>;
  removeByIds(eventIds: readonly string[]): Promise<void>;
  size(): Promise<number>;
  clear(): Promise<void>;
}

export interface FirebaseUserLike {
  uid: string;
}

export interface FirebaseAuthLike {
  currentUser: FirebaseUserLike | null;
  onAuthStateChanged(callback: (user: FirebaseUserLike | null) => void): () => void;
}

export interface WatchtowerSdkConfig {
  apiUrl: string;
  apiKey: string;
  source?: EventSource;
  sdkVersion?: string;
  batchSize?: number;
  flushIntervalMs?: number;
  maxRetries?: number;
  baseRetryDelayMs?: number;
  heartbeatIntervalMs?: number;
  localStorage?: KeyValueStorage;
  sessionStorage?: KeyValueStorage;
  offlineQueue?: OfflineQueueStore;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  sleepFn?: (ms: number) => Promise<void>;
  isVisibleFn?: () => boolean;
  firebaseAuth?: FirebaseAuthLike;
  debugIp?: string;
}

export interface TrackEventOptions {
  external_uid?: string;
  resource?: string;
  status?: EventStatus;
  error_code?: string;
  meta?: Record<string, unknown>;
}

export type TrackContentAction = 'play' | 'stop';

export interface FlushSummary {
  sent: number;
  queued: number;
  dropped: number;
}

export type TrackableEventType = EventType;
