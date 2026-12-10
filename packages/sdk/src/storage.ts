import type { KeyValueStorage } from './types.js';

const DEVICE_ID_STORAGE_KEY = 'watchtower_device_id';
const SESSION_ID_STORAGE_KEY = 'watchtower_session_id';

export class InMemoryKeyValueStorage implements KeyValueStorage {
  private readonly store = new Map<string, string>();

  public getItem(key: string): string | null {
    return this.store.get(key) ?? null;
  }

  public setItem(key: string, value: string): void {
    this.store.set(key, value);
  }

  public removeItem(key: string): void {
    this.store.delete(key);
  }
}

export function generateUuid(): string {
  if (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.randomUUID === 'function'
  ) {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.getRandomValues === 'function'
  ) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function resolveBrowserStorage(kind: 'local' | 'session'): KeyValueStorage {
  try {
    const candidate =
      kind === 'local'
        ? (globalThis as { localStorage?: Storage }).localStorage
        : (globalThis as { sessionStorage?: Storage }).sessionStorage;
    if (candidate && typeof candidate.getItem === 'function') {
      const probeKey = '__wt_probe__';
      candidate.setItem(probeKey, '1');
      candidate.removeItem(probeKey);
      return candidate;
    }
  } catch {
    // Ignore storage access errors in restricted environments
  }
  return new InMemoryKeyValueStorage();
}

export function getOrCreateDeviceId(storage: KeyValueStorage): string {
  try {
    const existing = storage.getItem(DEVICE_ID_STORAGE_KEY);
    if (existing && existing.length > 0) {
      return existing;
    }
    const created = generateUuid();
    storage.setItem(DEVICE_ID_STORAGE_KEY, created);
    return created;
  } catch {
    return generateUuid();
  }
}

export function getOrCreateSessionId(storage: KeyValueStorage): string {
  try {
    const existing = storage.getItem(SESSION_ID_STORAGE_KEY);
    if (existing && existing.length > 0) {
      return existing;
    }
    const created = generateUuid();
    storage.setItem(SESSION_ID_STORAGE_KEY, created);
    return created;
  } catch {
    return generateUuid();
  }
}
