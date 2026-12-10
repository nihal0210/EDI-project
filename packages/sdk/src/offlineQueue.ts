import type { IngestEvent } from '@watchtower/shared';
import type { OfflineQueueStore } from './types.js';

const DB_NAME = 'watchtower_sdk_offline';
const DB_VERSION = 1;
const STORE_NAME = 'events';

export class InMemoryQueueStore implements OfflineQueueStore {
  private readonly items = new Map<string, IngestEvent>();

  public enqueue(events: readonly IngestEvent[]): Promise<void> {
    for (const ev of events) {
      this.items.set(ev.event_id, ev);
    }
    return Promise.resolve();
  }

  public peekAll(): Promise<IngestEvent[]> {
    return Promise.resolve([...this.items.values()]);
  }

  public removeByIds(eventIds: readonly string[]): Promise<void> {
    for (const id of eventIds) {
      this.items.delete(id);
    }
    return Promise.resolve();
  }

  public size(): Promise<number> {
    return Promise.resolve(this.items.size);
  }

  public clear(): Promise<void> {
    this.items.clear();
    return Promise.resolve();
  }
}

export class IndexedDbQueueStore implements OfflineQueueStore {
  private readonly idb: IDBFactory;

  public constructor(idbFactory?: IDBFactory) {
    const resolved = idbFactory ?? (globalThis as { indexedDB?: IDBFactory }).indexedDB;
    if (!resolved) {
      throw new Error('IndexedDB is not available in this environment');
    }
    this.idb = resolved;
  }

  private openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = this.idb.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME, { keyPath: 'event_id' });
        }
      };
      request.onsuccess = () => {
        resolve(request.result);
      };
      request.onerror = () => {
        reject(request.error ?? new Error('Failed to open IndexedDB'));
      };
    });
  }

  public async enqueue(events: readonly IngestEvent[]): Promise<void> {
    if (events.length === 0) return;
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        for (const ev of events) {
          store.put(ev);
        }
        tx.oncomplete = () => {
          resolve();
        };
        tx.onerror = () => {
          reject(tx.error ?? new Error('IndexedDB enqueue failed'));
        };
      });
    } finally {
      db.close();
    }
  }

  public async peekAll(): Promise<IngestEvent[]> {
    const db = await this.openDb();
    try {
      return await new Promise<IngestEvent[]>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const store = tx.objectStore(STORE_NAME);
        const req = store.getAll();
        req.onsuccess = () => {
          const rows = Array.isArray(req.result) ? (req.result as IngestEvent[]) : [];
          resolve(rows);
        };
        req.onerror = () => {
          reject(req.error ?? new Error('IndexedDB peekAll failed'));
        };
      });
    } finally {
      db.close();
    }
  }

  public async removeByIds(eventIds: readonly string[]): Promise<void> {
    if (eventIds.length === 0) return;
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        for (const id of eventIds) {
          store.delete(id);
        }
        tx.oncomplete = () => {
          resolve();
        };
        tx.onerror = () => {
          reject(tx.error ?? new Error('IndexedDB removeByIds failed'));
        };
      });
    } finally {
      db.close();
    }
  }

  public async size(): Promise<number> {
    const all = await this.peekAll();
    return all.length;
  }

  public async clear(): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        store.clear();
        tx.oncomplete = () => {
          resolve();
        };
        tx.onerror = () => {
          reject(tx.error ?? new Error('IndexedDB clear failed'));
        };
      });
    } finally {
      db.close();
    }
  }
}

export function createDefaultOfflineQueue(): OfflineQueueStore {
  if (typeof (globalThis as { indexedDB?: IDBFactory }).indexedDB !== 'undefined') {
    try {
      return new IndexedDbQueueStore();
    } catch {
      return new InMemoryQueueStore();
    }
  }
  return new InMemoryQueueStore();
}
