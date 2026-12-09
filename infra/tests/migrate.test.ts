import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  discoverMigrations,
  migrateDown,
  migrateUp,
  type MigrationDbClient,
  type QueryResultRow,
} from '../src/migrate.js';

class InMemoryMigrationDb implements MigrationDbClient {
  public readonly executedSql: string[] = [];
  public readonly appliedVersions = new Map<number, string>();

  query(sql: string, params?: readonly unknown[]): Promise<{ rows: QueryResultRow[] }> {
    const normalized = sql.trim();
    this.executedSql.push(normalized);

    if (normalized.startsWith('SELECT version FROM schema_migrations ORDER BY version ASC')) {
      const rows = [...this.appliedVersions.keys()]
        .sort((a, b) => a - b)
        .map((version) => ({ version }));
      return Promise.resolve({ rows });
    }

    if (normalized.startsWith('SELECT version FROM schema_migrations ORDER BY version DESC')) {
      const rows = [...this.appliedVersions.keys()]
        .sort((a, b) => b - a)
        .map((version) => ({ version }));
      return Promise.resolve({ rows });
    }

    if (normalized.startsWith('INSERT INTO schema_migrations')) {
      const version = Number(params?.[0]);
      const rawName = params?.[1];
      const name = typeof rawName === 'string' ? rawName : '';
      this.appliedVersions.set(version, name);
      return Promise.resolve({ rows: [] });
    }

    if (normalized.startsWith('DELETE FROM schema_migrations')) {
      const version = Number(params?.[0]);
      this.appliedVersions.delete(version);
      return Promise.resolve({ rows: [] });
    }

    return Promise.resolve({ rows: [] });
  }
}

describe('@watchtower/infra migration runner', () => {
  it('discovers migration 001 and runs up and down cleanly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wt-mig-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, '001_initial.up.sql'),
        'CREATE TABLE test_tbl (id INT PRIMARY KEY);',
      );
      fs.writeFileSync(path.join(tmpDir, '001_initial.down.sql'), 'DROP TABLE test_tbl;');

      const discovered = discoverMigrations(tmpDir);
      expect(discovered).toHaveLength(1);
      expect(discovered[0]?.version).toBe(1);

      const db = new InMemoryMigrationDb();
      const upVersions = await migrateUp(db, tmpDir);
      expect(upVersions).toEqual([1]);
      expect(db.appliedVersions.has(1)).toBe(true);

      const secondUp = await migrateUp(db, tmpDir);
      expect(secondUp).toEqual([]);

      const downVersions = await migrateDown(db, tmpDir, 1);
      expect(downVersions).toEqual([1]);
      expect(db.appliedVersions.has(1)).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
