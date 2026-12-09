import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Pool } from 'pg';

export interface QueryResultRow {
  [column: string]: unknown;
}

export interface MigrationDbClient {
  query(sql: string, params?: readonly unknown[]): Promise<{ rows: QueryResultRow[] }>;
}

export interface MigrationPair {
  version: number;
  name: string;
  upSql: string;
  downSql: string;
}

const MIGRATION_UP_PATTERN = /^(\d+)_(.+)\.up\.sql$/;

/**
 * Discovers numbered `.up.sql` and `.down.sql` migration pairs sorted by version ascending.
 */
export function discoverMigrations(migrationsDir: string): MigrationPair[] {
  const entries = fs.readdirSync(migrationsDir, { withFileTypes: true });
  const pairs: MigrationPair[] = [];

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const match = MIGRATION_UP_PATTERN.exec(entry.name);
    if (!match) continue;

    const versionStr = match[1];
    const name = match[2];
    if (!versionStr || !name) continue;

    const version = Number.parseInt(versionStr, 10);
    const downFilename = `${versionStr}_${name}.down.sql`;
    const upPath = path.join(migrationsDir, entry.name);
    const downPath = path.join(migrationsDir, downFilename);

    if (!fs.existsSync(downPath)) {
      throw new Error(`Missing down migration for ${entry.name}: expected ${downFilename}`);
    }

    pairs.push({
      version,
      name,
      upSql: fs.readFileSync(upPath, 'utf8'),
      downSql: fs.readFileSync(downPath, 'utf8'),
    });
  }

  return pairs.sort((a, b) => a.version - b.version);
}

async function ensureMigrationsTable(db: MigrationDbClient): Promise<void> {
  await db.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

/**
 * Applies all pending migrations in ascending version order.
 */
export async function migrateUp(db: MigrationDbClient, migrationsDir: string): Promise<number[]> {
  await ensureMigrationsTable(db);
  const existing = await db.query('SELECT version FROM schema_migrations ORDER BY version ASC');
  const appliedSet = new Set(existing.rows.map((r) => Number(r['version'])));
  const migrations = discoverMigrations(migrationsDir);
  const appliedNow: number[] = [];

  for (const migration of migrations) {
    if (appliedSet.has(migration.version)) continue;
    await db.query('BEGIN');
    try {
      await db.query(migration.upSql);
      await db.query('INSERT INTO schema_migrations (version, name) VALUES ($1, $2)', [
        migration.version,
        migration.name,
      ]);
      await db.query('COMMIT');
      appliedNow.push(migration.version);
    } catch (error) {
      await db.query('ROLLBACK');
      throw error;
    }
  }

  return appliedNow;
}

/**
 * Reverts the most recent `steps` applied migrations in descending version order.
 */
export async function migrateDown(
  db: MigrationDbClient,
  migrationsDir: string,
  steps = 1,
): Promise<number[]> {
  await ensureMigrationsTable(db);
  const existing = await db.query('SELECT version FROM schema_migrations ORDER BY version DESC');
  const appliedDesc = existing.rows.map((r) => Number(r['version'])).slice(0, steps);
  const migrationsByVersion = new Map(discoverMigrations(migrationsDir).map((m) => [m.version, m]));
  const reverted: number[] = [];

  for (const version of appliedDesc) {
    const migration = migrationsByVersion.get(version);
    if (!migration) {
      throw new Error(`Cannot revert migration ${String(version)}: SQL files not found`);
    }
    await db.query('BEGIN');
    try {
      await db.query(migration.downSql);
      await db.query('DELETE FROM schema_migrations WHERE version = $1', [version]);
      await db.query('COMMIT');
      reverted.push(version);
    } catch (error) {
      await db.query('ROLLBACK');
      throw error;
    }
  }

  return reverted;
}

function getDefaultMigrationsDir(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, '../migrations');
}

function loadRootEnv(): void {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }
}

async function runCli(): Promise<void> {
  loadRootEnv();
  const direction = process.argv[2];
  const stepsArg = process.argv[3];
  const databaseUrl = process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL environment variable is required');
  }

  const pool = new Pool({ connectionString: databaseUrl });
  const migrationsDir = getDefaultMigrationsDir();

  try {
    if (direction === 'up') {
      const applied = await migrateUp(pool, migrationsDir);
      console.log(
        applied.length > 0
          ? `Applied migrations: ${applied.join(', ')}`
          : 'No pending migrations to apply',
      );
    } else if (direction === 'down') {
      const steps = stepsArg ? Number.parseInt(stepsArg, 10) : 1;
      const reverted = await migrateDown(pool, migrationsDir, steps);
      console.log(
        reverted.length > 0
          ? `Reverted migrations: ${reverted.join(', ')}`
          : 'No applied migrations to revert',
      );
    } else {
      throw new Error('Usage: migrate.ts <up|down> [steps]');
    }
  } finally {
    await pool.end();
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  runCli().catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  });
}
