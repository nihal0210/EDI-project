import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Pool } from 'pg';
import { migrateDown, migrateUp } from './migrate.js';

async function main(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }

  const databaseUrl = process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is not set');
  }

  const migrationsDir = path.resolve(currentDir, '../migrations');
  const pool = new Pool({ connectionString: databaseUrl });
  const client = await pool.connect();

  try {
    await client.query('DROP SCHEMA IF EXISTS sandbox_mig_check CASCADE');
    await client.query('CREATE SCHEMA sandbox_mig_check');
    await client.query('SET search_path TO sandbox_mig_check');

    const applied = await migrateUp(client, migrationsDir);
    const afterUp = await client.query<{ tbl: string | null }>(
      "SELECT to_regclass('sandbox_mig_check.events') AS tbl",
    );
    const reverted = await migrateDown(client, migrationsDir, applied.length);
    const afterDown = await client.query<{ tbl: string | null }>(
      "SELECT to_regclass('sandbox_mig_check.events') AS tbl",
    );

    console.log(
      JSON.stringify(
        {
          applied,
          eventsTableAfterUp: afterUp.rows[0]?.tbl ?? null,
          reverted,
          eventsTableAfterDown: afterDown.rows[0]?.tbl ?? null,
        },
        null,
        2,
      ),
    );
  } finally {
    await client.query('SET search_path TO public');
    await client.query('DROP SCHEMA IF EXISTS sandbox_mig_check CASCADE');
    client.release();
    await pool.end();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
