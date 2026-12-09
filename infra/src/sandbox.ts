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

  try {
    const applied = await migrateUp(pool, migrationsDir);
    const afterUp = await pool.query<{ tbl: string | null }>(
      "SELECT to_regclass('public.watchtower_foundation_check') AS tbl",
    );
    const reverted = await migrateDown(pool, migrationsDir, 1);
    const afterDown = await pool.query<{ tbl: string | null }>(
      "SELECT to_regclass('public.watchtower_foundation_check') AS tbl",
    );

    console.log(
      JSON.stringify(
        {
          applied,
          tableAfterUp: afterUp.rows[0]?.tbl ?? null,
          reverted,
          tableAfterDown: afterDown.rows[0]?.tbl ?? null,
        },
        null,
        2,
      ),
    );
  } finally {
    await pool.end();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
