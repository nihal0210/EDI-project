import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Pool } from 'pg';
import { DEFAULT_PROJECT_SETTINGS, EVENT_TYPES } from '@watchtower/shared';
import { createPgRepositories } from './db/index.js';

async function main(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../../.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }

  const databaseUrl = process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required to run @watchtower/api sandbox');
  }

  const pool = new Pool({ connectionString: databaseUrl });
  const repos = createPgRepositories(pool);

  const project = await repos.projects.createProject({
    name: `phase1-sandbox-${Date.now().toString()}`,
    settings: DEFAULT_PROJECT_SETTINGS,
    hmac_secret_encrypted: 'sandbox-secret',
  });

  try {
    const baseTime = Date.parse('2026-12-10T08:00:00.000Z');
    const user = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'sandbox-user',
      seen_at: new Date(baseTime),
    });

    const total = 1000;
    for (let i = 0; i < total; i += 1) {
      const eventType = EVENT_TYPES[i % EVENT_TYPES.length];
      if (!eventType) continue;
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: eventType,
        ts: new Date(baseTime + i * 1000),
        user_id: user.id,
        source: 'sdk',
        status: eventType === 'login_failed' ? 'failed' : 'ok',
      });
    }

    const counts = await repos.events.countEventsByType(project.id);
    const sum = Object.values(counts).reduce((acc, n) => acc + n, 0);
    console.log(
      JSON.stringify(
        {
          projectId: project.id,
          totalInserted: sum,
          countsByType: counts,
        },
        null,
        2,
      ),
    );
  } finally {
    await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
    await pool.end();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
