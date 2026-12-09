import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { createPgRepositories } from '../../src/db/index.js';
import { defineRepositoryContractTests } from '../repositories.shared.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

function getPool(): Pool {
  const databaseUrl = process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL must be set for Postgres integration tests');
  }
  return new Pool({ connectionString: databaseUrl });
}

defineRepositoryContractTests('PgRepositoryRegistry (PostgreSQL)', async () => {
  const pool = getPool();
  const createdProjectIds: string[] = [];
  const createdAdminEmails: string[] = [];

  const repos = createPgRepositories(pool);
  const originalCreateProject = repos.projects.createProject.bind(repos.projects);
  repos.projects.createProject = async (input) => {
    const row = await originalCreateProject(input);
    createdProjectIds.push(row.id);
    return row;
  };
  const originalCreateAdmin = repos.projects.createAdminUser.bind(repos.projects);
  repos.projects.createAdminUser = async (input) => {
    const row = await originalCreateAdmin(input);
    createdAdminEmails.push(row.email);
    return row;
  };

  return Promise.resolve({
    repos,
    cleanup: async () => {
      if (createdAdminEmails.length > 0) {
        await pool.query('DELETE FROM admin_users WHERE email = ANY($1::text[])', [
          createdAdminEmails,
        ]);
      }
      if (createdProjectIds.length > 0) {
        await pool.query('DELETE FROM projects WHERE id = ANY($1::uuid[])', [createdProjectIds]);
      }
      await pool.end();
    },
  });
});

describe('PostgreSQL partition verification', () => {
  it('verifies events_2027_06 partition table exists in pg_catalog after ensurePartition', async () => {
    const pool = getPool();
    try {
      const repos = createPgRepositories(pool);
      await repos.events.ensurePartition(new Date('2027-06-15T12:00:00.000Z'));
      const res = await pool.query<{ tbl: string | null }>(
        "SELECT to_regclass('public.events_2027_06') AS tbl",
      );
      expect(res.rows[0]?.tbl).toBe('events_2027_06');
    } finally {
      await pool.end();
    }
  });
});
