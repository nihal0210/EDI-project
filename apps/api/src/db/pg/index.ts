import type { Pool } from 'pg';
import type { RepositoryRegistry } from '../interfaces.js';
import { PgDetectionRepository } from './detection.js';
import { PgEntitiesRepository } from './entities.js';
import { PgEventsRepository } from './events.js';
import { PgGraphRepository } from './graph.js';
import { PgProjectsRepository } from './projects.js';
import { PgResponseAndReportsRepository } from './response.js';

export function createPgRepositories(pool: Pool): RepositoryRegistry {
  return {
    projects: new PgProjectsRepository(pool),
    entities: new PgEntitiesRepository(pool),
    events: new PgEventsRepository(pool),
    graph: new PgGraphRepository(pool),
    detection: new PgDetectionRepository(pool),
    responseAndReports: new PgResponseAndReportsRepository(pool),
  };
}
