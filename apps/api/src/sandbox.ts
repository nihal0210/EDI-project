import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  createInMemoryRepositories,
  encryptSecret,
  FixtureResolver,
  generateProjectHmacSecret,
  GraphService,
  IngestionService,
  InlineEventQueue,
  parseEncryptionKey,
} from './index.js';

interface FixtureItem {
  event_id: string;
  type: string;
  timestamp: string;
  external_uid: string;
  session_id: string;
  device_id: string;
  resource?: string;
  status: string;
  source: string;
  debug_ip: string;
}

async function main(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const fixturePath = path.resolve(currentDir, '../fixtures/phase4-events.json');
  const fixtures = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as FixtureItem[];

  const repos = createInMemoryRepositories();
  const encKey = parseEncryptionKey(
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );
  const project = await repos.projects.createProject({
    name: 'Phase4 Graph Sandbox',
    settings: DEFAULT_PROJECT_SETTINGS,
    hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
  });

  const queue = new InlineEventQueue(repos);
  const ingestion = new IngestionService({
    repos,
    geoResolver: new FixtureResolver(),
    encryptionKey: encKey,
    nowFn: () => new Date('2026-12-10T10:30:00.000Z'),
    onEventStored: async (ev) => {
      await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
    },
  });

  for (const item of fixtures) {
    const { debug_ip: clientIp, ...eventPayload } = item;
    await ingestion.ingestBatch({
      project,
      clientIp,
      userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
      rawEvents: [eventPayload],
    });
  }

  const graphService = new GraphService(repos);
  const t1 = new Date('2026-12-10T10:02:00.000Z');
  const t2 = new Date('2026-12-10T10:07:00.000Z');
  const t3 = new Date('2026-12-10T10:20:00.000Z');

  const [g1, g2, g3] = await Promise.all([
    graphService.getGraphAt(project.id, t1),
    graphService.getGraphAt(project.id, t2),
    graphService.getGraphAt(project.id, t3),
  ]);

  console.log(
    JSON.stringify(
      {
        T1: {
          as_of: g1.as_of,
          nodes: g1.nodes.map((n) => `${n.type}:${n.label}`),
          edges: g1.edges.map((e) => `${e.relation}(${String(e.count)})`),
        },
        T2: {
          as_of: g2.as_of,
          nodes: g2.nodes.map((n) => `${n.type}:${n.label}`),
          edges: g2.edges.map((e) => `${e.relation}(${String(e.count)})`),
        },
        T3: {
          as_of: g3.as_of,
          nodes: g3.nodes.map((n) => `${n.type}:${n.label}`),
          edges: g3.edges.map((e) => `${e.relation}(${String(e.count)})`),
        },
      },
      null,
      2,
    ),
  );
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
