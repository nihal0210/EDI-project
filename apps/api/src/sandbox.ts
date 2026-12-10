import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  createInMemoryRepositories,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  generateProjectHmacSecret,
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
  error_code?: string;
  source: string;
  debug_ip: string;
}

async function main(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const fixturePath = path.resolve(currentDir, '../fixtures/phase5-events.json');
  const fixtures = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as FixtureItem[];

  const repos = createInMemoryRepositories();
  const encKey = parseEncryptionKey(
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );
  const project = await repos.projects.createProject({
    name: 'Phase5 Detection Sandbox',
    settings: DEFAULT_PROJECT_SETTINGS,
    hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
  });

  const engine = new DetectionEngine(repos);
  const queue = new InlineEventQueue(repos, {
    onEventProcessed: async (event) => {
      await engine.processEvent(event);
    },
  });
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

  const users = await repos.entities.listMonitoredUsers(project.id);
  const signals = await repos.detection.listSignals(project.id);
  const alerts = await repos.detection.listAlerts(project.id);

  console.log(
    JSON.stringify(
      {
        users: users.map((u) => ({
          uid: u.external_uid,
          risk: u.current_risk,
          status: u.current_status,
        })),
        signals: signals.map((s) => ({
          detector: s.detector,
          signal_type: s.signal_type,
          probability: s.probability,
        })),
        alerts: alerts.map((a) => ({
          rule: a.rule_or_detector,
          severity: a.severity,
          title: a.title,
          reasons: a.reasons,
        })),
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
