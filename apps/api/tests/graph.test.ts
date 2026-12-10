import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS, type EventType } from '@watchtower/shared';
import {
  createInMemoryRepositories,
  encryptSecret,
  FixtureResolver,
  generateProjectHmacSecret,
  GRAPH_NODE_CAP,
  GraphService,
  IngestionService,
  InlineEventQueue,
  parseEncryptionKey,
  processStoredEvent,
} from '../src/index.js';

const TEST_ENC_KEY = parseEncryptionKey(
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
);

function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

describe('Phase 4: Event Processor & Temporal Graph', () => {
  it('produces exact expected nodes and edges for hand-written events and is idempotent on reprocessing', async () => {
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Graph Test App',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const queue = new InlineEventQueue(repos);
    const ingestion = new IngestionService({
      repos,
      geoResolver: new FixtureResolver(),
      encryptionKey: TEST_ENC_KEY,
      nowFn: () => new Date('2026-12-10T10:05:00.000Z'),
      onEventStored: async (ev) => {
        await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });

    const t1 = '2026-12-10T10:00:00.000Z';
    const t2 = '2026-12-10T10:01:00.000Z';

    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: t1,
          external_uid: 'alice',
          session_id: 'sess-a1',
          device_id: 'dev-a1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: t2,
          external_uid: 'alice',
          session_id: 'sess-a1',
          device_id: 'dev-a1',
          resource: 'config/settings',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });

    const graphService = new GraphService(repos);
    const snapBefore = await graphService.getGraphAt(project.id, new Date(t2));
    expect(snapBefore.nodes.map((n) => n.type).sort()).toEqual([
      'DEVICE',
      'IP',
      'RESOURCE',
      'SERVER',
      'SESSION',
      'USER',
    ]);
    expect(snapBefore.edges.map((e) => e.relation).sort()).toEqual([
      'ACCESSED',
      'BOUND_TO_IP',
      'HAS_SESSION',
      'MONITORS',
      'OBSERVED_AT',
      'USES_DEVICE',
    ]);

    const monitorsEdge = snapBefore.edges.find((e) => e.relation === 'MONITORS');
    expect(monitorsEdge?.count).toBe(2);
    expect(monitorsEdge?.first_seen).toBe(t1);
    expect(monitorsEdge?.last_seen).toBe(t2);

    // Reprocess every stored event a second time -> graph must remain identical
    const storedEvents = await repos.events.listEvents(project.id);
    for (const ev of storedEvents) {
      await processStoredEvent(repos, project.id, ev.id);
    }

    const snapAfterReprocess = await graphService.getGraphAt(project.id, new Date(t2));
    expect(snapAfterReprocess).toEqual(snapBefore);
  });

  it('satisfies the prefix property across random event streams and never leaks future events or alerts', async () => {
    const rng = createSeededRng(42);
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Prefix Property App',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const queue = new InlineEventQueue(repos);
    const ingestion = new IngestionService({
      repos,
      geoResolver: new FixtureResolver(),
      encryptionKey: TEST_ENC_KEY,
      nowFn: () => new Date('2026-12-10T12:00:00.000Z'),
      onEventStored: async (ev) => {
        await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });

    const ips = ['203.0.113.10', '203.0.113.20', '198.51.100.10', '192.0.2.10'];
    const users = ['u1', 'u2', 'u3', 'u4', 'u5', 'u6'];
    const resources = ['course/v1', 'course/v2', 'finance/report'];
    const baseMs = Date.parse('2026-12-10T09:00:00.000Z');

    for (let i = 0; i < 60; i += 1) {
      const uid = users[Math.floor(rng() * users.length)] ?? 'u1';
      const ip = ips[Math.floor(rng() * ips.length)] ?? '203.0.113.10';
      const ts = new Date(baseMs + i * 30_000).toISOString();
      const isResourceEvent = rng() > 0.5;
      const type: EventType = isResourceEvent ? 'resource_access' : 'login_success';

      await ingestion.ingestBatch({
        project,
        clientIp: ip,
        userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
        rawEvents: [
          {
            event_id: crypto.randomUUID(),
            type,
            timestamp: ts,
            external_uid: uid,
            session_id: `sess-${uid}-${String(Math.floor(i / 10))}`,
            device_id: `dev-${uid}-${String(Math.floor(rng() * 2))}`,
            ...(isResourceEvent
              ? { resource: resources[Math.floor(rng() * resources.length)] ?? 'course/v1' }
              : {}),
            status: 'ok',
            source: 'sdk',
          },
        ],
      });

      if (i % 15 === 10) {
        const uRow = await repos.entities.getMonitoredUserByExternalUid(project.id, uid);
        await repos.detection.createAlert({
          project_id: project.id,
          user_id: uRow?.id ?? null,
          rule_or_detector: 'rule_r5',
          severity: 'medium',
          title: `Alert at step ${String(i)}`,
          reasons: [],
          created_at: new Date(ts),
        });
      }
    }

    const graphService = new GraphService(repos);
    const checkpoints = Array.from({ length: 12 }, (_, idx) => new Date(baseMs + idx * 150_000));

    // Before first event -> completely empty graph
    const beforeStart = await graphService.getGraphAt(project.id, new Date(baseMs - 1000));
    expect(beforeStart.nodes).toEqual([]);
    expect(beforeStart.edges).toEqual([]);
    expect(beforeStart.alerts).toEqual([]);

    for (let idx = 0; idx < checkpoints.length - 1; idx += 1) {
      const t1 = checkpoints[idx];
      const t2 = checkpoints[idx + 1];
      if (!t1 || !t2) continue;

      const g1 = await graphService.getGraphAt(project.id, t1);
      const g2 = await graphService.getGraphAt(project.id, t2);

      // No entity, edge, or alert in g1 may have timestamp > t1
      for (const n of g1.nodes) {
        expect(Date.parse(n.first_seen)).toBeLessThanOrEqual(t1.getTime());
      }
      for (const e of g1.edges) {
        expect(Date.parse(e.first_seen)).toBeLessThanOrEqual(t1.getTime());
      }
      for (const a of g1.alerts) {
        expect(a.created_at.getTime()).toBeLessThanOrEqual(t1.getTime());
      }

      // Prefix subset property: G(t1) ⊆ G(t2)
      const g2NodeIds = new Set(g2.nodes.map((n) => n.id));
      const g2EdgeIds = new Set(g2.edges.map((e) => e.id));
      const g2AlertIds = new Set(g2.alerts.map((a) => a.id));

      for (const n of g1.nodes) expect(g2NodeIds.has(n.id)).toBe(true);
      for (const e of g1.edges) expect(g2EdgeIds.has(e.id)).toBe(true);
      for (const a of g1.alerts) expect(g2AlertIds.has(a.id)).toBe(true);
    }
  });

  it('enforces the 300-node cap while preserving the prefix property', async () => {
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Large Graph',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const queue = new InlineEventQueue(repos);
    const ingestion = new IngestionService({
      repos,
      geoResolver: new FixtureResolver(),
      encryptionKey: TEST_ENC_KEY,
      nowFn: () => new Date('2026-12-10T12:00:00.000Z'),
      onEventStored: async (ev) => {
        await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });

    const baseMs = Date.parse('2026-12-10T09:00:00.000Z');
    // 120 users * (user + session + device) + server + ip > 360 nodes
    for (let i = 0; i < 120; i += 1) {
      await ingestion.ingestBatch({
        project,
        clientIp: '203.0.113.10',
        userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
        rawEvents: [
          {
            event_id: crypto.randomUUID(),
            type: 'login_success',
            timestamp: new Date(baseMs + i * 1000).toISOString(),
            external_uid: `user-${String(i).padStart(3, '0')}`,
            session_id: `sess-${String(i).padStart(3, '0')}`,
            device_id: `dev-${String(i).padStart(3, '0')}`,
            status: 'ok',
            source: 'sdk',
          },
        ],
      });
    }

    const graphService = new GraphService(repos);
    const snap = await graphService.getGraphAt(project.id, new Date(baseMs + 200_000), 999);
    expect(snap.nodes).toHaveLength(GRAPH_NODE_CAP);
    expect(snap.truncated).toBe(true);

    const filtered = await graphService.getGraph(project.id, { limit: 999 });
    expect(filtered.nodes).toHaveLength(GRAPH_NODE_CAP);
    expect(filtered.truncated).toBe(true);
  });

  it('handles late-arriving events in subsequent replays and supports getGraph filters', async () => {
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Late Event App',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const queue = new InlineEventQueue(repos);
    const ingestion = new IngestionService({
      repos,
      geoResolver: new FixtureResolver(),
      encryptionKey: TEST_ENC_KEY,
      nowFn: () => new Date('2026-12-10T10:15:00.000Z'),
      onEventStored: async (ev) => {
        await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });

    const tEarly = '2026-12-10T10:00:00.000Z';
    const tMid = '2026-12-10T10:05:00.000Z';
    const tLateProcessedFirst = '2026-12-10T10:10:00.000Z';

    // First ingest a later event at 10:10
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: tLateProcessedFirst,
          external_uid: 'bob',
          session_id: 'sess-bob-late',
          device_id: 'dev-bob',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });

    const graphService = new GraphService(repos);
    // Replay at 10:05 BEFORE the late-arriving 10:00 event arrives -> empty
    const replayBeforeLate = await graphService.getGraphAt(project.id, new Date(tMid));
    expect(replayBeforeLate.nodes).toHaveLength(0);

    // Now a late-arriving event with timestamp 10:00 arrives
    await ingestion.ingestBatch({
      project,
      clientIp: '198.51.100.10',
      userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: tEarly,
          external_uid: 'alice',
          session_id: 'sess-alice-early',
          device_id: 'dev-alice',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });

    // Subsequent replay at 10:05 now includes alice (10:00) and still hides bob (10:10)
    const replayAfterLate = await graphService.getGraphAt(project.id, new Date(tMid));
    expect(replayAfterLate.nodes.filter((n) => n.type === 'USER').map((n) => n.label)).toEqual([
      'alice',
    ]);

    // Filter by user and depth=1
    const userView = await graphService.getGraph(project.id, { user: 'bob', depth: 1 });
    expect(userView.nodes.some((n) => n.type === 'USER' && n.label === 'bob')).toBe(true);
    expect(userView.nodes.some((n) => n.type === 'USER' && n.label === 'alice')).toBe(false);
  });
});
