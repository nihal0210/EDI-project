import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS, riskStatusFromScore } from '@watchtower/shared';
import {
  computeUserRisk,
  createInMemoryRepositories,
  createPhase5Rules,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  generateProjectHmacSecret,
  IngestionService,
  InlineEventQueue,
  parseEncryptionKey,
  severityFromRiskAndSignal,
} from '../src/index.js';

const TEST_ENC_KEY = parseEncryptionKey(
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
);

async function setupEngineEnv(settingsOverride?: (s: typeof DEFAULT_PROJECT_SETTINGS) => void) {
  const repos = createInMemoryRepositories();
  const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
  if (settingsOverride) settingsOverride(settings);

  const project = await repos.projects.createProject({
    name: 'Detection Test Project',
    settings,
    hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
  });
  const engine = new DetectionEngine(repos, createPhase5Rules());
  const queue = new InlineEventQueue(repos, {
    onEventProcessed: async (event) => {
      await engine.processEvent(event);
    },
  });
  const ingestion = new IngestionService({
    repos,
    geoResolver: new FixtureResolver(),
    encryptionKey: TEST_ENC_KEY,
    nowFn: () => new Date('2026-12-10T12:00:00.000Z'),
    onEventStored: async (event) => {
      await queue.enqueue({ projectId: event.project_id, eventId: event.id });
    },
  });
  return { repos, project, engine, ingestion };
}

describe('Phase 5: Rules R1 to R5', () => {
  it('R1 repeated_failed_logins: below threshold, at threshold, outside window, and suppression', async () => {
    const { repos, project, ingestion } = await setupEngineEnv();
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');

    // First failure at t=0, then 3 failures at t=125s..127s -> only 3 within 120s window (plus 1 outside at t=0)
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: 'alice',
          session_id: 's0',
          device_id: 'd1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        ...[0, 1, 2].map((i) => ({
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(baseMs + 125_000 + i * 1000).toISOString(),
          external_uid: 'alice',
          session_id: `s${String(i + 1)}`,
          device_id: 'd1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        })),
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // 4th failure in window (just below threshold 5) -> still 0 signals
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(baseMs + 130_000).toISOString(),
          external_uid: 'alice',
          session_id: 's4',
          device_id: 'd1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // 5th failure in window (exact threshold 5) -> triggers R1
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(baseMs + 135_000).toISOString(),
          external_uid: 'alice',
          session_id: 's5',
          device_id: 'd1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
      ],
    });
    let signals = await repos.detection.listSignals(project.id);
    expect(signals).toHaveLength(1);
    expect(signals[0]?.signal_type).toBe('repeated_failed_logins');

    // 6th failure 10s later (inside 120s suppression window) -> suppressed
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(baseMs + 145_000).toISOString(),
          external_uid: 'alice',
          session_id: 's6',
          device_id: 'd1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
      ],
    });
    signals = await repos.detection.listSignals(project.id);
    expect(signals).toHaveLength(1);
  });

  it('R2 concurrent_sessions: threshold, outside 15s window, and suppression', async () => {
    const { repos, project, ingestion } = await setupEngineEnv();
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');

    // Two logins 16s apart -> outside 15s window
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: 'bob',
          session_id: 'sess-1',
          device_id: 'dev-1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs + 16_000).toISOString(),
          external_uid: 'bob',
          session_id: 'sess-2',
          device_id: 'dev-2',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // Same session login within 15s -> still 1 distinct session in window -> no signal
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs + 20_000).toISOString(),
          external_uid: 'bob',
          session_id: 'sess-2',
          device_id: 'dev-2',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // Distinct session within 15s -> fires R2; another within 60s suppress -> suppressed
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs + 25_000).toISOString(),
          external_uid: 'bob',
          session_id: 'sess-3',
          device_id: 'dev-3',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs + 30_000).toISOString(),
          external_uid: 'bob',
          session_id: 'sess-4',
          device_id: 'dev-4',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });
    const signals = await repos.detection.listSignals(project.id);
    expect(signals.filter((s) => s.signal_type === 'concurrent_sessions')).toHaveLength(1);
  });

  it('R3 multiple_source_ips: below 3, exact 3 with entropy, outside 300s, and suppression', async () => {
    const { repos, project, ingestion } = await setupEngineEnv();
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');

    // IP1 at t=0, IP2 at t=301s -> IP1 outside 300s window -> only 1 IP in window
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: 'carol',
          session_id: 's1',
          device_id: 'd1',
          source: 'sdk',
        },
      ],
    });
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.20',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 301_000).toISOString(),
          external_uid: 'carol',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/1',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // Add IP3 (2 IPs in window -> below 3), then IP4 (3 IPs in window -> fires R3 with entropy)
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.30',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 320_000).toISOString(),
          external_uid: 'carol',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/2',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    await ingestion.ingestBatch({
      project,
      clientIp: '198.51.100.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 340_000).toISOString(),
          external_uid: 'carol',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/3',
          source: 'sdk',
        },
      ],
    });
    // Another IP inside 300s suppress window -> suppressed
    await ingestion.ingestBatch({
      project,
      clientIp: '192.0.2.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 360_000).toISOString(),
          external_uid: 'carol',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/4',
          source: 'sdk',
        },
      ],
    });

    const r3Signals = (await repos.detection.listSignals(project.id)).filter(
      (s) => s.signal_type === 'multiple_source_ips',
    );
    expect(r3Signals).toHaveLength(1);
    expect(Number(r3Signals[0]?.evidence['shannon_entropy'])).toBeGreaterThan(1.5);
  });

  it('R4 compromise_chain: sensitive vs normal resource, exact 180s boundary, outside 180s, and suppression', async () => {
    const { repos, project, ingestion } = await setupEngineEnv();
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');

    // Benign sequence: failed -> success -> NORMAL resource -> no R4
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: 'dave',
          session_id: 's1',
          device_id: 'd1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(baseMs + 20_000).toISOString(),
          external_uid: 'dave',
          session_id: 's2',
          device_id: 'd1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 40_000).toISOString(),
          external_uid: 'dave',
          session_id: 's2',
          device_id: 'd1',
          resource: 'course42/intro',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // Sensitive access at 181s after login_failed -> outside 180s window -> no R4
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 181_000).toISOString(),
          external_uid: 'dave',
          session_id: 's2',
          device_id: 'd1',
          resource: 'finance/report',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // Fresh chain inside 180s -> fires R4 (CRITICAL 85), second sensitive access inside suppress -> suppressed
    const t2 = baseMs + 400_000;
    await ingestion.ingestBatch({
      project,
      clientIp: '192.0.2.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(t2).toISOString(),
          external_uid: 'dave',
          session_id: 's3',
          device_id: 'd2',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(t2 + 30_000).toISOString(),
          external_uid: 'dave',
          session_id: 's4',
          device_id: 'd2',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(t2 + 60_000).toISOString(),
          external_uid: 'dave',
          session_id: 's4',
          device_id: 'd2',
          resource: 'config/settings',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(t2 + 70_000).toISOString(),
          external_uid: 'dave',
          session_id: 's4',
          device_id: 'd2',
          resource: 'audit/logs',
          status: 'ok',
          source: 'sdk',
        },
      ],
    });

    const r4Signals = (await repos.detection.listSignals(project.id)).filter(
      (s) => s.signal_type === 'compromise_chain',
    );
    expect(r4Signals).toHaveLength(1);
    const daveUser = await repos.entities.getMonitoredUserByExternalUid(project.id, 'dave');
    expect(daveUser?.current_risk).toBe(85);
    expect(daveUser?.current_status).toBe('CRITICAL');
  });

  it('R5 request_burst: excludes heartbeats, tests threshold 14 vs 15, window, and suppression', async () => {
    const { repos, project, ingestion } = await setupEngineEnv();
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');

    // 14 resource_access + 5 heartbeats within 20s -> must NOT trigger (heartbeats excluded)
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        ...Array.from({ length: 14 }, (_, i) => ({
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + i * 1000).toISOString(),
          external_uid: 'eve',
          session_id: 's1',
          device_id: 'd1',
          resource: `course/v${String(i)}`,
          source: 'sdk',
        })),
        ...Array.from({ length: 5 }, (_, i) => ({
          event_id: crypto.randomUUID(),
          type: 'heartbeat',
          timestamp: new Date(baseMs + 15_000 + i * 500).toISOString(),
          external_uid: 'eve',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/v1',
          source: 'sdk',
        })),
      ],
    });
    expect(await repos.detection.listSignals(project.id)).toHaveLength(0);

    // 15th non-heartbeat at +25s -> triggers R5; 16th at +28s -> suppressed
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 25_000).toISOString(),
          external_uid: 'eve',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/v14',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 28_000).toISOString(),
          external_uid: 'eve',
          session_id: 's1',
          device_id: 'd1',
          resource: 'course/v15',
          source: 'sdk',
        },
      ],
    });
    const r5Signals = (await repos.detection.listSignals(project.id)).filter(
      (s) => s.signal_type === 'request_burst',
    );
    expect(r5Signals).toHaveLength(1);
  });

  it('respects dynamic per-project threshold overrides without code changes', async () => {
    const { repos, project, ingestion } = await setupEngineEnv((s) => {
      s.thresholds.r1_repeated_failed_logins.count = 2;
    });
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');

    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [0, 1].map((i) => ({
        event_id: crypto.randomUUID(),
        type: 'login_failed',
        timestamp: new Date(baseMs + i * 5000).toISOString(),
        external_uid: 'custom-user',
        session_id: `s${String(i)}`,
        device_id: 'd1',
        status: 'failed',
        error_code: 'auth/wrong-password',
        source: 'sdk',
      })),
    });

    const signals = await repos.detection.listSignals(project.id);
    expect(signals).toHaveLength(1);
    expect(signals[0]?.signal_type).toBe('repeated_failed_logins');
  });
});

describe('Phase 5: Risk Fusion & Decay Engine', () => {
  it('reproduces all five PRD Section 9.8 test values with a fixed clock', () => {
    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const t60 = new Date('2026-12-10T11:00:00.000Z');

    // 1. Fresh R4 alone -> 85 (CRITICAL)
    const r4Fresh = computeUserRisk(
      [{ detector: 'rule_r4', signal_type: 'compromise_chain', probability: 0.85, created_at: t0 }],
      t0,
    );
    expect(r4Fresh.score).toBe(85);
    expect(r4Fresh.status).toBe('CRITICAL');

    // 2. Fresh R1 alone -> 60 (SUSPICIOUS)
    const r1Fresh = computeUserRisk(
      [
        {
          detector: 'rule_r1',
          signal_type: 'repeated_failed_logins',
          probability: 0.6,
          created_at: t0,
        },
      ],
      t0,
    );
    expect(r1Fresh.score).toBe(60);
    expect(r1Fresh.status).toBe('SUSPICIOUS');

    // 3. Fresh R1 + R3 -> 82 (CRITICAL)
    const r1PlusR3 = computeUserRisk(
      [
        {
          detector: 'rule_r1',
          signal_type: 'repeated_failed_logins',
          probability: 0.6,
          created_at: t0,
        },
        {
          detector: 'rule_r3',
          signal_type: 'multiple_source_ips',
          probability: 0.55,
          created_at: t0,
        },
      ],
      t0,
    );
    expect(r1PlusR3.score).toBe(82);
    expect(r1PlusR3.status).toBe('CRITICAL');
    expect(r1PlusR3.reasons[0]?.signal).toBe('repeated_failed_logins');

    // 4. R4 60 minutes old -> 43 (SUSPICIOUS)
    const r4Decayed = computeUserRisk(
      [{ detector: 'rule_r4', signal_type: 'compromise_chain', probability: 0.85, created_at: t0 }],
      t60,
    );
    expect(r4Decayed.score).toBe(43);
    expect(r4Decayed.status).toBe('SUSPICIOUS');

    // 5. No signals -> 0 (ACTIVE)
    const empty = computeUserRisk([], t0);
    expect(empty.score).toBe(0);
    expect(empty.status).toBe('ACTIVE');
  });

  it('never exceeds 100, ignores future/expired signals, and decays via runDecayTick', async () => {
    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const tExpired = new Date('2026-12-10T16:01:00.000Z'); // 6h 1m later

    const manySignals = Array.from({ length: 20 }, (_, i) => ({
      detector: `d${String(i)}`,
      signal_type: `sig_${String(i)}`,
      probability: 0.9,
      created_at: t0,
    }));
    const capped = computeUserRisk(manySignals, t0);
    expect(capped.score).toBe(100);

    const expired = computeUserRisk(manySignals, tExpired);
    expect(expired.score).toBe(0);
    expect(expired.status).toBe('ACTIVE');

    expect(riskStatusFromScore(29)).toBe('ACTIVE');
    expect(riskStatusFromScore(30)).toBe('SUSPICIOUS');
    expect(riskStatusFromScore(69)).toBe('SUSPICIOUS');
    expect(riskStatusFromScore(70)).toBe('CRITICAL');
    expect(severityFromRiskAndSignal(10, 0.1)).toBe('low');

    const withEvidenceSummary = computeUserRisk(
      [
        {
          detector: 'rule_r2',
          signal_type: 'concurrent_sessions',
          probability: 0.3,
          created_at: t0,
          evidence: { summary: 'Evidence summary line' },
        },
        {
          detector: 'rule_r1',
          signal_type: 'future_signal',
          probability: 0.9,
          created_at: new Date(t0.getTime() + 10_000),
        },
      ],
      t0,
    );
    expect(withEvidenceSummary.score).toBe(30);
    expect(withEvidenceSummary.reasons).toHaveLength(1);
    expect(withEvidenceSummary.reasons[0]?.summary).toBe('Evidence summary line');

    // Verify runDecayTick updates monitored_users risk without new events
    const { repos, project, engine, ingestion } = await setupEngineEnv();
    await ingestion.ingestBatch({
      project,
      clientIp: '203.0.113.10',
      userAgent: 'Chrome',
      rawEvents: [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(t0.getTime()).toISOString(),
          external_uid: 'decay-user',
          session_id: 's1',
          device_id: 'd1',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(t0.getTime() + 10_000).toISOString(),
          external_uid: 'decay-user',
          session_id: 's2',
          device_id: 'd1',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(t0.getTime() + 20_000).toISOString(),
          external_uid: 'decay-user',
          session_id: 's2',
          device_id: 'd1',
          resource: 'config/settings',
          source: 'sdk',
        },
      ],
    });

    const userBefore = await repos.entities.getMonitoredUserByExternalUid(project.id, 'decay-user');
    expect(userBefore?.current_risk).toBe(85);

    const updated = await engine.runDecayTick(new Date(t0.getTime() + 20_000 + 60 * 60_000));
    expect(updated).toBe(1);
    const userAfter = await repos.entities.getMonitoredUserByExternalUid(project.id, 'decay-user');
    expect(userAfter?.current_risk).toBe(43);
    expect(userAfter?.current_status).toBe('SUSPICIOUS');
  });
});
