import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { createInMemoryRepositories, DetectionEngine, HttpMlScorerClient } from '../src/index.js';

describe('Phase 11 Graceful Degradation: ML Service Outage and Recovery', () => {
  it('continues processing events and records ML unavailability in the next risk snapshot, then resumes signals when ML returns', async () => {
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'ML Graceful Degradation Test',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: 'enc:ml',
    });

    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const user = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'ml-user',
      seen_at: t0,
    });
    const sess = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 'sess-ml-1',
      user_id: user.id,
      started_at: t0,
    });

    let mlOnline = false;
    const mlClient = new HttpMlScorerClient('http://ml.local:8000', {
      fetchFn: () => {
        if (!mlOnline) {
          return Promise.reject(new Error('connect ECONNREFUSED 127.0.0.1:8000'));
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              trained: true,
              anomaly_rank: 0.99,
              sequence_surprise: 7.5,
              signals: [
                {
                  detector: 'ml_isolation_forest',
                  signal_type: 'ml_anomaly',
                  probability: 0.5,
                  evidence: { anomaly_rank: 0.99 },
                  summary: 'ML anomaly rank 0.99 exceeded threshold',
                },
              ],
            }),
            { status: 200 },
          ),
        );
      },
    });

    const engine = new DetectionEngine(repos, undefined, mlClient);

    // 1. ML container stopped / unreachable -> pipeline keeps working & records unavailability
    const ev1 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'login_success',
        ts: t0,
        user_id: user.id,
        session_id: sess.id,
        source: 'sdk',
      })
    ).event;
    const out1 = await engine.processEvent(ev1);
    expect(out1.mlAvailable).toBe(false);
    expect(out1.risk?.score).toBe(0);

    const snaps1 = await repos.detection.listRiskSnapshots(project.id, user.id);
    expect(snaps1[0]?.reasons.some((r) => r.evidence?.['ml_status'] === 'unavailable')).toBe(true);

    // 2. ML service comes back online -> ML signals resume cleanly
    mlOnline = true;
    const ev2 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'resource_access',
        ts: new Date(t0.getTime() + 10_000),
        user_id: user.id,
        session_id: sess.id,
        source: 'sdk',
      })
    ).event;
    const out2 = await engine.processEvent(ev2);
    expect(out2.mlAvailable).toBe(true);
    expect(out2.emittedSignals.some((s) => s.signal_type === 'ml_anomaly')).toBe(true);
    expect(out2.risk?.score).toBe(50);
  });
});
