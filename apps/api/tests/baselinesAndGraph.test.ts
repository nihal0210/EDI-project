import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  BaselineDetector,
  BEHAVIOUR_BASELINE_FEATURE,
  computeBlastRadiusEvidence,
  computeRobustZScore,
  createInMemoryRepositories,
  DetectionEngine,
  GraphAnalyticsDetector,
  haversineDistanceKm,
  isBaselineActive,
  mergeEventIntoBaselineStats,
  createEmptyBaselineStats,
  parseBaselineStats,
  processStoredEvent,
} from '../src/index.js';

describe('Phase 9 Unit Tests: Baselines (B1-B5) & Graph Analytics (G1-G3)', () => {
  it('computes haversine distances accurately and handles impossible travel vs benign Pune-Mumbai', async () => {
    const puneToLondon = haversineDistanceKm(18.52, 73.86, 51.51, -0.13);
    expect(puneToLondon).toBeGreaterThan(7000);
    expect(puneToLondon).toBeLessThan(7400);

    const puneToMumbai = haversineDistanceKm(18.52, 73.86, 19.08, 72.88);
    expect(puneToMumbai).toBeGreaterThan(100);
    expect(puneToMumbai).toBeLessThan(150);

    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Travel Unit',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: 'enc:s',
    });

    const t0 = new Date('2026-12-10T06:00:00.000Z');
    const user = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'traveler',
      seen_at: t0,
    });
    const ipPune = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ip-pune',
      country: 'IN',
      city: 'Pune',
      lat: 18.52,
      lon: 73.86,
      asn: 9829,
      seen_at: t0,
    });
    const ipMumbai = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ip-mumbai',
      country: 'IN',
      city: 'Mumbai',
      lat: 19.08,
      lon: 72.88,
      asn: 55836,
      seen_at: t0,
    });
    const ipLondon = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ip-london',
      country: 'GB',
      city: 'London',
      lat: 51.51,
      lon: -0.13,
      asn: 2856,
      seen_at: t0,
    });

    const engine = new DetectionEngine(repos, [new BaselineDetector()]);

    const ev1 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'login_success',
        ts: t0,
        user_id: user.id,
        ip_id: ipPune.id,
        source: 'sdk',
      })
    ).event;
    expect((await engine.processEvent(ev1)).emittedSignals).toHaveLength(0);

    // Pune -> Mumbai in 3 hours (~120 km -> < 300 km & ~40 km/h): clean
    const evMumbai = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'login_success',
        ts: new Date(t0.getTime() + 3 * 3600_000),
        user_id: user.id,
        ip_id: ipMumbai.id,
        source: 'sdk',
      })
    ).event;
    expect((await engine.processEvent(evMumbai)).emittedSignals).toHaveLength(0);

    // Mumbai -> London in 30 minutes (~7,190 km at ~14,380 km/h): impossible_travel FIRES
    const evLondon = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'login_success',
        ts: new Date(t0.getTime() + 3.5 * 3600_000),
        user_id: user.id,
        ip_id: ipLondon.id,
        source: 'sdk',
      })
    ).event;
    const londonOut = await engine.processEvent(evLondon);
    expect(londonOut.emittedSignals.map((s) => s.signal_type)).toContain('impossible_travel');
  });

  it('activates baselines after 20 events on 3 days, uses project fallback on cold start, and handles MAD=0 safely', async () => {
    // Robust z-score MAD=0 verification (no NaN, no Infinity, no zero division)
    expect(computeRobustZScore(1, 1, 0)).toBe(0);
    expect(computeRobustZScore(0, 1, 0)).toBe(0);
    const zZeroMad = computeRobustZScore(12, 1, 0);
    expect(Number.isFinite(zZeroMad)).toBe(true);
    expect(zZeroMad).toBeGreaterThan(3.5);

    // Activation threshold: < 20 events or < 3 days stays inactive
    let stats = createEmptyBaselineStats();
    for (let i = 0; i < 20; i += 1) {
      stats = mergeEventIntoBaselineStats(stats, {
        ts: new Date(`2026-12-0${String((i % 2) + 1)}T10:0${String(i % 6)}:00.000Z`),
        country: 'IN',
        deviceKey: 'dev-1',
      });
    }
    expect(isBaselineActive(stats, 20, 3)).toBe(false); // only 2 days
    stats = mergeEventIntoBaselineStats(stats, {
      ts: new Date('2026-12-03T10:00:00.000Z'),
      country: 'IN',
      deviceKey: 'dev-1',
    });
    expect(isBaselineActive(stats, 20, 3)).toBe(true);

    // Cold start uses project-wide fallback baseline, and B2/B4/B5 trigger when history matures
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Baseline Store Unit',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: 'enc:bs',
    });

    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const veteran = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'veteran',
      seen_at: t0,
    });
    const coldUser = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'newcomer',
      seen_at: t0,
    });
    const d1 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: veteran.id,
      device_key: 'vet-d1',
      seen_at: t0,
    });
    const d2 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: veteran.id,
      device_key: 'vet-d2',
      seen_at: t0,
    });
    const d3 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: veteran.id,
      device_key: 'vet-d3',
      seen_at: t0,
    });
    const ipIn = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ip-in',
      country: 'IN',
      city: 'Pune',
      lat: 18.52,
      lon: 73.86,
      seen_at: t0,
    });
    const ipGb = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ip-gb',
      country: 'GB',
      city: 'London',
      lat: 51.51,
      lon: -0.13,
      seen_at: t0,
    });

    // Seed active project fallback baseline & veteran 32-event baseline (at hour 10 UTC, countries=['IN'], 2 known devices)
    let vetStats = createEmptyBaselineStats();
    for (let i = 0; i < 32; i += 1) {
      const day = String((i % 3) + 7).padStart(2, '0');
      vetStats = mergeEventIntoBaselineStats(vetStats, {
        ts: new Date(`2026-12-${day}T10:${String(i % 6)}0:00.000Z`),
        country: 'IN',
        deviceKey: i % 2 === 0 ? d1.device_key : d2.device_key,
      });
    }
    await repos.detection.upsertBaseline({
      project_id: project.id,
      user_id: veteran.id,
      feature_name: BEHAVIOUR_BASELINE_FEATURE,
      stats: vetStats as unknown as Record<string, unknown>,
    });
    await repos.detection.upsertBaseline({
      project_id: project.id,
      user_id: null,
      feature_name: BEHAVIOUR_BASELINE_FEATURE,
      stats: vetStats as unknown as Record<string, unknown>,
    });

    const parsedFallback = parseBaselineStats(
      await repos.detection.getBaseline(project.id, null, BEHAVIOUR_BASELINE_FEATURE),
    );
    expect(parsedFallback.countries).toEqual(['IN']);

    const engine = new DetectionEngine(repos, [new BaselineDetector()]);

    // Cold-start user logging in from GB triggers B1 via project-wide fallback baseline
    const coldEv = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'login_success',
        ts: t0,
        user_id: coldUser.id,
        ip_id: ipGb.id,
        source: 'sdk',
      })
    ).event;
    const coldOut = await engine.processEvent(coldEv);
    expect(coldOut.emittedSignals.map((s) => s.signal_type)).toContain('new_country');

    // Veteran on brand-new 3rd device (B2) at unusual UTC hour 03:00 (B4) and 11 events in 1 minute (B5 with MAD=0!)
    const spikeTsBase = new Date('2026-12-10T03:05:00.000Z').getTime();
    let lastVetOut: Awaited<ReturnType<typeof engine.processEvent>> | null = null;
    for (let i = 0; i < 11; i += 1) {
      const ev = (
        await repos.events.insertEvent({
          project_id: project.id,
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          ts: new Date(spikeTsBase + i * 2_000),
          user_id: veteran.id,
          device_id: d3.id,
          ip_id: ipIn.id,
          source: 'sdk',
        })
      ).event;
      lastVetOut = await engine.processEvent(ev);
    }

    const vetSignalTypes = (await repos.detection.listSignals(project.id, veteran.id)).map(
      (s) => s.signal_type,
    );
    expect(vetSignalTypes).toContain('new_device');
    expect(vetSignalTypes).toContain('unusual_hour');
    expect(vetSignalTypes).toContain('rate_anomaly');
    expect(lastVetOut).toBeTruthy();
  });

  it('evaluates G1 credential_stuffing (4 clean vs 5 firing), G2 fan_out, and G3 blast_radius', async () => {
    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Graph Analytics Unit',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: 'enc:ga',
    });

    const t0 = new Date('2026-12-10T11:00:00.000Z');
    const attackerIp = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'attacker-ip',
      city: 'London',
      country: 'GB',
      seen_at: t0,
    });
    const victimUser = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'target-user',
      seen_at: t0,
    });
    const victimDevice = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: victimUser.id,
      device_key: 'victim-dev',
      seen_at: t0,
    });
    const victimSession = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 'victim-sess',
      user_id: victimUser.id,
      device_id: victimDevice.id,
      started_at: t0,
    });

    const engine = new DetectionEngine(repos, [new GraphAnalyticsDetector()]);

    // 4 distinct identifier hashes -> must NOT fire G1
    for (let i = 0; i < 4; i += 1) {
      const ev = (
        await repos.events.insertEvent({
          project_id: project.id,
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          ts: new Date(t0.getTime() + i * 5_000),
          ip_id: attackerIp.id,
          meta: { identifier_hash: `hash00000000000${String(i)}` },
          source: 'sdk',
        })
      ).event;
      const out = await engine.processEvent(ev);
      expect(out.emittedSignals).toHaveLength(0);
    }

    // 5th distinct identifier (on known user) -> fires G1 (p=0.75 on IP, p=0.30 on known user)
    const ev5 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'login_failed',
        ts: new Date(t0.getTime() + 25_000),
        user_id: victimUser.id,
        ip_id: attackerIp.id,
        meta: { identifier_hash: 'hash000000000004' },
        source: 'sdk',
      })
    ).event;
    const out5 = await engine.processEvent(ev5);
    expect(out5.emittedSignals.some((s) => s.entity_type === 'IP' && s.probability === 0.75)).toBe(
      true,
    );
    expect(
      out5.emittedSignals.some(
        (s) =>
          s.entity_type === 'USER' && s.target_user_id === victimUser.id && s.probability === 0.3,
      ),
    ).toBe(true);

    // G2 fan_out + G3 blast_radius (20 distinct resources in 5m linked into graph)
    for (let r = 0; r < 20; r += 1) {
      const res = await repos.entities.upsertResource({
        project_id: project.id,
        name: `vault/doc-${String(r)}`,
        seen_at: new Date(t0.getTime() + 60_000 + r * 1_000),
      });
      const accessEv = (
        await repos.events.insertEvent({
          project_id: project.id,
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          ts: new Date(t0.getTime() + 60_000 + r * 1_000),
          user_id: victimUser.id,
          session_id: victimSession.id,
          device_id: victimDevice.id,
          ip_id: attackerIp.id,
          resource_id: res.id,
          source: 'sdk',
        })
      ).event;
      await processStoredEvent(repos, project.id, accessEv.id);
      const out = await engine.processEvent(accessEv);
      if (r < 19) {
        expect(out.emittedSignals.some((s) => s.signal_type === 'fan_out')).toBe(false);
      } else {
        expect(out.emittedSignals.some((s) => s.signal_type === 'fan_out')).toBe(true);
      }
    }

    const blast = await computeBlastRadiusEvidence(
      repos,
      project.id,
      victimUser.id,
      new Date(t0.getTime() + 90_000),
    );
    expect(blast.resources).toHaveLength(20);
    expect(blast.devices).toContain('victim-dev');
    expect(blast.ips.length).toBeGreaterThanOrEqual(1);
  });
});
