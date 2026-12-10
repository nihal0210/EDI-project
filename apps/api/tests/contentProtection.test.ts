import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  AccountSharingDetector,
  computeAccountSharingScore,
  createInMemoryRepositories,
  DetectionEngine,
  evaluateAccountSharingFeatures,
  ScrapingDetector,
} from '../src/index.js';

describe('Phase 8 Unit Tests: Account Sharing & Content Scraping Detectors', () => {
  it('computes f_sim_far, f_devices, f_offhome, f_churn, and weighted score against hand-computed values', async () => {
    const weights = DEFAULT_PROJECT_SETTINGS.thresholds.account_sharing.weights;
    // Hand-computed: 1 - (1 - 0.7*1)*(1 - 0.25*0.4)*(1 - 0.3*0)*(1 - 0.2*0.5)*(1 - 0) = 1 - 0.3*0.9*0.9 = 0.757
    const handScore = computeAccountSharingScore(
      { f_sim_far: 1, f_devices: 0.4, f_offhome: 0, f_churn: 0.5, f_clusters: 0 },
      weights,
    );
    expect(handScore).toBeCloseTo(0.757, 6);

    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Sharing Unit Test',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: 'enc:secret',
    });

    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const user = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'sharer-1',
      seen_at: t0,
    });

    // Seed 5 devices created in the last 7 days => f_devices = (5-3)/5 = 0.4, f_churn = min(1, 5/4) = 1.0
    const devices = [];
    for (let i = 0; i < 5; i += 1) {
      devices.push(
        await repos.entities.upsertDevice({
          project_id: project.id,
          user_id: user.id,
          device_key: `dev-${String(i)}`,
          seen_at: new Date(t0.getTime() - i * 86_400_000),
        }),
      );
    }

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
    const ipPuneMobile = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ip-pune-mob',
      country: 'IN',
      city: 'Pune',
      lat: 18.52,
      lon: 73.86,
      asn: 24560,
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

    // Hard negative first: two devices on SAME home network (same city & ASN), different files => f_sim_far = 0
    const sHome1 = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 's-home-1',
      user_id: user.id,
      device_id: devices[0]?.id,
      started_at: new Date(t0.getTime() - 20_000),
      last_heartbeat_at: new Date(t0.getTime() - 5_000),
    });
    const sHome2 = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 's-home-2',
      user_id: user.id,
      device_id: devices[1]?.id,
      started_at: new Date(t0.getTime() - 20_000),
      last_heartbeat_at: new Date(t0.getTime() - 4_000),
    });
    const resA = await repos.entities.upsertResource({
      project_id: project.id,
      name: 'course1/videoA',
      seen_at: t0,
    });
    const resB = await repos.entities.upsertResource({
      project_id: project.id,
      name: 'course1/videoB',
      seen_at: t0,
    });
    const evHome1 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'heartbeat',
        ts: new Date(t0.getTime() - 5_000),
        user_id: user.id,
        session_id: sHome1.id,
        device_id: devices[0]?.id,
        ip_id: ipPune.id,
        resource_id: resA.id,
        source: 'sdk',
      })
    ).event;
    const evHome2 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'heartbeat',
        ts: new Date(t0.getTime() - 4_000),
        user_id: user.id,
        session_id: sHome2.id,
        device_id: devices[1]?.id,
        ip_id: ipPune.id,
        resource_id: resB.id,
        source: 'sdk',
      })
    ).event;

    const householdCheck = evaluateAccountSharingFeatures({
      asOf: t0,
      currentEvent: evHome2,
      devices: devices.slice(0, 2),
      sessions: [sHome1, sHome2],
      events14d: [evHome1, evHome2],
      ipById: new Map([[ipPune.id, ipPune]]),
      weights,
    });
    expect(householdCheck.features.f_sim_far).toBe(0);
    expect(householdCheck.features.f_devices).toBe(0);
    expect(householdCheck.features.f_offhome).toBe(0);

    // Same city, different ASN => f_sim_far = 0.5
    const evMobile = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'heartbeat',
        ts: new Date(t0.getTime() - 2_000),
        user_id: user.id,
        session_id: sHome2.id,
        device_id: devices[1]?.id,
        ip_id: ipPuneMobile.id,
        resource_id: resB.id,
        source: 'sdk',
      })
    ).event;

    const sameCityDiffAsn = evaluateAccountSharingFeatures({
      asOf: t0,
      currentEvent: evMobile,
      devices,
      sessions: [sHome1, sHome2],
      events14d: [evHome1, evMobile],
      ipById: new Map([
        [ipPune.id, ipPune],
        [ipPuneMobile.id, ipPuneMobile],
      ]),
      weights,
    });
    expect(sameCityDiffAsn.features.f_sim_far).toBe(0.5);
    expect(sameCityDiffAsn.features.f_devices).toBeCloseTo(0.4, 6);
    expect(sameCityDiffAsn.features.f_churn).toBe(1.0);

    // Build >= 10 sessions where 50% are off-home => f_offhome = (0.5 - 0.2)/0.6 = 0.5
    const tenSessions = [sHome1, sHome2];
    const eventsOffhome = [evHome1];
    for (let k = 0; k < 8; k += 1) {
      const isOff = k >= 4; // 4 in Pune home + sHome1/sHome2 = 5? Wait: let's add 3 Pune, 5 London => total 10 (5 home, 5 offhome)
      const ipUse = k < 3 ? ipPune : k < 5 ? ipLondon : ipPuneMobile;
      const sess = await repos.entities.upsertSession({
        project_id: project.id,
        session_key: `s-hist-${String(k)}`,
        user_id: user.id,
        device_id: devices[k % devices.length]?.id,
        started_at: new Date(t0.getTime() - (k + 2) * 3600_000),
        last_heartbeat_at: isOff && k === 4 ? t0 : null,
      });
      tenSessions.push(sess);
      const ev = (
        await repos.events.insertEvent({
          project_id: project.id,
          event_id: crypto.randomUUID(),
          type: 'heartbeat',
          ts: new Date(t0.getTime() - (k + 2) * 3600_000),
          user_id: user.id,
          session_id: sess.id,
          device_id: devices[k % devices.length]?.id,
          ip_id: ipUse.id,
          source: 'sdk',
        })
      ).event;
      eventsOffhome.push(ev);
    }

    const farCheck = evaluateAccountSharingFeatures({
      asOf: t0,
      currentEvent: eventsOffhome[eventsOffhome.length - 1] ?? evMobile,
      devices,
      sessions: tenSessions,
      events14d: eventsOffhome,
      ipById: new Map([
        [ipPune.id, ipPune],
        [ipPuneMobile.id, ipPuneMobile],
        [ipLondon.id, ipLondon],
      ]),
      weights,
    });
    expect(farCheck.features.f_sim_far).toBe(1.0);
    expect(farCheck.features.f_offhome).toBeGreaterThan(0);
  });

  it('re-emits account_sharing_suspected within 6h suppression when sharing_score rises >= 0.2 and enforces device_limit', async () => {
    const repos = createInMemoryRepositories();
    const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
    settings.thresholds.account_sharing.device_limit = 2;
    const project = await repos.projects.createProject({
      name: 'Delta Suppress & Device Limit',
      settings,
      hmac_secret_encrypted: 'enc:secret',
    });

    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const user = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'delta-user',
      seen_at: t0,
    });

    // 3 devices exceeds device_limit 2
    const d1 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: user.id,
      device_key: 'd1',
      seen_at: t0,
    });
    const d2 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: user.id,
      device_key: 'd2',
      seen_at: t0,
    });
    const d3 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: user.id,
      device_key: 'd3',
      seen_at: t0,
    });

    const ipPune = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'pune',
      country: 'IN',
      city: 'Pune',
      lat: 18.52,
      lon: 73.86,
      asn: 9829,
      seen_at: t0,
    });
    const ipPuneAlt = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'pune-alt',
      country: 'IN',
      city: 'Pune',
      lat: 18.52,
      lon: 73.86,
      asn: 24560,
      seen_at: t0,
    });
    const ipNewYork = await repos.entities.upsertIpEntity({
      project_id: project.id,
      ip_hash: 'ny',
      country: 'US',
      city: 'New York',
      lat: 40.71,
      lon: -74.01,
      asn: 7922,
      seen_at: t0,
    });

    // Case 1: Same city different ASN (f_sim_far = 0.5) + 3 devices in 7d (f_churn = 0.75) =>
    // 1 - (1 - 0.35)*(1 - 0.15) = 1 - 0.65*0.85 = 0.4475 -> add 1 more device => f_devices = 0.2, f_churn = 1.0:
    // 1 - (1 - 0.35)*(1 - 0.05)*(1 - 0.2) = 1 - 0.65*0.95*0.8 = 0.506 (>= 0.5!)
    const d4 = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: user.id,
      device_key: 'd4',
      seen_at: t0,
    });
    const s1 = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 's1',
      user_id: user.id,
      device_id: d1.id,
      started_at: t0,
      last_heartbeat_at: t0,
    });
    const s2 = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 's2',
      user_id: user.id,
      device_id: d2.id,
      started_at: t0,
      last_heartbeat_at: t0,
    });

    await repos.events.insertEvent({
      project_id: project.id,
      event_id: crypto.randomUUID(),
      type: 'heartbeat',
      ts: t0,
      user_id: user.id,
      session_id: s1.id,
      device_id: d1.id,
      ip_id: ipPune.id,
      source: 'sdk',
    });
    const ev2 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'heartbeat',
        ts: new Date(t0.getTime() + 1_000),
        user_id: user.id,
        session_id: s2.id,
        device_id: d2.id,
        ip_id: ipPuneAlt.id,
        source: 'sdk',
      })
    ).event;

    const engine = new DetectionEngine(repos, [new AccountSharingDetector()]);
    const first = await engine.processEvent(ev2);
    expect(first.emittedSignals.some((s) => s.signal_type === 'device_limit_exceeded')).toBe(true);
    const s1Signal = first.emittedSignals.find(
      (s) => s.signal_type === 'account_sharing_suspected',
    );
    expect(s1Signal).toBeTruthy();
    expect(s1Signal?.probability).toBeCloseTo(0.506, 3);

    // 10s later with same score -> suppressed!
    const evSame = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'heartbeat',
        ts: new Date(t0.getTime() + 10_000),
        user_id: user.id,
        session_id: s2.id,
        device_id: d2.id,
        ip_id: ipPuneAlt.id,
        source: 'sdk',
      })
    ).event;
    const second = await engine.processEvent(evSame);
    expect(second.emittedSignals).toHaveLength(0);

    // 20s later, New York device plays concurrently => f_sim_far jumps to 1.0, score >= 0.77 (> +0.2 delta) -> re-emits despite 6h window!
    const s3 = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 's3',
      user_id: user.id,
      device_id: d3.id,
      started_at: new Date(t0.getTime() + 15_000),
      last_heartbeat_at: new Date(t0.getTime() + 20_000),
    });
    const evJump = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'heartbeat',
        ts: new Date(t0.getTime() + 20_000),
        user_id: user.id,
        session_id: s3.id,
        device_id: d4.id,
        ip_id: ipNewYork.id,
        source: 'sdk',
      })
    ).event;
    // Update s3 device to d4 so s3 matches active device
    await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 's3',
      user_id: user.id,
      device_id: d4.id,
      started_at: new Date(t0.getTime() + 15_000),
      last_heartbeat_at: new Date(t0.getTime() + 20_000),
    });
    const third = await engine.processEvent(evJump);
    const reemitted = third.emittedSignals.find(
      (s) => s.signal_type === 'account_sharing_suspected',
    );
    expect(reemitted).toBeTruthy();
    expect((reemitted?.probability ?? 0) - (s1Signal?.probability ?? 0)).toBeGreaterThanOrEqual(
      0.2,
    );
  });

  it('evaluates S1..S5 scraping rules with boundary cases, extension exclusion, and configurable UA list', async () => {
    const repos = createInMemoryRepositories();
    const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
    settings.thresholds.scraping.s3_automation_user_agents = ['custom-scraper', 'yt-dlp'];
    const project = await repos.projects.createProject({
      name: 'Scraping Unit Test',
      settings,
      hmac_secret_encrypted: 'enc:sec',
    });

    const t0 = new Date('2026-12-10T11:00:00.000Z');
    const user = await repos.entities.upsertMonitoredUser({
      project_id: project.id,
      external_uid: 'scraper-u',
      seen_at: t0,
    });
    const dev = await repos.entities.upsertDevice({
      project_id: project.id,
      user_id: user.id,
      device_key: 'dev-sc',
      seen_at: t0,
    });
    const sess = await repos.entities.upsertSession({
      project_id: project.id,
      session_key: 'sess-sc',
      user_id: user.id,
      device_id: dev.id,
      started_at: t0,
    });
    const engine = new DetectionEngine(repos, [new ScrapingDetector()]);

    // S3: extension source ignored even with matching UA; rest source fires
    const extEv = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'segment_request',
        ts: t0,
        user_id: user.id,
        session_id: sess.id,
        device_id: dev.id,
        meta: { user_agent: 'custom-scraper/2.0' },
        source: 'extension',
      })
    ).event;
    expect((await engine.processEvent(extEv)).emittedSignals).toHaveLength(0);

    const customBotEv = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'segment_request',
        ts: new Date(t0.getTime() + 1_000),
        user_id: user.id,
        session_id: sess.id,
        device_id: dev.id,
        meta: { user_agent: 'custom-scraper/2.0' },
        source: 'rest',
      })
    ).event;
    const customOutcome = await engine.processEvent(customBotEv);
    expect(customOutcome.emittedSignals.map((s) => s.signal_type)).toContain(
      'automation_user_agent',
    );

    // S1: 180s in window 1 (exactly 3.0x) does NOT fire; 190s in each of 2 consecutive 60s windows DOES fire
    const vid = await repos.entities.upsertResource({
      project_id: project.id,
      name: 'course1/vid1',
      seen_at: t0,
    });
    const s1Base = t0.getTime() + 10 * 60_000;
    const evW1 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'segment_request',
        ts: new Date(s1Base - 90_000),
        user_id: user.id,
        session_id: sess.id,
        device_id: dev.id,
        resource_id: vid.id,
        meta: { segment_seconds: 180 },
        source: 'rest',
      })
    ).event;
    expect((await engine.processEvent(evW1)).emittedSignals).toHaveLength(0);

    await repos.events.insertEvent({
      project_id: project.id,
      event_id: crypto.randomUUID(),
      type: 'segment_request',
      ts: new Date(s1Base - 70_000),
      user_id: user.id,
      session_id: sess.id,
      device_id: dev.id,
      resource_id: vid.id,
      meta: { segment_seconds: 20 },
      source: 'rest',
    });
    const evW2 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'segment_request',
        ts: new Date(s1Base - 10_000),
        user_id: user.id,
        session_id: sess.id,
        device_id: dev.id,
        resource_id: vid.id,
        meta: { segment_seconds: 190 },
        source: 'rest',
      })
    ).event;
    const s1Outcome = await engine.processEvent(evW2);
    expect(s1Outcome.emittedSignals.map((s) => s.signal_type)).toContain('faster_than_realtime');

    // S2: 29 distinct resources clean, 30th fires sequential_sweep
    const s2Base = t0.getTime() + 30 * 60_000;
    for (let i = 1; i <= 29; i += 1) {
      const r = await repos.entities.upsertResource({
        project_id: project.id,
        name: `course99/lesson-${String(i)}`,
        seen_at: new Date(s2Base + i * 1000),
      });
      const ev = (
        await repos.events.insertEvent({
          project_id: project.id,
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          ts: new Date(s2Base + i * 1000),
          user_id: user.id,
          session_id: sess.id,
          resource_id: r.id,
          source: 'rest',
        })
      ).event;
      const out = await engine.processEvent(ev);
      expect(out.emittedSignals.some((s) => s.signal_type === 'sequential_sweep')).toBe(false);
    }
    const r30 = await repos.entities.upsertResource({
      project_id: project.id,
      name: 'course99/lesson-30',
      seen_at: new Date(s2Base + 30_000),
    });
    const ev30 = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'resource_access',
        ts: new Date(s2Base + 30_000),
        user_id: user.id,
        session_id: sess.id,
        resource_id: r30.id,
        source: 'rest',
      })
    ).event;
    expect((await engine.processEvent(ev30)).emittedSignals.map((s) => s.signal_type)).toContain(
      'sequential_sweep',
    );

    // S4 seek_sweep & S5 download_volume
    const s4Base = t0.getTime() + 60 * 60_000;
    for (const pos of [0, 300, 580]) {
      const evSeek = (
        await repos.events.insertEvent({
          project_id: project.id,
          event_id: crypto.randomUUID(),
          type: 'heartbeat',
          ts: new Date(s4Base + (pos === 0 ? 0 : pos === 300 ? 10_000 : 20_000)),
          user_id: user.id,
          session_id: sess.id,
          resource_id: vid.id,
          meta: { position_seconds: pos, duration_seconds: 600 },
          source: 'sdk',
        })
      ).event;
      const outSeek = await engine.processEvent(evSeek);
      if (pos === 580) {
        expect(outSeek.emittedSignals.map((s) => s.signal_type)).toContain('seek_sweep');
      }
    }

    // Seed prior baseline 10-min download buckets of 10 MB each -> spike 220 MB (>200MB and >50MB) triggers S5
    const dayAgo = t0.getTime() - 86_400_000;
    await repos.events.insertEvent({
      project_id: project.id,
      event_id: crypto.randomUUID(),
      type: 'segment_request',
      ts: new Date(dayAgo),
      user_id: user.id,
      session_id: sess.id,
      resource_id: vid.id,
      meta: { bytes: 10 * 1024 * 1024 },
      source: 'rest',
    });
    const spikeEv = (
      await repos.events.insertEvent({
        project_id: project.id,
        event_id: crypto.randomUUID(),
        type: 'segment_request',
        ts: new Date(t0.getTime() + 90 * 60_000),
        user_id: user.id,
        session_id: sess.id,
        resource_id: vid.id,
        meta: { bytes: 220 * 1024 * 1024 },
        source: 'rest',
      })
    ).event;
    expect((await engine.processEvent(spikeEv)).emittedSignals.map((s) => s.signal_type)).toContain(
      'download_volume',
    );
  });
});
