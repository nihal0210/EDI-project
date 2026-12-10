import type { IngestEvent } from '@watchtower/shared';

export type SimulatorScenarioName =
  | 'normal_day'
  | 'brute_force'
  | 'compromise_chain'
  | 'rapid_logins'
  | 'multi_ip'
  | 'burst'
  | 'account_sharing'
  | 'device_hopping'
  | 'scraping_realtime_exceeded'
  | 'sequential_sweep'
  | 'bot_user_agent'
  | 'benign_two_devices_home'
  | 'benign_travel'
  | 'benign_forgotten_password'
  | 'impossible_travel'
  | 'new_country'
  | 'credential_stuffing';

export interface FixtureCity {
  name: string;
  country: string;
  ips: readonly string[];
}

export const SIMULATOR_CITIES: readonly FixtureCity[] = [
  { name: 'Pune', country: 'IN', ips: ['203.0.113.10', '203.0.113.11', '203.0.113.12'] },
  { name: 'Mumbai', country: 'IN', ips: ['203.0.113.20', '203.0.113.21'] },
  { name: 'Delhi', country: 'IN', ips: ['203.0.113.30'] },
  { name: 'Bengaluru', country: 'IN', ips: ['203.0.113.40'] },
  { name: 'London', country: 'GB', ips: ['198.51.100.10', '198.51.100.11'] },
  { name: 'New York', country: 'US', ips: ['192.0.2.10', '192.0.2.11'] },
];

export interface SimulatedTransmission {
  debugIp: string;
  userAgent: string;
  delayMs: number;
  events: IngestEvent[];
}

export interface ScenarioLabel {
  scenario: SimulatorScenarioName;
  user: string;
  start: string;
  end: string;
  expected_signal: string | null;
}

export interface GeneratedScenario {
  transmissions: SimulatedTransmission[];
  labels: ScenarioLabel[];
}

export class SeededRng {
  private state: number;

  public constructor(seed: number) {
    this.state = seed >>> 0 || 1;
  }

  public next(): number {
    this.state = (this.state + 0x6d2b79f5) | 0;
    let t = Math.imul(this.state ^ (this.state >>> 15), 1 | this.state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  public int(minInclusive: number, maxInclusive: number): number {
    return Math.floor(this.next() * (maxInclusive - minInclusive + 1)) + minInclusive;
  }

  public pick<T>(items: readonly T[]): T {
    const idx = Math.floor(this.next() * items.length);
    const chosen = items[idx];
    if (chosen === undefined) {
      throw new Error('Cannot pick from empty array');
    }
    return chosen;
  }

  public uuid(): string {
    const bytes = new Uint8Array(16);
    for (let i = 0; i < 16; i += 1) {
      bytes[i] = Math.floor(this.next() * 256);
    }
    bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
    bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
}

const DEFAULT_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36';

export function generateScenario(options: {
  scenario: SimulatorScenarioName;
  seed: number;
  baseTimeMs?: number;
  targetUser?: string;
}): GeneratedScenario {
  const rng = new SeededRng(options.seed);
  const baseMs = options.baseTimeMs ?? Date.now() - 10 * 60_000;
  const user = options.targetUser ?? 'sim-alice';

  switch (options.scenario) {
    case 'normal_day': {
      const users = ['norm-alice', 'norm-bob', 'norm-carol', 'norm-dave', 'norm-eve'];
      const transmissions: SimulatedTransmission[] = [];
      const labels: ScenarioLabel[] = [];

      for (let uIdx = 0; uIdx < users.length; uIdx += 1) {
        const uid = users[uIdx] ?? `norm-${String(uIdx)}`;
        const homeCity = SIMULATOR_CITIES[uIdx % 4] ?? SIMULATOR_CITIES[0];
        const homeIp = homeCity?.ips[0] ?? '203.0.113.10';
        const deviceId = `dev-${uid}-1`;
        const sessionId = `sess-${uid}-${String(options.seed)}`;
        const tStart = baseMs + uIdx * 90_000;

        const events: IngestEvent[] = [
          {
            event_id: rng.uuid(),
            type: 'login_success',
            timestamp: new Date(tStart).toISOString(),
            external_uid: uid,
            session_id: sessionId,
            device_id: deviceId,
            status: 'ok',
            source: 'sdk',
          },
          {
            event_id: rng.uuid(),
            type: 'content_play',
            timestamp: new Date(tStart + 35_000).toISOString(),
            external_uid: uid,
            session_id: sessionId,
            device_id: deviceId,
            resource: `course101/lesson${String((uIdx % 3) + 1)}`,
            status: 'ok',
            source: 'sdk',
          },
          {
            event_id: rng.uuid(),
            type: 'heartbeat',
            timestamp: new Date(tStart + 65_000).toISOString(),
            external_uid: uid,
            session_id: sessionId,
            device_id: deviceId,
            resource: `course101/lesson${String((uIdx % 3) + 1)}`,
            status: 'ok',
            source: 'sdk',
          },
          {
            event_id: rng.uuid(),
            type: 'logout',
            timestamp: new Date(tStart + 95_000).toISOString(),
            external_uid: uid,
            session_id: sessionId,
            device_id: deviceId,
            status: 'ok',
            source: 'sdk',
          },
        ];

        transmissions.push({
          debugIp: homeIp,
          userAgent: DEFAULT_UA,
          delayMs: 1000,
          events,
        });
        labels.push({
          scenario: 'normal_day',
          user: uid,
          start: new Date(tStart).toISOString(),
          end: new Date(tStart + 95_000).toISOString(),
          expected_signal: null,
        });
      }

      return { transmissions, labels };
    }

    case 'brute_force': {
      const ip = '198.51.100.10';
      const events: IngestEvent[] = [];
      for (let i = 0; i < 6; i += 1) {
        events.push({
          event_id: rng.uuid(),
          type: 'login_failed',
          timestamp: new Date(baseMs + i * 10_000).toISOString(),
          external_uid: user,
          session_id: `sess-bf-${String(i)}`,
          device_id: 'dev-attacker-1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        });
      }
      return {
        transmissions: [{ debugIp: ip, userAgent: DEFAULT_UA, delayMs: 200, events }],
        labels: [
          {
            scenario: 'brute_force',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 50_000).toISOString(),
            expected_signal: 'repeated_failed_logins',
          },
        ],
      };
    }

    case 'compromise_chain': {
      const ip = '192.0.2.10';
      const events: IngestEvent[] = [
        {
          event_id: rng.uuid(),
          type: 'login_failed',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: user,
          session_id: 'sess-cc-1',
          device_id: 'dev-cc-1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'login_success',
          timestamp: new Date(baseMs + 25_000).toISOString(),
          external_uid: user,
          session_id: 'sess-cc-2',
          device_id: 'dev-cc-1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'resource_access',
          timestamp: new Date(baseMs + 55_000).toISOString(),
          external_uid: user,
          session_id: 'sess-cc-2',
          device_id: 'dev-cc-1',
          resource: 'config/settings',
          status: 'ok',
          source: 'sdk',
        },
      ];
      return {
        transmissions: [{ debugIp: ip, userAgent: DEFAULT_UA, delayMs: 200, events }],
        labels: [
          {
            scenario: 'compromise_chain',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 55_000).toISOString(),
            expected_signal: 'compromise_chain',
          },
        ],
      };
    }

    case 'rapid_logins': {
      const events: IngestEvent[] = [0, 1, 2].map((idx) => ({
        event_id: rng.uuid(),
        type: 'login_success',
        timestamp: new Date(baseMs + idx * 3_000).toISOString(),
        external_uid: user,
        session_id: `sess-rapid-${String(idx)}`,
        device_id: `dev-rapid-${String(idx)}`,
        status: 'ok',
        source: 'sdk',
      }));
      return {
        transmissions: [{ debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'rapid_logins',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 6_000).toISOString(),
            expected_signal: 'concurrent_sessions',
          },
        ],
      };
    }

    case 'multi_ip': {
      const ips = ['203.0.113.10', '203.0.113.20', '203.0.113.30', '203.0.113.40'];
      const transmissions: SimulatedTransmission[] = ips.map((ip, idx) => ({
        debugIp: ip,
        userAgent: DEFAULT_UA,
        delayMs: 100,
        events: [
          {
            event_id: rng.uuid(),
            type: 'resource_access',
            timestamp: new Date(baseMs + idx * 20_000).toISOString(),
            external_uid: user,
            session_id: `sess-multi-${String(idx)}`,
            device_id: 'dev-multi-1',
            resource: `course1/page${String(idx)}`,
            status: 'ok',
            source: 'sdk',
          },
        ],
      }));
      return {
        transmissions,
        labels: [
          {
            scenario: 'multi_ip',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 60_000).toISOString(),
            expected_signal: 'multiple_source_ips',
          },
        ],
      };
    }

    case 'burst': {
      const events: IngestEvent[] = Array.from({ length: 16 }, (_, idx) => ({
        event_id: rng.uuid(),
        type: 'resource_access',
        timestamp: new Date(baseMs + idx * 1_000).toISOString(),
        external_uid: user,
        session_id: 'sess-burst-1',
        device_id: 'dev-burst-1',
        resource: `course1/item${String(idx)}`,
        status: 'ok',
        source: 'sdk',
      }));
      return {
        transmissions: [{ debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'burst',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 15_000).toISOString(),
            expected_signal: 'request_burst',
          },
        ],
      };
    }

    case 'account_sharing': {
      const txHome: SimulatedTransmission = {
        debugIp: '203.0.113.10', // Pune home broadband (ASN 9829)
        userAgent: DEFAULT_UA,
        delayMs: 100,
        events: [
          {
            event_id: rng.uuid(),
            type: 'login_success',
            timestamp: new Date(baseMs).toISOString(),
            external_uid: user,
            session_id: 'sess-share-home',
            device_id: 'dev-share-laptop',
            status: 'ok',
            source: 'sdk',
          },
          {
            event_id: rng.uuid(),
            type: 'heartbeat',
            timestamp: new Date(baseMs + 10_000).toISOString(),
            external_uid: user,
            session_id: 'sess-share-home',
            device_id: 'dev-share-laptop',
            resource: 'course42/video1',
            status: 'ok',
            source: 'sdk',
          },
        ],
      };
      const txAway: SimulatedTransmission = {
        debugIp: '198.51.100.10', // London (GB, >100km & diff country)
        userAgent: DEFAULT_UA,
        delayMs: 100,
        events: [
          {
            event_id: rng.uuid(),
            type: 'login_success',
            timestamp: new Date(baseMs + 15_000).toISOString(),
            external_uid: user,
            session_id: 'sess-share-away',
            device_id: 'dev-share-phone',
            status: 'ok',
            source: 'sdk',
          },
          {
            event_id: rng.uuid(),
            type: 'heartbeat',
            timestamp: new Date(baseMs + 25_000).toISOString(),
            external_uid: user,
            session_id: 'sess-share-away',
            device_id: 'dev-share-phone',
            resource: 'course42/video2',
            status: 'ok',
            source: 'sdk',
          },
        ],
      };
      return {
        transmissions: [txHome, txAway],
        labels: [
          {
            scenario: 'account_sharing',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 25_000).toISOString(),
            expected_signal: 'account_sharing_suspected',
          },
        ],
      };
    }

    case 'device_hopping': {
      // 8 distinct devices across 15 sessions spaced by 30 minutes across 7 distinct (ASN, city) networks
      // Yields f_devices=1.0, f_churn=1.0, f_offhome=0.889 => sharing_score ~ 0.56 >= 0.50
      const ips = [
        '203.0.113.10',
        '203.0.113.12',
        '203.0.113.20',
        '203.0.113.21',
        '203.0.113.30',
        '203.0.113.40',
        '198.51.100.10',
        '192.0.2.10',
      ];
      const transmissions: SimulatedTransmission[] = [];
      for (let i = 0; i < 15; i += 1) {
        const ts = baseMs - (15 - i) * 1_800_000;
        const ip = ips[i % ips.length] ?? '203.0.113.10';
        const dev = `dev-hop-${String(i % 8)}`;
        const sess = `sess-hop-${String(i)}`;
        transmissions.push({
          debugIp: ip,
          userAgent: DEFAULT_UA,
          delayMs: 50,
          events: [
            {
              event_id: rng.uuid(),
              type: 'login_success',
              timestamp: new Date(ts).toISOString(),
              external_uid: user,
              session_id: sess,
              device_id: dev,
              status: 'ok',
              source: 'sdk',
            },
          ],
        });
      }
      return {
        transmissions,
        labels: [
          {
            scenario: 'device_hopping',
            user,
            start: new Date(baseMs - 15 * 1_800_000).toISOString(),
            end: new Date(baseMs).toISOString(),
            expected_signal: 'account_sharing_suspected',
          },
        ],
      };
    }

    case 'scraping_realtime_exceeded': {
      // Two consecutive 60s windows each pulling 240s of segments (4x realtime > 3.0x)
      const events: IngestEvent[] = [];
      const w1Times = [-105_000, -90_000, -75_000, -65_000];
      const w2Times = [-45_000, -30_000, -15_000, -5_000];
      let seg = 1;
      for (const offset of [...w1Times, ...w2Times]) {
        events.push({
          event_id: rng.uuid(),
          type: 'segment_request',
          timestamp: new Date(baseMs + offset).toISOString(),
          external_uid: user,
          session_id: 'sess-scrape-s1',
          device_id: 'dev-scrape-s1',
          resource: 'course42/video1',
          status: 'ok',
          meta: { segment_number: seg, segment_seconds: 60, bytes: 1024 * 1024 },
          source: 'rest',
        });
        seg += 1;
      }
      return {
        transmissions: [{ debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'scraping_realtime_exceeded',
            user,
            start: new Date(baseMs - 105_000).toISOString(),
            end: new Date(baseMs - 5_000).toISOString(),
            expected_signal: 'faster_than_realtime',
          },
        ],
      };
    }

    case 'sequential_sweep': {
      // 32 distinct resources under course88/ within 5 minutes
      const events: IngestEvent[] = Array.from({ length: 32 }, (_, idx) => ({
        event_id: rng.uuid(),
        type: 'resource_access',
        timestamp: new Date(baseMs + idx * 8_000).toISOString(),
        external_uid: user,
        session_id: 'sess-sweep-1',
        device_id: 'dev-sweep-1',
        resource: `course88/lesson-${String(idx + 1).padStart(2, '0')}`,
        status: 'ok',
        source: 'sdk',
      }));
      return {
        transmissions: [{ debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'sequential_sweep',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 31 * 8_000).toISOString(),
            expected_signal: 'sequential_sweep',
          },
        ],
      };
    }

    case 'bot_user_agent': {
      const events: IngestEvent[] = [
        {
          event_id: rng.uuid(),
          type: 'segment_request',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: user,
          session_id: 'sess-bot-1',
          device_id: 'dev-bot-1',
          resource: 'course42/video1',
          status: 'ok',
          meta: { segment_number: 1, segment_seconds: 10 },
          source: 'rest',
        },
      ];
      return {
        transmissions: [
          { debugIp: '203.0.113.10', userAgent: 'yt-dlp/2026.10.01', delayMs: 100, events },
        ],
        labels: [
          {
            scenario: 'bot_user_agent',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs).toISOString(),
            expected_signal: 'automation_user_agent',
          },
        ],
      };
    }

    case 'benign_two_devices_home': {
      // Same IP (same city Pune + same ASN 9829), two household devices playing different videos
      const events: IngestEvent[] = [
        {
          event_id: rng.uuid(),
          type: 'content_play',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: user,
          session_id: 'sess-hh-laptop',
          device_id: 'dev-hh-laptop',
          resource: 'course42/video1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'heartbeat',
          timestamp: new Date(baseMs + 5_000).toISOString(),
          external_uid: user,
          session_id: 'sess-hh-laptop',
          device_id: 'dev-hh-laptop',
          resource: 'course42/video1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'content_play',
          timestamp: new Date(baseMs + 8_000).toISOString(),
          external_uid: user,
          session_id: 'sess-hh-tablet',
          device_id: 'dev-hh-tablet',
          resource: 'course42/video2',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'heartbeat',
          timestamp: new Date(baseMs + 12_000).toISOString(),
          external_uid: user,
          session_id: 'sess-hh-tablet',
          device_id: 'dev-hh-tablet',
          resource: 'course42/video2',
          status: 'ok',
          source: 'sdk',
        },
      ];
      return {
        transmissions: [{ debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'benign_two_devices_home',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 12_000).toISOString(),
            expected_signal: null,
          },
        ],
      };
    }

    case 'benign_travel': {
      // Pune -> Mumbai 3 hours apart (same laptop/travel corridor, non-simultaneous)
      return {
        transmissions: [
          {
            debugIp: '203.0.113.10',
            userAgent: DEFAULT_UA,
            delayMs: 100,
            events: [
              {
                event_id: rng.uuid(),
                type: 'login_success',
                timestamp: new Date(baseMs - 3 * 3600_000).toISOString(),
                external_uid: user,
                session_id: 'sess-trav-1',
                device_id: 'dev-trav-laptop',
                status: 'ok',
                source: 'sdk',
              },
            ],
          },
          {
            debugIp: '203.0.113.20',
            userAgent: DEFAULT_UA,
            delayMs: 100,
            events: [
              {
                event_id: rng.uuid(),
                type: 'login_success',
                timestamp: new Date(baseMs).toISOString(),
                external_uid: user,
                session_id: 'sess-trav-2',
                device_id: 'dev-trav-laptop',
                status: 'ok',
                source: 'sdk',
              },
            ],
          },
        ],
        labels: [
          {
            scenario: 'benign_travel',
            user,
            start: new Date(baseMs - 3 * 3600_000).toISOString(),
            end: new Date(baseMs).toISOString(),
            expected_signal: null,
          },
        ],
      };
    }

    case 'benign_forgotten_password': {
      // Two failed logins then a successful login from the same device and home city
      const events: IngestEvent[] = [
        {
          event_id: rng.uuid(),
          type: 'login_failed',
          timestamp: new Date(baseMs).toISOString(),
          external_uid: user,
          session_id: 'sess-fp-1',
          device_id: 'dev-fp-home',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'login_failed',
          timestamp: new Date(baseMs + 10_000).toISOString(),
          external_uid: user,
          session_id: 'sess-fp-1',
          device_id: 'dev-fp-home',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        {
          event_id: rng.uuid(),
          type: 'login_success',
          timestamp: new Date(baseMs + 25_000).toISOString(),
          external_uid: user,
          session_id: 'sess-fp-1',
          device_id: 'dev-fp-home',
          status: 'ok',
          source: 'sdk',
        },
      ];
      return {
        transmissions: [{ debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'benign_forgotten_password',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 25_000).toISOString(),
            expected_signal: null,
          },
        ],
      };
    }

    case 'impossible_travel': {
      // Pune -> London in 30 minutes (~7160 km / 0.5h = 14320 km/h > 800 km/h)
      return {
        transmissions: [
          {
            debugIp: '203.0.113.10',
            userAgent: DEFAULT_UA,
            delayMs: 100,
            events: [
              {
                event_id: rng.uuid(),
                type: 'login_success',
                timestamp: new Date(baseMs - 30 * 60_000).toISOString(),
                external_uid: user,
                session_id: 'sess-it-1',
                device_id: 'dev-it-1',
                status: 'ok',
                source: 'sdk',
              },
            ],
          },
          {
            debugIp: '198.51.100.10',
            userAgent: DEFAULT_UA,
            delayMs: 100,
            events: [
              {
                event_id: rng.uuid(),
                type: 'login_success',
                timestamp: new Date(baseMs).toISOString(),
                external_uid: user,
                session_id: 'sess-it-2',
                device_id: 'dev-it-2',
                status: 'ok',
                source: 'sdk',
              },
            ],
          },
        ],
        labels: [
          {
            scenario: 'impossible_travel',
            user,
            start: new Date(baseMs - 30 * 60_000).toISOString(),
            end: new Date(baseMs).toISOString(),
            expected_signal: 'impossible_travel',
          },
        ],
      };
    }

    case 'new_country': {
      // Build 21 historical events across 3 distinct days in Pune (IN), then login from London (GB)
      const histEvents: IngestEvent[] = [];
      for (let d = 3; d >= 1; d -= 1) {
        for (let k = 0; k < 7; k += 1) {
          histEvents.push({
            event_id: rng.uuid(),
            type: k === 0 ? 'login_success' : 'resource_access',
            timestamp: new Date(baseMs - d * 86_400_000 + k * 60_000).toISOString(),
            external_uid: user,
            session_id: `sess-nc-d${String(d)}`,
            device_id: 'dev-nc-home',
            resource: `course1/item-${String(k)}`,
            status: 'ok',
            source: 'sdk',
          });
        }
      }
      const newCountryEv: IngestEvent = {
        event_id: rng.uuid(),
        type: 'login_success',
        timestamp: new Date(baseMs).toISOString(),
        external_uid: user,
        session_id: 'sess-nc-gb',
        device_id: 'dev-nc-home',
        status: 'ok',
        source: 'sdk',
      };
      return {
        transmissions: [
          { debugIp: '203.0.113.10', userAgent: DEFAULT_UA, delayMs: 100, events: histEvents },
          { debugIp: '198.51.100.10', userAgent: DEFAULT_UA, delayMs: 100, events: [newCountryEv] },
        ],
        labels: [
          {
            scenario: 'new_country',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs).toISOString(),
            expected_signal: 'new_country',
          },
        ],
      };
    }

    case 'credential_stuffing': {
      // Single attacker IP sending 5 failed logins for 5 distinct hashed identifiers
      const events: IngestEvent[] = Array.from({ length: 5 }, (_, idx) => ({
        event_id: rng.uuid(),
        type: 'login_failed',
        timestamp: new Date(baseMs + idx * 15_000).toISOString(),
        ...(idx === 4 ? { external_uid: user } : {}),
        session_id: `sess-cs-${String(idx)}`,
        device_id: 'dev-cs-bot',
        status: 'failed',
        error_code: 'auth/wrong-password',
        meta: { identifier_hash: String(idx + 1).padStart(16, '0') },
        source: 'sdk',
      }));
      return {
        transmissions: [{ debugIp: '198.51.100.11', userAgent: DEFAULT_UA, delayMs: 100, events }],
        labels: [
          {
            scenario: 'credential_stuffing',
            user,
            start: new Date(baseMs).toISOString(),
            end: new Date(baseMs + 60_000).toISOString(),
            expected_signal: 'credential_stuffing',
          },
        ],
      };
    }
  }
}
