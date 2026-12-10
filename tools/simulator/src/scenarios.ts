import type { IngestEvent } from '@watchtower/shared';

export type SimulatorScenarioName =
  'normal_day' | 'brute_force' | 'compromise_chain' | 'rapid_logins' | 'multi_ip' | 'burst';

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
  }
}
