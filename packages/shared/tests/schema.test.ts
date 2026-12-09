import { describe, expect, it } from 'vitest';
import {
  createIngestBatchSchema,
  createIngestEventSchema,
  DEFAULT_PROJECT_SETTINGS,
  ProjectSettingsSchema,
  riskStatusFromScore,
} from '../src/index.js';

const FIXED_NOW = new Date('2026-12-10T10:00:00.000Z');
const EventSchema = createIngestEventSchema(() => FIXED_NOW);
const BatchSchema = createIngestBatchSchema(() => FIXED_NOW);

function baseSdkEvent(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    event_id: '550e8400-e29b-41d4-a716-446655440000',
    type: 'login_success',
    timestamp: '2026-12-10T10:00:00.000Z',
    external_uid: 'user-alice',
    session_id: 'sess-001',
    device_id: 'dev-001',
    status: 'ok',
    source: 'sdk',
    sdk_version: '0.1.0',
    ...overrides,
  };
}

describe('@watchtower/shared event schema', () => {
  it('accepts valid SDK and REST events', () => {
    const loginResult = EventSchema.safeParse(baseSdkEvent());
    expect(loginResult.success).toBe(true);

    const contentResult = EventSchema.safeParse(
      baseSdkEvent({
        type: 'content_play',
        resource: 'course42/video7',
        meta: { position_seconds: 12 },
      }),
    );
    expect(contentResult.success).toBe(true);

    const failedWithoutUid = EventSchema.safeParse({
      event_id: '550e8400-e29b-41d4-a716-446655440001',
      type: 'login_failed',
      timestamp: '2026-12-10T09:59:00.000Z',
      session_id: 'sess-001',
      device_id: 'dev-001',
      status: 'failed',
      error_code: 'auth/user-not-found',
      meta: { identifier_hash: '0123456789abcdef' },
      source: 'sdk',
    });
    expect(failedWithoutUid.success).toBe(true);

    const restSegment = EventSchema.safeParse({
      event_id: '550e8400-e29b-41d4-a716-446655440002',
      type: 'segment_request',
      timestamp: '2026-12-10T09:59:30Z',
      external_uid: 'user-bob',
      resource: 'course42/video1',
      meta: { segment: 3, segment_seconds: 10, bytes: 512000 },
      source: 'rest',
    });
    expect(restSegment.success).toBe(true);
  });

  it('rejects missing required fields and invalid event type', () => {
    const missingType = EventSchema.safeParse(baseSdkEvent({ type: undefined }));
    expect(missingType.success).toBe(false);

    const badType = EventSchema.safeParse(baseSdkEvent({ type: 'unknown_event' }));
    expect(badType.success).toBe(false);

    const missingUid = EventSchema.safeParse(baseSdkEvent({ external_uid: undefined }));
    expect(missingUid.success).toBe(false);

    const missingSdkSession = EventSchema.safeParse(baseSdkEvent({ session_id: undefined }));
    expect(missingSdkSession.success).toBe(false);

    const missingSdkDevice = EventSchema.safeParse(baseSdkEvent({ device_id: undefined }));
    expect(missingSdkDevice.success).toBe(false);

    const missingResource = EventSchema.safeParse(
      baseSdkEvent({ type: 'resource_access', resource: undefined }),
    );
    expect(missingResource.success).toBe(false);
  });

  it('rejects non-UTC timestamps and timestamps more than 24 hours in the future', () => {
    const nonUtc = EventSchema.safeParse(baseSdkEvent({ timestamp: '2026-12-10T10:00:00+05:30' }));
    expect(nonUtc.success).toBe(false);

    const within24h = EventSchema.safeParse(
      baseSdkEvent({ timestamp: '2026-12-11T10:00:00.000Z' }),
    );
    expect(within24h.success).toBe(true);

    const over24h = EventSchema.safeParse(baseSdkEvent({ timestamp: '2026-12-11T10:00:01.000Z' }));
    expect(over24h.success).toBe(false);
  });

  it('rejects meta larger than 2 KB', () => {
    const oversized = EventSchema.safeParse(baseSdkEvent({ meta: { blob: 'x'.repeat(2049) } }));
    expect(oversized.success).toBe(false);
  });

  it('enforces batch bounds (1 to 100 events)', () => {
    expect(BatchSchema.safeParse({ events: [] }).success).toBe(false);
    expect(BatchSchema.safeParse({ events: [baseSdkEvent()] }).success).toBe(true);

    const tooMany = Array.from({ length: 101 }, (_, idx) =>
      baseSdkEvent({ event_id: `550e8400-e29b-41d4-a716-44665544${String(idx).padStart(4, '0')}` }),
    );
    expect(BatchSchema.safeParse({ events: tooMany }).success).toBe(false);
  });
});

describe('@watchtower/shared settings and risk bands', () => {
  it('provides expected PRD default thresholds and privacy settings', () => {
    expect(DEFAULT_PROJECT_SETTINGS.thresholds.r1_repeated_failed_logins.count).toBe(5);
    expect(DEFAULT_PROJECT_SETTINGS.thresholds.r4_compromise_chain.probability).toBe(0.85);
    expect(DEFAULT_PROJECT_SETTINGS.thresholds.risk_half_life_minutes).toBe(60);
    expect(DEFAULT_PROJECT_SETTINGS.privacy.store_raw_ip).toBe(false);
    expect(DEFAULT_PROJECT_SETTINGS.privacy.raw_ip_retention_days).toBe(30);
    expect(DEFAULT_PROJECT_SETTINGS.privacy.event_retention_days).toBe(90);

    const custom = ProjectSettingsSchema.parse({
      privacy: { store_raw_ip: true },
    });
    expect(custom.privacy.store_raw_ip).toBe(true);
    expect(custom.privacy.event_retention_days).toBe(90);
  });

  it('maps risk scores to exact status bands', () => {
    expect(riskStatusFromScore(0)).toBe('ACTIVE');
    expect(riskStatusFromScore(29)).toBe('ACTIVE');
    expect(riskStatusFromScore(30)).toBe('SUSPICIOUS');
    expect(riskStatusFromScore(69)).toBe('SUSPICIOUS');
    expect(riskStatusFromScore(70)).toBe('CRITICAL');
    expect(riskStatusFromScore(100)).toBe('CRITICAL');
  });
});
