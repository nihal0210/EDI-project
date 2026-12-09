import { DEFAULT_PROJECT_SETTINGS, IngestEventSchema } from './index.js';

const validSample = {
  event_id: '550e8400-e29b-41d4-a716-446655440000',
  type: 'login_success',
  timestamp: new Date().toISOString(),
  external_uid: 'alice',
  session_id: 'sess-1',
  device_id: 'dev-1',
  status: 'ok',
  source: 'sdk',
};

const invalidSample = {
  event_id: 'not-a-uuid',
  type: 'bad_type',
  timestamp: 'not-utc',
  source: 'sdk',
};

const validParsed = IngestEventSchema.safeParse(validSample);
const invalidParsed = IngestEventSchema.safeParse(invalidSample);

console.log(
  JSON.stringify(
    {
      validSuccess: validParsed.success,
      invalidSuccess: invalidParsed.success,
      invalidIssueCount: invalidParsed.success ? 0 : invalidParsed.error.issues.length,
      r1Threshold: DEFAULT_PROJECT_SETTINGS.thresholds.r1_repeated_failed_logins.count,
      privacyStoreRawIp: DEFAULT_PROJECT_SETTINGS.privacy.store_raw_ip,
    },
    null,
    2,
  ),
);
