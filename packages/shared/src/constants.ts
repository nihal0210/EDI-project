export const WATCHTOWER_VERSION = '0.1.0';

export function getPackageIdentity(): string {
  return `@watchtower/shared@${WATCHTOWER_VERSION}`;
}

export const MAX_EVENT_META_BYTES = 2048;
export const MAX_EVENT_BATCH_SIZE = 100;
export const MAX_INGEST_PAYLOAD_BYTES = 262_144; // 256 KB
export const MAX_FUTURE_TIMESTAMP_MS = 24 * 60 * 60 * 1000;

export const RISK_BAND_THRESHOLDS = {
  SUSPICIOUS_MIN: 30,
  CRITICAL_MIN: 70,
} as const;

export const RISK_STATUS_COLORS = {
  ACTIVE: '#14b8a6',
  SUSPICIOUS: '#f59e0b',
  CRITICAL: '#dc2626',
} as const;
