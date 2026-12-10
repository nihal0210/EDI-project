import type { SuggestedAction } from '@watchtower/shared';
import type { SignalRow } from '../db/index.js';

const ACTION_RANK: Record<SuggestedAction, number> = {
  none: 0,
  warn: 1,
  challenge: 2,
  limit: 3,
};

const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

function strongerAction(a: SuggestedAction, b: SuggestedAction): SuggestedAction {
  return ACTION_RANK[a] >= ACTION_RANK[b] ? a : b;
}

/**
 * Maps risk score and 7-day account sharing history to an advisory suggested action (PRD Section 9.9).
 */
export function computeSuggestedAction(
  score: number,
  signals: readonly Pick<SignalRow, 'signal_type' | 'created_at'>[] = [],
  asOf: Date = new Date(),
): SuggestedAction {
  let baseAction: SuggestedAction = 'none';
  if (score >= 70) {
    baseAction = 'limit';
  } else if (score >= 50) {
    baseAction = 'challenge';
  } else if (score >= 30) {
    baseAction = 'warn';
  }

  const cutoffMs = asOf.getTime() - SEVEN_DAYS_MS;
  const sharingCount7d = signals.filter(
    (s) =>
      s.signal_type === 'account_sharing_suspected' &&
      s.created_at.getTime() >= cutoffMs &&
      s.created_at.getTime() <= asOf.getTime(),
  ).length;

  let sharingAction: SuggestedAction = 'none';
  if (sharingCount7d >= 3) {
    sharingAction = 'limit';
  } else if (sharingCount7d === 2) {
    sharingAction = 'challenge';
  } else if (sharingCount7d === 1) {
    sharingAction = 'warn';
  }

  return strongerAction(baseAction, sharingAction);
}
