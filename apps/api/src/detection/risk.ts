import { riskStatusFromScore, type AlertSeverity, type RiskStatus } from '@watchtower/shared';
import type { RiskReason, SignalRow } from '../db/index.js';

export interface RiskSignalInput {
  detector: string;
  signal_type: string;
  probability: number;
  created_at: Date;
  evidence?: Record<string, unknown>;
  summary?: string;
}

export interface RiskEvaluation {
  score: number;
  status: RiskStatus;
  as_of: string;
  reasons: RiskReason[];
}

export interface RiskFusionOptions {
  halfLifeMinutes?: number;
  maxAgeMinutes?: number;
}

function summarizeSignal(sig: RiskSignalInput): string {
  if (sig.summary && sig.summary.length > 0) {
    return sig.summary;
  }
  const evSummary = sig.evidence?.['summary'];
  if (typeof evSummary === 'string' && evSummary.length > 0) {
    return evSummary;
  }
  return `${sig.signal_type} (${sig.detector})`;
}

/**
 * Pure risk fusion formula (PRD Section 9.8).
 * Active signals: created_at <= asOf and age <= maxAgeMinutes (default 360 min / 6h).
 * q = p * 2^(-age_minutes / half_life_minutes)
 * combined = 1 - prod(1 - q)
 * score = round(100 * combined), halves rounded up.
 */
export function computeUserRisk(
  signals: readonly (RiskSignalInput | SignalRow)[],
  asOf: Date,
  options: RiskFusionOptions = {},
): RiskEvaluation {
  const halfLifeMinutes = options.halfLifeMinutes ?? 60;
  const maxAgeMinutes = options.maxAgeMinutes ?? 360;
  const asOfMs = asOf.getTime();
  const maxAgeMs = maxAgeMinutes * 60_000;

  let complementProduct = 1;
  const reasons: RiskReason[] = [];

  for (const sig of signals) {
    const createdMs = sig.created_at.getTime();
    if (createdMs > asOfMs) continue;
    const ageMs = asOfMs - createdMs;
    if (ageMs > maxAgeMs) continue;

    const ageMinutes = ageMs / 60_000;
    const q = sig.probability * Math.pow(2, -ageMinutes / halfLifeMinutes);
    complementProduct *= 1 - q;

    reasons.push({
      signal: sig.signal_type,
      detector: sig.detector,
      probability: sig.probability,
      decayed_probability: Math.round(q * 1_000_000) / 1_000_000,
      summary: summarizeSignal(sig),
    });
  }

  reasons.sort((a, b) => b.decayed_probability - a.decayed_probability);

  const combined = 1 - complementProduct;
  const score = Math.min(100, Math.max(0, Math.round(100 * combined)));
  const status = riskStatusFromScore(score);

  return {
    score,
    status,
    as_of: asOf.toISOString(),
    reasons,
  };
}

export function severityFromRiskAndSignal(score: number, signalProbability: number): AlertSeverity {
  if (score >= 70 || signalProbability >= 0.8) return 'critical';
  if (score >= 50 || signalProbability >= 0.55) return 'high';
  if (score >= 30 || signalProbability >= 0.3) return 'medium';
  return 'low';
}
