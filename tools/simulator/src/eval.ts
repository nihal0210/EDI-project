import type { ScenarioLabel } from './scenarios.js';

export interface EvaluatedAlertRecord {
  id: string;
  external_uid: string | null;
  rule_or_detector: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  signals: string[];
  created_at: string;
  user_risk_at_eval?: number;
}

export interface DetectorMetrics {
  detector_or_signal: string;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  mean_delay_ms: number | null;
  max_delay_ms: number | null;
}

export interface EvaluationSummary {
  total_labels: number;
  positive_labels: number;
  negative_labels: number;
  benign_event_share: number;
  hard_negative_critical_alerts: number;
  per_detector: DetectorMetrics[];
  overall: {
    tp: number;
    fp: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
  };
}

function roundMetric(val: number): number {
  return Math.round(val * 10_000) / 10_000;
}

function computePrf(
  tp: number,
  fp: number,
  fn: number,
): {
  precision: number;
  recall: number;
  f1: number;
} {
  const precision = tp + fp > 0 ? roundMetric(tp / (tp + fp)) : 1;
  const recall = tp + fn > 0 ? roundMetric(tp / (tp + fn)) : 1;
  const f1 =
    precision + recall > 0 ? roundMetric((2 * precision * recall) / (precision + recall)) : 0;
  return { precision, recall, f1 };
}

/**
 * Scores alerts against ground-truth simulator labels per PRD Section 13:
 * An alert matches a positive attack label if it is for the same user, contains the
 * expected signal type, and was created between `start` and `end + 2 minutes`.
 */
export function evaluateAlertsAgainstLabels(options: {
  labels: readonly ScenarioLabel[];
  alerts: readonly EvaluatedAlertRecord[];
  benignEventShare?: number;
  activeSignalsForConfig?: ReadonlySet<string>;
}): EvaluationSummary {
  const { labels, alerts, activeSignalsForConfig } = options;
  const matchGraceMs = 120_000;

  const positiveLabels = labels.filter((l): l is ScenarioLabel & { expected_signal: string } => {
    if (!l.expected_signal) return false;
    if (activeSignalsForConfig && !activeSignalsForConfig.has(l.expected_signal)) return false;
    return true;
  });
  const negativeLabels = labels.filter((l) => l.expected_signal === null);

  const statsMap = new Map<string, { tp: number; fp: number; fn: number; delaysMs: number[] }>();
  const ensureStat = (signal: string) => {
    let entry = statsMap.get(signal);
    if (!entry) {
      entry = { tp: 0, fp: 0, fn: 0, delaysMs: [] };
      statsMap.set(signal, entry);
    }
    return entry;
  };

  const consumedAlertIds = new Set<string>();

  for (const label of positiveLabels) {
    const startMs = Date.parse(label.start);
    const endWindowMs = Date.parse(label.end) + matchGraceMs;
    const stat = ensureStat(label.expected_signal);

    const matchingAlerts = alerts
      .filter((a) => {
        if (a.external_uid !== label.user) return false;
        if (!a.signals.includes(label.expected_signal)) return false;
        const createdMs = Date.parse(a.created_at);
        return createdMs >= startMs && createdMs <= endWindowMs;
      })
      .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));

    const firstMatch = matchingAlerts[0];
    if (firstMatch) {
      stat.tp += 1;
      consumedAlertIds.add(firstMatch.id);
      const delayMs = Math.max(0, Date.parse(firstMatch.created_at) - Date.parse(label.end));
      stat.delaysMs.push(delayMs);
    } else {
      stat.fn += 1;
    }
  }

  const benignUsers = new Set(negativeLabels.map((l) => l.user));
  const hardNegUsers = new Set(
    negativeLabels.filter((l) => l.scenario.startsWith('benign_')).map((l) => l.user),
  );
  let hardNegativeCriticalAlerts = 0;

  for (const alert of alerts) {
    if (consumedAlertIds.has(alert.id)) continue;
    const isBenignAlert = alert.external_uid !== null && benignUsers.has(alert.external_uid);
    if (!isBenignAlert) continue;

    if (
      alert.external_uid !== null &&
      hardNegUsers.has(alert.external_uid) &&
      alert.severity === 'critical'
    ) {
      hardNegativeCriticalAlerts += 1;
    }

    const primarySignal = alert.signals[0] ?? alert.rule_or_detector;
    const stat = ensureStat(primarySignal);
    stat.fp += 1;
  }

  let totalTp = 0;
  let totalFp = 0;
  let totalFn = 0;

  const perDetector: DetectorMetrics[] = [...statsMap.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([signal, st]) => {
      totalTp += st.tp;
      totalFp += st.fp;
      totalFn += st.fn;
      const prf = computePrf(st.tp, st.fp, st.fn);
      const meanDelay =
        st.delaysMs.length > 0
          ? Math.round(st.delaysMs.reduce((acc, v) => acc + v, 0) / st.delaysMs.length)
          : null;
      const maxDelay = st.delaysMs.length > 0 ? Math.max(...st.delaysMs) : null;

      return {
        detector_or_signal: signal,
        tp: st.tp,
        fp: st.fp,
        fn: st.fn,
        precision: prf.precision,
        recall: prf.recall,
        f1: prf.f1,
        mean_delay_ms: meanDelay,
        max_delay_ms: maxDelay,
      };
    });

  const overallPrf = computePrf(totalTp, totalFp, totalFn);

  return {
    total_labels: labels.length,
    positive_labels: positiveLabels.length,
    negative_labels: negativeLabels.length,
    benign_event_share: roundMetric(options.benignEventShare ?? 0),
    hard_negative_critical_alerts: hardNegativeCriticalAlerts,
    per_detector: perDetector,
    overall: {
      tp: totalTp,
      fp: totalFp,
      fn: totalFn,
      ...overallPrf,
    },
  };
}
