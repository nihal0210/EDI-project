import { describe, expect, it } from 'vitest';
import { buildMixedEvaluationSuite } from '../src/eval/runEval.js';

describe('Phase 13 Evaluation Harness', () => {
  it('builds a deterministic mixed suite with >=70% benign events and all attack + hard-negative scenarios', () => {
    const fixedBaseMs = Date.parse('2026-12-10T10:00:00.000Z');
    const suite = buildMixedEvaluationSuite(101, fixedBaseMs);

    expect(suite.benignEventShare).toBeGreaterThanOrEqual(0.7);
    expect(suite.benignEventCount).toBeGreaterThan(300);
    expect(suite.attackEventCount).toBeGreaterThan(80);

    const scenarioNames = new Set(suite.labels.map((l) => l.scenario));
    expect(scenarioNames.has('normal_day')).toBe(true);
    expect(scenarioNames.has('benign_two_devices_home')).toBe(true);
    expect(scenarioNames.has('benign_travel')).toBe(true);
    expect(scenarioNames.has('benign_forgotten_password')).toBe(true);
    expect(scenarioNames.has('brute_force')).toBe(true);
    expect(scenarioNames.has('compromise_chain')).toBe(true);
    expect(scenarioNames.has('account_sharing')).toBe(true);
    expect(scenarioNames.has('scraping_realtime_exceeded')).toBe(true);
    expect(scenarioNames.has('impossible_travel')).toBe(true);
    expect(scenarioNames.has('credential_stuffing')).toBe(true);
  });
});
