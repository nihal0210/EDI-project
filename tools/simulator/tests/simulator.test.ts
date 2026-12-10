import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateScenario, runSimulator } from '../src/index.js';

describe('@watchtower/simulator', () => {
  it('generates identical events for the same seed and writes labels JSONL', async () => {
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');
    const a = generateScenario({ scenario: 'compromise_chain', seed: 99, baseTimeMs: baseMs });
    const b = generateScenario({ scenario: 'compromise_chain', seed: 99, baseTimeMs: baseMs });
    expect(a).toEqual(b);
    expect(a.labels[0]?.expected_signal).toBe('compromise_chain');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wt-sim-'));
    const labelsPath = path.join(tmpDir, 'labels.jsonl');
    const posted: unknown[] = [];

    try {
      const report = await runSimulator({
        apiUrl: 'http://localhost:3000',
        apiKey: 'pk_sim_test',
        scenario: 'brute_force',
        seed: 7,
        speed: 100,
        baseTimeMs: baseMs,
        labelsPath,
        fetchFn: (_url, init) => {
          if (typeof init?.body === 'string') {
            posted.push(JSON.parse(init.body));
          }
          return Promise.resolve(
            new Response(JSON.stringify({ accepted: 6, duplicates: 0, rejected: [] }), {
              status: 200,
            }),
          );
        },
      });

      expect(report.accepted).toBe(6);
      expect(report.labelsWritten).toBe(1);
      const written = fs.readFileSync(labelsPath, 'utf8').trim();
      const label = JSON.parse(written) as { scenario: string; expected_signal: string };
      expect(label.scenario).toBe('brute_force');
      expect(label.expected_signal).toBe('repeated_failed_logins');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('generates deterministic Phase 8 content-protection scenarios and hard negatives', () => {
    const baseMs = Date.parse('2026-12-10T10:00:00.000Z');
    const scenarios = [
      ['account_sharing', 'account_sharing_suspected'],
      ['device_hopping', 'account_sharing_suspected'],
      ['scraping_realtime_exceeded', 'faster_than_realtime'],
      ['sequential_sweep', 'sequential_sweep'],
      ['bot_user_agent', 'automation_user_agent'],
      ['benign_two_devices_home', null],
      ['benign_travel', null],
      ['impossible_travel', 'impossible_travel'],
      ['new_country', 'new_country'],
      ['credential_stuffing', 'credential_stuffing'],
    ] as const;

    for (const [scenario, expectedSignal] of scenarios) {
      const gen = generateScenario({ scenario, seed: 42, baseTimeMs: baseMs });
      expect(gen.transmissions.length).toBeGreaterThan(0);
      expect(gen.labels[0]?.expected_signal).toBe(expectedSignal);
    }
  });
});
