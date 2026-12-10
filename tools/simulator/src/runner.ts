import fs from 'node:fs';
import {
  generateScenario,
  type GeneratedScenario,
  type SimulatorScenarioName,
} from './scenarios.js';

export interface RunSimulatorOptions {
  apiUrl: string;
  apiKey: string;
  scenario: SimulatorScenarioName;
  seed: number;
  speed?: number;
  labelsPath?: string;
  baseTimeMs?: number;
  targetUser?: string;
  fetchFn?: typeof fetch;
}

export interface SimulatorRunReport {
  scenario: SimulatorScenarioName;
  seed: number;
  batchesSent: number;
  accepted: number;
  duplicates: number;
  rejected: number;
  labelsWritten: number;
}

export async function runSimulator(options: RunSimulatorOptions): Promise<SimulatorRunReport> {
  const generated: GeneratedScenario = generateScenario({
    scenario: options.scenario,
    seed: options.seed,
    baseTimeMs: options.baseTimeMs,
    targetUser: options.targetUser,
  });

  if (options.labelsPath) {
    const jsonl = generated.labels.map((l) => JSON.stringify(l)).join('\n');
    fs.writeFileSync(options.labelsPath, jsonl.length > 0 ? `${jsonl}\n` : '', 'utf8');
  }

  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
  const speed = Math.max(1, options.speed ?? 100);
  const baseUrl = options.apiUrl.replace(/\/$/, '');

  let accepted = 0;
  let duplicates = 0;
  let rejected = 0;

  for (const tx of generated.transmissions) {
    const res = await fetchFn(`${baseUrl}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${options.apiKey}`,
        'x-debug-ip': tx.debugIp,
        'user-agent': tx.userAgent,
      },
      body: JSON.stringify({ events: tx.events }),
    });

    if (!res.ok) {
      throw new Error(`Simulator ingest request failed with HTTP ${String(res.status)}`);
    }

    const body = (await res.json()) as {
      accepted: number;
      duplicates: number;
      rejected: unknown[];
    };
    accepted += body.accepted;
    duplicates += body.duplicates;
    rejected += body.rejected.length;

    const sleepMs = Math.floor(tx.delayMs / speed);
    if (sleepMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, sleepMs));
    }
  }

  return {
    scenario: options.scenario,
    seed: options.seed,
    batchesSent: generated.transmissions.length,
    accepted,
    duplicates,
    rejected,
    labelsWritten: generated.labels.length,
  };
}
