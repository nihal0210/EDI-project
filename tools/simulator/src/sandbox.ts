import { generateScenario } from './index.js';

const bf = generateScenario({
  scenario: 'brute_force',
  seed: 7,
  baseTimeMs: Date.parse('2026-12-10T10:00:00.000Z'),
});
const cc = generateScenario({
  scenario: 'compromise_chain',
  seed: 7,
  baseTimeMs: Date.parse('2026-12-10T10:00:00.000Z'),
});

console.log(
  JSON.stringify(
    {
      bruteForceEvents: bf.transmissions[0]?.events.length ?? 0,
      bruteForceLabel: bf.labels[0],
      compromiseChainEvents: cc.transmissions[0]?.events.length ?? 0,
      compromiseChainLabel: cc.labels[0],
    },
    null,
    2,
  ),
);
