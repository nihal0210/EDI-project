import { runSimulator } from './runner.js';
import type { SimulatorScenarioName } from './scenarios.js';

function getArg(args: readonly string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const scenario = (getArg(args, '--scenario') ?? 'normal_day') as SimulatorScenarioName;
  const apiKey = getArg(args, '--key') ?? process.env['WATCHTOWER_PK'] ?? '';
  const apiUrl = getArg(args, '--url') ?? process.env['WATCHTOWER_URL'] ?? 'http://localhost:3000';
  const speed = Number.parseInt(getArg(args, '--speed') ?? '100', 10);
  const seed = Number.parseInt(getArg(args, '--seed') ?? '1', 10);
  const labelsPath = getArg(args, '--labels');

  if (!apiKey) {
    throw new Error('API key is required via --key or WATCHTOWER_PK');
  }

  const report = await runSimulator({
    apiUrl,
    apiKey,
    scenario,
    seed,
    speed,
    labelsPath,
  });

  console.log(JSON.stringify(report, null, 2));
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
