import { getDashboardName } from './index.js';
import { getNodeVisualSpec } from './lib/graphStyles.js';

function main(): void {
  const sampleSpecs = [
    getNodeVisualSpec({ type: 'USER', risk: 10, status: 'ACTIVE' }),
    getNodeVisualSpec({ type: 'USER', risk: 45, status: 'SUSPICIOUS' }),
    getNodeVisualSpec({ type: 'USER', risk: 85, status: 'CRITICAL' }),
    getNodeVisualSpec({ type: 'DEVICE' }),
    getNodeVisualSpec({ type: 'IP' }),
    getNodeVisualSpec({ type: 'RESOURCE' }),
    getNodeVisualSpec({ type: 'SERVER' }),
  ];

  console.log(
    JSON.stringify(
      {
        package: getDashboardName(),
        visualSpecs: sampleSpecs,
      },
      null,
      2,
    ),
  );
}

main();
