import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { getNodeVisualSpec, RISK_COLORS } from '../src/lib/graphStyles.js';

function collectSourceFiles(dir: string): string[] {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectSourceFiles(full));
    } else if (entry.name.endsWith('.ts') || entry.name.endsWith('.tsx')) {
      files.push(full);
    }
  }
  return files;
}

describe('Dashboard visual encoding & zero-mock discipline', () => {
  it('maps risk states and entity types to exact Section 11 colors and shapes', () => {
    expect(RISK_COLORS).toEqual({
      ACTIVE: '#14b8a6',
      SUSPICIOUS: '#f59e0b',
      CRITICAL: '#dc2626',
    });

    const activeUser = getNodeVisualSpec({ type: 'USER', risk: 12, status: 'ACTIVE' });
    expect(activeUser).toEqual({ color: '#14b8a6', shape: 'ellipse', size: 40 });

    const suspiciousUser = getNodeVisualSpec({ type: 'USER', risk: 45, status: 'SUSPICIOUS' });
    expect(suspiciousUser).toEqual({ color: '#f59e0b', shape: 'ellipse', size: 40 });

    const criticalUser = getNodeVisualSpec({ type: 'USER', risk: 88, status: 'CRITICAL' });
    expect(criticalUser).toEqual({ color: '#dc2626', shape: 'ellipse', size: 40 });

    expect(getNodeVisualSpec({ type: 'SESSION' }).shape).toBe('ellipse');
    expect(getNodeVisualSpec({ type: 'SESSION' }).size).toBeLessThan(activeUser.size);
    expect(getNodeVisualSpec({ type: 'DEVICE' }).shape).toBe('round-rectangle');
    expect(getNodeVisualSpec({ type: 'IP' }).shape).toBe('diamond');
    expect(getNodeVisualSpec({ type: 'RESOURCE' }).shape).toBe('rectangle');
    expect(getNodeVisualSpec({ type: 'SERVER' }).shape).toBe('hexagon');
  });

  it('contains zero mock, stub, or fake telemetry data in apps/dashboard/src', () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const srcDir = path.resolve(testDir, '../src');
    const files = collectSourceFiles(srcDir);
    expect(files.length).toBeGreaterThan(5);

    const forbiddenPatterns = [
      /\bmockData\b/i,
      /\bfakeData\b/i,
      /\bdummyData\b/i,
      /\bhardcodedUsers\b/i,
      /http:\/\/mock/i,
    ];

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      for (const pattern of forbiddenPatterns) {
        expect(content, `${file} matched forbidden pattern ${pattern.source}`).not.toMatch(pattern);
      }
    }
  });
});
