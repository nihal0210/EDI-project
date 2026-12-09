import { describe, expect, it } from 'vitest';
import { getSimulatorName } from '../src/index.js';

describe('@watchtower/simulator', () => {
  it('returns simulator package name', () => {
    expect(getSimulatorName()).toBe('@watchtower/simulator@0.1.0');
  });
});
