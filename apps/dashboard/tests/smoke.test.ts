import { describe, expect, it } from 'vitest';
import { getDashboardName } from '../src/index.js';

describe('@watchtower/dashboard', () => {
  it('returns dashboard package name', () => {
    expect(getDashboardName()).toBe('@watchtower/dashboard@0.1.0');
  });
});
