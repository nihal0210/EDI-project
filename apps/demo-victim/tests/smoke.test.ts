import { describe, expect, it } from 'vitest';
import { getDemoVictimName } from '../src/index.js';

describe('@watchtower/demo-victim', () => {
  it('returns demo victim package name', () => {
    expect(getDemoVictimName()).toBe('@watchtower/demo-victim@0.1.0');
  });
});
