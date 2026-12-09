import { describe, expect, it } from 'vitest';
import { getPackageIdentity, WATCHTOWER_VERSION } from '../src/index.js';

describe('@watchtower/shared', () => {
  it('exposes the package version and identity', () => {
    expect(WATCHTOWER_VERSION).toBe('0.1.0');
    expect(getPackageIdentity()).toBe('@watchtower/shared@0.1.0');
  });
});
