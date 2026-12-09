import { describe, expect, it } from 'vitest';
import { getSdkInfo } from '../src/index.js';

describe('@watchtower/sdk', () => {
  it('returns SDK identity using @watchtower/shared', () => {
    expect(getSdkInfo()).toBe('@watchtower/sdk@0.1.0');
  });
});
