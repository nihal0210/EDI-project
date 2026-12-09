import { describe, expect, it } from 'vitest';
import { getExtensionInfo } from '../src/index.js';

describe('@watchtower/firebase-ext', () => {
  it('returns extension identity', () => {
    expect(getExtensionInfo()).toBe('@watchtower/firebase-ext@0.1.0');
  });
});
