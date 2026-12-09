import { describe, expect, it } from 'vitest';
import { getApiServiceName } from '../src/index.js';

describe('@watchtower/api', () => {
  it('returns API service name', () => {
    expect(getApiServiceName()).toBe('@watchtower/api@0.1.0');
  });
});
