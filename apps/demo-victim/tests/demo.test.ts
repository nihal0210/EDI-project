import { describe, expect, it } from 'vitest';
import { DEFAULT_DEMO_USERS } from '../src/seed.js';

describe('@watchtower/demo-victim configuration', () => {
  it('defines the five required seeded users (alice, bob, carol, dave, eve)', () => {
    expect(DEFAULT_DEMO_USERS.map((u) => u.uid)).toEqual(['alice', 'bob', 'carol', 'dave', 'eve']);
    expect(DEFAULT_DEMO_USERS.every((u) => u.email.endsWith('@demo.test'))).toBe(true);
  });
});
