import type { Redis } from 'ioredis';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAtMs: number;
}

export interface RateLimiter {
  check(keyId: string, limit: number, windowSeconds: number): Promise<RateLimitResult>;
}

export class InMemoryRateLimiter implements RateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAtMs: number }>();

  public constructor(private readonly nowFn: () => number = () => Date.now()) {}

  public check(keyId: string, limit: number, windowSeconds: number): Promise<RateLimitResult> {
    const now = this.nowFn();
    const windowMs = windowSeconds * 1000;
    const existing = this.buckets.get(keyId);

    if (!existing || now >= existing.resetAtMs) {
      const resetAtMs = now + windowMs;
      this.buckets.set(keyId, { count: 1, resetAtMs });
      return Promise.resolve({
        allowed: true,
        remaining: Math.max(0, limit - 1),
        resetAtMs,
      });
    }

    existing.count += 1;
    return Promise.resolve({
      allowed: existing.count <= limit,
      remaining: Math.max(0, limit - existing.count),
      resetAtMs: existing.resetAtMs,
    });
  }
}

export class RedisRateLimiter implements RateLimiter {
  public constructor(private readonly redis: Redis) {}

  public async check(
    keyId: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const redisKey = `wt:rl:${keyId}`;
    const count = await this.redis.incr(redisKey);
    if (count === 1) {
      await this.redis.expire(redisKey, windowSeconds);
    }
    let ttlSeconds = await this.redis.ttl(redisKey);
    if (ttlSeconds < 0) {
      await this.redis.expire(redisKey, windowSeconds);
      ttlSeconds = windowSeconds;
    }

    return {
      allowed: count <= limit,
      remaining: Math.max(0, limit - count),
      resetAtMs: Date.now() + ttlSeconds * 1000,
    };
  }
}
