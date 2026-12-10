import type { Redis } from 'ioredis';
import type { Pool } from 'pg';

export interface HealthChecker {
  checkDatabase(): Promise<boolean>;
  checkRedis(): Promise<boolean>;
  checkMlService(): Promise<boolean>;
}

export class StaticHealthChecker implements HealthChecker {
  public constructor(
    private readonly state: { database: boolean; redis: boolean; mlService: boolean } = {
      database: true,
      redis: true,
      mlService: true,
    },
  ) {}

  public checkDatabase(): Promise<boolean> {
    return Promise.resolve(this.state.database);
  }

  public checkRedis(): Promise<boolean> {
    return Promise.resolve(this.state.redis);
  }

  public checkMlService(): Promise<boolean> {
    return Promise.resolve(this.state.mlService);
  }
}

export class LiveHealthChecker implements HealthChecker {
  public constructor(
    private readonly pool: Pool,
    private readonly redis: Redis,
    private readonly mlServiceUrl?: string,
  ) {}

  public async checkDatabase(): Promise<boolean> {
    try {
      await this.pool.query('SELECT 1');
      return true;
    } catch {
      return false;
    }
  }

  public async checkRedis(): Promise<boolean> {
    try {
      await this.redis.ping();
      return true;
    } catch {
      return false;
    }
  }

  public async checkMlService(): Promise<boolean> {
    if (!this.mlServiceUrl) return false;
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => {
        controller.abort();
      }, 1000);
      try {
        const res = await fetch(`${this.mlServiceUrl.replace(/\/$/, '')}/health`, {
          signal: controller.signal,
        });
        return res.ok;
      } finally {
        clearTimeout(timeout);
      }
    } catch {
      return false;
    }
  }
}
