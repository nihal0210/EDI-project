import { Queue, Worker, type Job } from 'bullmq';
import { Redis } from 'ioredis';
import type { RepositoryRegistry } from '../db/index.js';
import { processStoredEvent, type EventProcessorHooks } from './processor.js';

export interface ProcessEventJobData {
  projectId: string;
  eventId: string;
}

export interface EventQueue {
  enqueue(job: ProcessEventJobData): Promise<void>;
  close(): Promise<void>;
}

/**
 * In-process synchronous queue used for isolated unit tests without Redis.
 */
export class InlineEventQueue implements EventQueue {
  public constructor(
    private readonly repos: RepositoryRegistry,
    private readonly hooks?: EventProcessorHooks,
  ) {}

  public async enqueue(job: ProcessEventJobData): Promise<void> {
    await processStoredEvent(this.repos, job.projectId, job.eventId, this.hooks);
  }

  public close(): Promise<void> {
    return Promise.resolve();
  }
}

export class BullMqEventQueue implements EventQueue {
  private readonly queueConnection: Redis;
  private readonly workerConnection: Redis;
  private readonly queue: Queue<ProcessEventJobData>;
  private readonly worker: Worker<ProcessEventJobData>;

  public constructor(options: {
    redisUrl: string;
    repos: RepositoryRegistry;
    queueName?: string;
    hooks?: EventProcessorHooks;
  }) {
    const queueName = options.queueName ?? 'watchtower-events';
    this.queueConnection = new Redis(options.redisUrl, { maxRetriesPerRequest: null });
    this.workerConnection = new Redis(options.redisUrl, { maxRetriesPerRequest: null });

    this.queue = new Queue<ProcessEventJobData>(queueName, {
      connection: this.queueConnection,
    });

    this.worker = new Worker<ProcessEventJobData>(
      queueName,
      async (job: Job<ProcessEventJobData>) => {
        await processStoredEvent(
          options.repos,
          job.data.projectId,
          job.data.eventId,
          options.hooks,
        );
      },
      {
        connection: this.workerConnection,
        concurrency: 8,
      },
    );
  }

  public async enqueue(job: ProcessEventJobData): Promise<void> {
    await this.queue.add('process-event', job, {
      jobId: `${job.projectId}_${job.eventId}`,
      removeOnComplete: 500,
      removeOnFail: 500,
    });
  }

  public async waitForIdle(timeoutMs = 5000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const counts = await this.queue.getJobCounts('wait', 'active', 'delayed');
      const remaining = (counts['wait'] ?? 0) + (counts['active'] ?? 0) + (counts['delayed'] ?? 0);
      if (remaining === 0) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    throw new Error(`BullMQ queue did not drain within ${String(timeoutMs)}ms`);
  }

  public async close(): Promise<void> {
    await this.worker.close();
    await this.queue.close();
    await this.workerConnection.quit();
    await this.queueConnection.quit();
  }
}
