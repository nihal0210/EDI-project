export interface MlSignalCandidate {
  detector: string;
  signal_type: string;
  probability: number;
  evidence: Record<string, unknown>;
  summary: string;
}

export interface MlScoreResult {
  available: boolean;
  trained: boolean;
  signals: MlSignalCandidate[];
  unavailableReason?: string;
}

export interface MlSessionEventPayload {
  type: string;
  timestamp: string;
  resource?: string | null;
  ip_hash?: string | null;
  status?: string | null;
  meta?: Record<string, unknown> | null;
}

export interface MlScorerClient {
  scoreSession(input: {
    projectId: string;
    events: MlSessionEventPayload[];
  }): Promise<MlScoreResult>;
}

export class HttpMlScorerClient implements MlScorerClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  public constructor(
    baseUrl: string,
    options: { timeoutMs?: number; fetchFn?: typeof fetch } = {},
  ) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.timeoutMs = options.timeoutMs ?? 1500;
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
  }

  public async scoreSession(input: {
    projectId: string;
    events: MlSessionEventPayload[];
  }): Promise<MlScoreResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, this.timeoutMs);

    try {
      const res = await this.fetchFn(`${this.baseUrl}/score/session`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          project_id: input.projectId,
          events: input.events,
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        return {
          available: false,
          trained: false,
          signals: [],
          unavailableReason: `ML service returned HTTP ${String(res.status)}`,
        };
      }

      const body = (await res.json()) as {
        trained?: boolean;
        signals?: MlSignalCandidate[];
      };

      return {
        available: true,
        trained: Boolean(body.trained),
        signals: Array.isArray(body.signals) ? body.signals : [],
      };
    } catch (err: unknown) {
      return {
        available: false,
        trained: false,
        signals: [],
        unavailableReason: err instanceof Error ? err.message : 'ML service unreachable',
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
