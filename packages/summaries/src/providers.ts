import type { LlmProvider } from '@watchtower/shared';
import { TemplateSummaryProvider } from './template.js';
import type {
  AlertExplanationFacts,
  SummaryProvider,
  SummaryResult,
  WeeklyReportFacts,
} from './types.js';
import {
  buildSafeAlertPrompt,
  buildSafeReportPrompt,
  validateAlertSummaryOutput,
  validatePromptHasNoPii,
  validateReportSummaryOutput,
} from './validator.js';

export interface RemoteLlmOptions {
  apiKey?: string;
  model?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

type PromptRunner = (prompt: string) => Promise<string>;

async function fetchJsonWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchFn: typeof fetch,
): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    const res = await fetchFn(url, { ...init, signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${String(res.status)}`);
    }
    return (await res.json()) as unknown;
  } finally {
    clearTimeout(timer);
  }
}

function createRemoteRunner(
  provider: Exclude<LlmProvider, 'template'>,
  options: RemoteLlmOptions,
): PromptRunner {
  const apiKey = options.apiKey?.trim() ?? '';
  const timeoutMs = options.timeoutMs ?? 8_000;
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);

  if (provider === 'claude') {
    return async (prompt: string) => {
      if (!apiKey) throw new Error('Missing ANTHROPIC_API_KEY');
      const model = options.model ?? 'claude-3-5-haiku-latest';
      const data = (await fetchJsonWithTimeout(
        'https://api.anthropic.com/v1/messages',
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-api-key': apiKey,
            'anthropic-version': '2023-06-01',
          },
          body: JSON.stringify({
            model,
            max_tokens: 800,
            messages: [{ role: 'user', content: prompt }],
          }),
        },
        timeoutMs,
        fetchFn,
      )) as { content?: Array<{ text?: string }> };
      return data.content?.[0]?.text ?? '';
    };
  }

  if (provider === 'gemini') {
    return async (prompt: string) => {
      if (!apiKey) throw new Error('Missing GEMINI_API_KEY');
      const model = options.model ?? 'gemini-2.0-flash';
      const data = (await fetchJsonWithTimeout(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }],
          }),
        },
        timeoutMs,
        fetchFn,
      )) as { candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }> };
      return data.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
    };
  }

  // groq (OpenAI-compatible API)
  return async (prompt: string) => {
    if (!apiKey) throw new Error('Missing GROQ_API_KEY');
    const model = options.model ?? 'openai/gpt-oss-safeguard-20b';
    const data = (await fetchJsonWithTimeout(
      'https://api.groq.com/openai/v1/chat/completions',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.1,
          max_tokens: 800,
          messages: [{ role: 'user', content: prompt }],
        }),
      },
      timeoutMs,
      fetchFn,
    )) as { choices?: Array<{ message?: { content?: string } }> };
    return data.choices?.[0]?.message?.content ?? '';
  };
}

export class ResilientSummaryProvider implements SummaryProvider {
  private readonly template = new TemplateSummaryProvider();
  private readonly runner: PromptRunner | null;

  public constructor(
    public readonly name: LlmProvider,
    options: RemoteLlmOptions = {},
  ) {
    this.runner = name === 'template' ? null : createRemoteRunner(name, options);
  }

  public async summarizeReport(facts: WeeklyReportFacts): Promise<SummaryResult> {
    if (!this.runner || this.name === 'template') {
      return this.template.summarizeReport(facts);
    }

    const prompt = buildSafeReportPrompt(facts);
    const piiCheck = validatePromptHasNoPii(prompt);
    if (!piiCheck.valid) {
      const fb = await this.template.summarizeReport(facts);
      return { ...fb, providerRequested: this.name, fallbackReason: piiCheck.reason };
    }

    try {
      const output = await this.runner(prompt);
      const valid = validateReportSummaryOutput(output, facts);
      if (!valid.valid) {
        const fb = await this.template.summarizeReport(facts);
        return { ...fb, providerRequested: this.name, fallbackReason: valid.reason };
      }
      return {
        text: output.trim(),
        providerRequested: this.name,
        providerUsed: this.name,
      };
    } catch (err: unknown) {
      const fb = await this.template.summarizeReport(facts);
      return {
        ...fb,
        providerRequested: this.name,
        fallbackReason: err instanceof Error ? err.message : 'LLM call failed',
      };
    }
  }

  public async summarizeAlert(facts: AlertExplanationFacts): Promise<SummaryResult> {
    if (!this.runner || this.name === 'template') {
      return this.template.summarizeAlert(facts);
    }

    const prompt = buildSafeAlertPrompt(facts);
    const piiCheck = validatePromptHasNoPii(prompt);
    if (!piiCheck.valid) {
      const fb = await this.template.summarizeAlert(facts);
      return { ...fb, providerRequested: this.name, fallbackReason: piiCheck.reason };
    }

    try {
      const output = await this.runner(prompt);
      const valid = validateAlertSummaryOutput(output, facts);
      if (!valid.valid) {
        const fb = await this.template.summarizeAlert(facts);
        return { ...fb, providerRequested: this.name, fallbackReason: valid.reason };
      }
      return {
        text: output.trim(),
        providerRequested: this.name,
        providerUsed: this.name,
      };
    } catch (err: unknown) {
      const fb = await this.template.summarizeAlert(facts);
      return {
        ...fb,
        providerRequested: this.name,
        fallbackReason: err instanceof Error ? err.message : 'LLM call failed',
      };
    }
  }
}

export function createSummaryProviderFromEnv(
  overrideProvider?: LlmProvider,
  fetchFn?: typeof fetch,
): SummaryProvider {
  const rawProvider = overrideProvider ?? process.env['LLM_PROVIDER'] ?? 'template';
  const provider: LlmProvider =
    rawProvider === 'claude' || rawProvider === 'gemini' || rawProvider === 'groq'
      ? rawProvider
      : 'template';

  const apiKey =
    provider === 'claude'
      ? process.env['ANTHROPIC_API_KEY']
      : provider === 'gemini'
        ? process.env['GEMINI_API_KEY']
        : provider === 'groq'
          ? process.env['GROQ_API_KEY']
          : undefined;

  const model = provider === 'groq' ? process.env['ACTIVE_MODEL'] : undefined;
  return new ResilientSummaryProvider(provider, {
    apiKey,
    model,
    fetchFn,
  });
}
